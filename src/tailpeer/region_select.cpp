#include "region_select.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <map>
#include <memory_resource>
#include <random>
#include <set>
#include <span>
#include <utility>
#include <vector>

#include <dojio/fiber.hpp>
#include <dojio/result.hpp>
#include <dojio/socket.hpp>
#include <fmt/format.h>
#include <unistd.h>

#include "derp_node_util.hpp"
#include "log.hpp"
#include "net_util.hpp"

#include <tailpeer/addr.hpp>
#include <tailpeer/derp_map.hpp>
#include <tailpeer/stun.hpp>

namespace tailpeer::detail {

namespace {

constexpr auto k_region_probe_timeout = std::chrono::milliseconds{2000};

/// STUN Binding Responses are below 600 bytes; 2048 leaves room for extensions.
constexpr std::uint64_t k_stun_buffer = 2048;

/// STUN port of a DERP node that leaves STUNPort unset (tailcfg default).
constexpr std::int32_t k_default_stun_port = 3478;

std::uint16_t read_be16(std::span<const std::uint8_t> data, std::uint64_t offset) {
  const auto index = static_cast<std::size_t>(offset);
  return static_cast<std::uint16_t>((static_cast<std::uint16_t>(data[index]) << 8U) |
                                    static_cast<std::uint16_t>(data[index + 1U]));
}

std::uint32_t read_be32(std::span<const std::uint8_t> data, std::uint64_t offset) {
  const auto index = static_cast<std::size_t>(offset);
  return (static_cast<std::uint32_t>(data[index]) << 24U) | (static_cast<std::uint32_t>(data[index + 1U]) << 16U) |
         (static_cast<std::uint32_t>(data[index + 2U]) << 8U) | static_cast<std::uint32_t>(data[index + 3U]);
}

bool is_stun_response(std::span<const std::uint8_t> packet) {
  return packet.size() >= 20U && read_be16(packet, 0U) == k_stun_binding_response &&
         read_be32(packet, 4U) == k_stun_magic_cookie;
}

bool region_has_relay(const DerpRegion& region) {
  for (const auto& node : region.nodes) {
    if (!node.stun_only) {
      return true;
    }
  }
  return false;
}

/// IPv4 STUN endpoints of a region. Only literals can be probed without DNS: a
/// DNS-only node is resolved later by `resolve_stun_servers` for the real STUN
/// client.
std::vector<dojio::Ipv4Endpoint> stun_endpoints_for(const DerpRegion& region) {
  std::vector<dojio::Ipv4Endpoint> endpoints;
  for (const auto& node : region.nodes) {
    if (node.stun_port == -1) {
      continue;
    }
    const auto port = static_cast<std::uint16_t>(node.stun_port == 0 ? k_default_stun_port : node.stun_port);
    if (!node_has_ipv4(node)) {
      continue;
    }
    if (auto endpoint = dojio::Ipv4Endpoint::parse(node.ipv4, port)) {
      endpoints.push_back(*endpoint);
    }
  }
  return endpoints;
}

/// Sends one binding request per probe on a single IPv4 UDP socket and records
/// the first RTT sample of each answering region. A probe that times out, or a
/// single unreachable endpoint, leaves the other regions' samples intact.
Result<PmrMap<std::int64_t, std::chrono::nanoseconds>>
probe_regions(const std::vector<std::pair<std::int64_t, dojio::Ipv4Endpoint>>& probes,
              std::pmr::memory_resource* resource) {
  auto socket = make_socket(dojio::AddressFamily::Inet, dojio::SocketType::Dgram, dojio::SocketProtocol::Udp);
  if (!socket) {
    return tl::unexpected(socket.error());
  }
  struct SocketGuard {
    dojio::FileDescriptor fd;
    explicit SocketGuard(dojio::FileDescriptor descriptor) : fd(descriptor) {}
    ~SocketGuard() {
      if (fd) {
        ::close(fd.value());
      }
    }
  } guard{*socket};
  auto bound = dojio::effio::bind(*socket, dojio::Ipv4Endpoint{0U, 0U});
  if (!bound) {
    return tl::unexpected(from_dojio_error(bound.error(), "netcheck bind() failed"));
  }

  PmrMap<StunTxId, std::int64_t> pending(resource);
  const auto started = std::chrono::steady_clock::now();
  for (const auto& [region_id, endpoint] : probes) {
    auto request = make_stun_binding_request();
    auto packet = encode_stun_binding_request(request, "tailpeer-netcheck", resource);
    pending.emplace(request.tx_id, region_id);
    auto sent = dojio::effio::send_to(*socket, std::move(packet), dojio::IpEndpoint{endpoint});
    if (!sent) {
      log(LogLevel::Debug, "netcheck: STUN probe to region {} failed: {}", region_id,
          from_dojio_error(sent.error(), "netcheck send_to()").message);
      continue;
    }
    log(LogLevel::Debug, "netcheck: STUN probe -> region {} at {}", region_id, endpoint_to_string(endpoint));
  }

  std::set<std::int64_t> probed_regions;
  for (const auto& [region_id, endpoint] : probes) {
    (void)endpoint;
    probed_regions.insert(region_id);
  }
  PmrMap<std::int64_t, std::chrono::nanoseconds> samples(resource);
  auto collect = [&]() -> Result<void> {
    while (samples.size() < probed_regions.size()) {
      PmrVector<std::uint8_t> buffer(resource);
      buffer.resize(static_cast<std::size_t>(k_stun_buffer));
      auto received = dojio::effio::recv_from(*socket, std::move(buffer), 0);
      if (!received) {
        return tl::unexpected(from_dojio_error(received.error(), "netcheck recv_from() failed"));
      }
      const auto now = std::chrono::steady_clock::now();
      const std::span<const std::uint8_t> packet(received->buffer.data(), static_cast<std::size_t>(received->size));
      if (!is_stun_response(packet)) {
        continue;
      }
      StunTxId tx_id{};
      std::copy_n(packet.begin() + 8, tx_id.size(), tx_id.begin());
      const auto match = pending.find(tx_id);
      if (match == pending.end()) {
        continue;
      }
      const std::int64_t region_id = match->second;
      pending.erase(match);
      samples.try_emplace(region_id, now - started);
    }
    return {};
  };
  // Wait for every probed region, but never longer than the probe budget: the
  // samples collected so far are enough to pick a region.
  auto probed = dojio::effio::with_timeout(k_region_probe_timeout, collect);
  if (!probed) {
    if (dojio::effio::check_cancelled()) {
      return tl::unexpected(make_error(ErrorOpcode::Cancelled, "DERP region probe cancelled"));
    }
    log(LogLevel::Debug, "netcheck: STUN probe budget expired, using {} samples", samples.size());
  }
  return samples;
}

} // namespace

Result<DerpRegion> select_region(const DerpMap& map, std::int64_t requested_region_id,
                                 std::pmr::memory_resource* resource) {
  if (requested_region_id > 0) {
    const auto* region = map.region(requested_region_id);
    if (region == nullptr) {
      return tl::unexpected(
          make_error(ErrorOpcode::InvalidAddress,
                     fmt::format("DERP region {} does not exist in the DERP map", requested_region_id)));
    }
    return copy_region(*region, resource);
  }
  if (map.regions.empty()) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidAddress, "DERP map has no regions"));
  }
  if (map.regions.size() == 1U) {
    return copy_region(map.regions.begin()->second, resource);
  }

  std::vector<std::pair<std::int64_t, dojio::Ipv4Endpoint>> probes;
  for (const auto& [region_id, region] : map.regions) {
    if (!region_has_relay(region)) {
      continue; // STUN-only region: it can never host the DERP connection
    }
    for (const auto& endpoint : stun_endpoints_for(region)) {
      probes.emplace_back(region_id, endpoint);
    }
  }

  PmrMap<std::int64_t, std::chrono::nanoseconds> samples(resource);
  if (!probes.empty()) {
    auto probed = probe_regions(probes, resource);
    if (!probed) {
      return tl::unexpected(probed.error());
    }
    samples = std::move(*probed);
  }

  PmrVector<RegionLatency> latencies(resource);
  latencies.reserve(samples.size());
  for (const auto& [region_id, rtt] : samples) {
    latencies.push_back(RegionLatency{region_id, rtt});
  }
  std::int64_t best = pick_best_region(latencies);
  if (best == 0) {
    // tailcat expands -1 with a random region when netcheck produced no usable
    // latency instead of piling every client onto region 1. Only regions that
    // actually host a (non-STUN-only) relay are eligible.
    PmrVector<std::int64_t> eligible(resource);
    for (const auto& [region_id, region] : map.regions) {
      if (region_has_relay(region)) {
        eligible.push_back(region_id);
      }
    }
    if (eligible.empty()) {
      return tl::unexpected(make_error(ErrorOpcode::InvalidAddress, "DERP map has no region with a relay node"));
    }
    std::random_device device;
    std::mt19937 generator(device());
    std::uniform_int_distribution<std::uint64_t> distribution(0U, static_cast<std::uint64_t>(eligible.size()) - 1U);
    best = eligible[static_cast<std::size_t>(distribution(generator))];
  }
  const auto* region = map.region(best);
  if (region == nullptr) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidAddress, "selected DERP region is absent"));
  }
  return copy_region(*region, resource);
}

DerpRegion copy_region(const DerpRegion& region, std::pmr::memory_resource* resource) {
  DerpRegion out(resource);
  out.region_id = region.region_id;
  out.region_code = region.region_code;
  out.region_name = region.region_name;
  out.nodes.reserve(region.nodes.size());
  for (const auto& node : region.nodes) {
    out.nodes.push_back(node);
  }
  return out;
}

void shuffle_region_nodes(DerpRegion& region) {
  if (region.nodes.size() < 2U) {
    return;
  }
  std::random_device device;
  std::mt19937 generator(device());
  std::shuffle(region.nodes.begin(), region.nodes.end(), generator);
}

} // namespace tailpeer::detail
