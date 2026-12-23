#include "region_select.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <map>
#include <memory_resource>
#include <random>
#include <set>
#include <span>
#include <string>
#include <utility>
#include <variant>
#include <vector>

#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <dojio/fiber.hpp>
#include <dojio/result.hpp>
#include <dojio/socket.hpp>
#include <fmt/format.h>

#include <kiwaii/http/client.hpp>
#include <kiwaii/http/message.hpp>
#include <kiwaii/http/url.hpp>

#include "derp_node_util.hpp"
#include "endian.hpp"
#include "log.hpp"
#include "net_util.hpp"

#include <tailpeer/addr.hpp>
#include <tailpeer/derp_map.hpp>
#include <tailpeer/stun.hpp>

namespace tailpeer::detail {

namespace {

constexpr auto k_region_probe_timeout = std::chrono::milliseconds{2000};
constexpr auto k_https_probe_timeout = std::chrono::milliseconds{2500};
constexpr std::uint64_t k_max_https_probe_body = 8U * 1024U;

/// STUN Binding Responses are below 600 bytes; 2048 leaves room for extensions.
constexpr std::uint64_t k_stun_buffer = 2048;

/// STUN port of a DERP node that leaves STUNPort unset (tailcfg default).
constexpr std::int32_t k_default_stun_port = 3478;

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

/// IPv4 and IPv6 literal STUN endpoints of a region.
std::vector<IpEndpoint> stun_endpoints_for(const DerpRegion& region) {
  std::vector<IpEndpoint> endpoints;
  for (const auto& node : region.nodes) {
    if (node.stun_port < 0 || node.stun_port > 65535) {
      continue;
    }
    const auto port = static_cast<std::uint16_t>(node.stun_port == 0 ? k_default_stun_port : node.stun_port);
    if (node_has_ipv4(node)) {
      if (auto endpoint = dojio::Ipv4Endpoint::parse(node.ipv4, port)) {
        endpoints.emplace_back(*endpoint);
      }
    }
    if (node_has_ipv6(node)) {
      if (auto endpoint = dojio::Ipv6Endpoint::parse(node.ipv6, port)) {
        endpoints.emplace_back(*endpoint);
      }
    }
  }
  return endpoints;
}

/// Sends one binding request per probe on dual-stack UDP sockets (IPv4 +
/// optional IPv6) and records the first RTT sample of each answering region.
Result<PmrMap<std::int64_t, std::chrono::nanoseconds>>
probe_regions(const std::vector<std::pair<std::int64_t, IpEndpoint>>& probes, std::pmr::memory_resource* resource) {
  struct SocketGuard {
    dojio::FileDescriptor fd{};
    ~SocketGuard() {
      if (fd) {
        static_cast<void>(::close(fd.value()));
      }
    }
  };
  SocketGuard guard4{};
  SocketGuard guard6{};

  auto sock4 = make_socket(dojio::AddressFamily::Inet, dojio::SocketType::Dgram, dojio::SocketProtocol::Udp);
  if (sock4) {
    if (auto bound = dojio::effio::bind(*sock4, dojio::Ipv4Endpoint{0U, 0U}); bound) {
      guard4.fd = *sock4;
    } else {
      static_cast<void>(::close(sock4->value()));
    }
  }
  auto sock6 = make_socket(dojio::AddressFamily::Inet6, dojio::SocketType::Dgram, dojio::SocketProtocol::Udp);
  if (sock6) {
    const std::int32_t v6_only = 1;
    static_cast<void>(
        ::setsockopt(sock6->value(), IPPROTO_IPV6, IPV6_V6ONLY, &v6_only, static_cast<socklen_t>(sizeof(v6_only))));
    if (auto bound = dojio::effio::bind(*sock6, dojio::Ipv6Endpoint{}); bound) {
      guard6.fd = *sock6;
    } else {
      static_cast<void>(::close(sock6->value()));
    }
  }
  if (!guard4.fd && !guard6.fd) {
    return tl::unexpected(make_error(ErrorOpcode::IoFailure, "netcheck could not bind any UDP socket"));
  }

  PmrMap<StunTxId, std::int64_t> pending(resource);
  std::set<std::int64_t> probed_regions;
  const auto started = std::chrono::steady_clock::now();
  for (const auto& [region_id, endpoint] : probes) {
    const bool is_v4 = std::holds_alternative<dojio::Ipv4Endpoint>(endpoint);
    const dojio::FileDescriptor fd = is_v4 ? guard4.fd : guard6.fd;
    if (!fd) {
      continue;
    }
    auto request = make_stun_binding_request();
    auto packet = encode_stun_binding_request(request, "tailpeer-netcheck", resource);
    pending.emplace(request.tx_id, region_id);
    auto sent = dojio::effio::send_to(fd, std::move(packet), endpoint);
    if (!sent) {
      pending.erase(request.tx_id);
      log(LogLevel::Debug, "netcheck: STUN probe to region {} ({}) failed: {}", region_id, endpoint_to_string(endpoint),
          from_dojio_error(sent.error(), "netcheck send_to()").message);
      continue;
    }
    probed_regions.insert(region_id);
    log(LogLevel::Debug, "netcheck: STUN probe -> region {} at {}", region_id, endpoint_to_string(endpoint));
  }

  struct StunProbeState {
    StunProbeState(std::pmr::memory_resource* res, std::chrono::steady_clock::time_point t0,
                   PmrMap<StunTxId, std::int64_t> pending_in, std::size_t target_count)
        : resource(res), started(t0), pending(std::move(pending_in)), samples(res), target_regions(target_count) {}

    std::pmr::memory_resource* resource;
    std::chrono::steady_clock::time_point started{};
    PmrMap<StunTxId, std::int64_t> pending;
    PmrMap<std::int64_t, std::chrono::nanoseconds> samples;
    std::size_t target_regions = 0U;
  };

  if (probed_regions.empty()) {
    return PmrMap<std::int64_t, std::chrono::nanoseconds>(resource);
  }

  auto state = dojio::SharedValue<StunProbeState>::make_with_allocator(resource, resource, started, std::move(pending),
                                                                       probed_regions.size());

  auto collect_fd = [](dojio::SharedValue<StunProbeState> st, dojio::FileDescriptor fd, dojio::effio::Switch* sw_ptr) {
    while (st->samples.size() < st->target_regions && !sw_ptr->is_cancelled()) {
      PmrVector<std::uint8_t> buffer(st->resource);
      buffer.resize(static_cast<std::size_t>(k_stun_buffer));
      auto received = dojio::effio::recv_from(fd, std::move(buffer), 0);
      if (!received) {
        return;
      }
      const auto now = std::chrono::steady_clock::now();
      const std::span<const std::uint8_t> packet(received->buffer.data(), static_cast<std::size_t>(received->size));
      if (!is_stun_response(packet)) {
        continue;
      }
      StunTxId tx_id{};
      std::copy_n(packet.begin() + 8, tx_id.size(), tx_id.begin());
      const auto match = st->pending.find(tx_id);
      if (match == st->pending.end()) {
        continue;
      }
      const std::int64_t region_id = match->second;
      st->pending.erase(match);
      st->samples.try_emplace(region_id, now - st->started);
      if (st->samples.size() >= st->target_regions) {
        sw_ptr->cancel();
        return;
      }
    }
  };

  const dojio::FileDescriptor fd4 = guard4.fd;
  const dojio::FileDescriptor fd6 = guard6.fd;
  dojio::effio::Switch::run([state, collect_fd, fd4, fd6](dojio::effio::Switch& probe_sw) {
    dojio::effio::Switch* sw_ptr = &probe_sw;
    if (fd4) {
      probe_sw.fork([state, collect_fd, fd4, sw_ptr] { collect_fd(state, fd4, sw_ptr); });
    }
    if (fd6) {
      probe_sw.fork([state, collect_fd, fd6, sw_ptr] { collect_fd(state, fd6, sw_ptr); });
    }
    probe_sw.fork([sw_ptr] {
      if (dojio::effio::sleep(k_region_probe_timeout)) {
        sw_ptr->cancel();
      }
    });
  });

  if (dojio::effio::check_cancelled()) {
    return tl::unexpected(make_error(ErrorOpcode::Cancelled, "DERP region probe cancelled"));
  }
  return std::move(state->samples);
}

/// HTTPS latency fallback (matching netcheck.measureHTTPSLatency) when all UDP
/// STUN probes produced zero responses (e.g. outbound UDP is blocked).
PmrMap<std::int64_t, std::chrono::nanoseconds> probe_regions_https(const DerpMap& map,
                                                                   std::pmr::memory_resource* resource) {
  PmrMap<std::int64_t, std::chrono::nanoseconds> samples(resource);
  std::vector<std::pair<std::int64_t, std::string>> targets;
  for (const auto& [region_id, region] : map.regions) {
    if (!region_has_relay(region)) {
      continue;
    }
    for (const auto& node : region.nodes) {
      if (node.stun_only || node.insecure_for_tests || node.host_name.empty()) {
        continue;
      }
      if (dojio::Ipv4Endpoint::parse(node.host_name, 0U) || dojio::Ipv6Endpoint::parse(node.host_name, 0U)) {
        continue;
      }
      std::string url = fmt::format("https://{}", node.host_name);
      if (node.derp_port > 0 && node.derp_port != 443 && node.derp_port <= 65535) {
        url += fmt::format(":{}", node.derp_port);
      }
      url += "/derp/latency-check";
      targets.emplace_back(region_id, std::move(url));
      break;
    }
  }
  if (targets.empty()) {
    return samples;
  }

  log(LogLevel::Debug, "netcheck: UDP STUN returned 0 samples, trying HTTPS latency probes on {} region(s)",
      targets.size());
  auto shared_samples =
      dojio::SharedValue<PmrMap<std::int64_t, std::chrono::nanoseconds>>::make_with_allocator(resource, resource);
  dojio::effio::Switch::run([shared_samples, targets = std::move(targets), resource](dojio::effio::Switch& sw) {
    dojio::effio::Switch* sw_ptr = &sw;
    for (const auto& [region_id, url_text] : targets) {
      sw.fork([shared_samples, region_id, url_text, resource] {
        kiwaii::http::ClientOptions opts;
        opts.user_agent = "tailpeer-netcheck/0.1";
        opts.max_body_size = k_max_https_probe_body;
        opts.max_decompressed_body_size = k_max_https_probe_body;
        opts.request_timeout = std::chrono::duration_cast<std::chrono::milliseconds>(k_https_probe_timeout);
        opts.resource = resource;
        auto client = kiwaii::http::Client::create(opts);
        if (!client) {
          return;
        }
        auto url = kiwaii::http::parse_url(url_text, resource);
        if (!url) {
          return;
        }
        kiwaii::http::ClientRequestBuilder req{resource};
        req.url = std::move(*url);
        req.method = kiwaii::http::Method::Get;
        const auto t0 = std::chrono::steady_clock::now();
        auto response = client->send(std::move(req));
        if (!response) {
          return;
        }
        const auto status_code = kiwaii::http::value(response->status);
        if (status_code >= 200U && status_code < 300U) {
          const auto rtt = std::chrono::steady_clock::now() - t0;
          shared_samples->try_emplace(region_id, rtt);
        }
      });
    }
    sw.fork([sw_ptr] {
      if (dojio::effio::sleep(k_https_probe_timeout)) {
        sw_ptr->cancel();
      }
    });
  });
  return std::move(*shared_samples);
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

  std::vector<std::pair<std::int64_t, IpEndpoint>> probes;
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
  if (samples.empty()) {
    samples = probe_regions_https(map, resource);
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
