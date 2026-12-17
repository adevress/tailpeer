#include "region_select.hpp"

#include "derp_node_util.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <functional>
#include <iterator>
#include <map>
#include <memory>
#include <memory_resource>
#include <netinet/in.h>
#include <optional>
#include <random>
#include <utility>

#include <sys/socket.h>
#include <unistd.h>

#include <dojio/dojio_memory.hpp>
#include <dojio/fd.hpp>
#include <dojio/operations.hpp>
#include <dojio/socket.hpp>
#include <dojio/timer.hpp>

#include <fmt/format.h>

#include <tailpeer/stun.hpp>

#include "log.hpp"

namespace tailpeer::detail {
namespace {

constexpr auto k_region_probe_timeout = std::chrono::milliseconds{2000};

std::uint16_t read_be16(std::span<const std::uint8_t> data, std::size_t offset) {
  return static_cast<std::uint16_t>((static_cast<std::uint16_t>(data[offset]) << 8U) |
                                    static_cast<std::uint16_t>(data[offset + 1U]));
}

std::uint32_t read_be32(std::span<const std::uint8_t> data, std::size_t offset) {
  return (static_cast<std::uint32_t>(data[offset]) << 24U) | (static_cast<std::uint32_t>(data[offset + 1U]) << 16U) |
         (static_cast<std::uint32_t>(data[offset + 2U]) << 8U) | static_cast<std::uint32_t>(data[offset + 3U]);
}

bool is_stun_response(std::span<const std::uint8_t> packet) {
  return packet.size() >= 20U && read_be16(packet, 0) == k_stun_binding_response &&
         read_be32(packet, 4) == k_stun_magic_cookie;
}

bool region_has_relay(const DerpRegion& region) {
  for (const auto& node : region.nodes) {
    if (!node.stun_only) {
      return true;
    }
  }
  return false;
}

std::vector<dojio::Ipv4Endpoint> stun_endpoints_for(const DerpRegion& region) {
  std::vector<dojio::Ipv4Endpoint> endpoints;
  for (const auto& node : region.nodes) {
    if (node.stun_port == -1) {
      continue;
    }
    const auto port = static_cast<std::uint16_t>(node.stun_port == 0 ? 3478 : node.stun_port);
    // Only IPv4 literals can be probed synchronously; DNS-only nodes are
    // resolved later by `resolve_stun_servers` for the actual STUN client.
    if (!node_has_ipv4(node)) {
      continue;
    }
    const auto endpoint = dojio::Ipv4Endpoint::parse(node.ipv4, port);
    if (endpoint) {
      endpoints.push_back(*endpoint);
    }
  }
  return endpoints;
}

/// Data of one region selection. It is owned by a dojio::SharedValue and kept
/// alive by the operations submitted to the ring (their callbacks capture the
/// handle by value); the state never references itself.
struct SelectState {
  SelectState(DerpMap select_map, std::int64_t region_id, RegionCallback select_callback,
              std::pmr::memory_resource* select_resource)
      : map(std::move(select_map)), requested_region_id(region_id), callback(std::move(select_callback)),
        resource(select_resource), recv_buffer(select_resource), probing(select_resource) {}

  DerpMap map;
  std::int64_t requested_region_id = 0;
  RegionCallback callback;
  std::pmr::memory_resource* resource;
  dojio::FileDescriptor fd;
  PmrVector<std::uint8_t> recv_buffer;
  PmrVector<std::pair<std::int64_t, dojio::Ipv4Endpoint>> probing;
  std::map<StunTxId, std::int64_t> pending;
  std::map<std::int64_t, std::chrono::nanoseconds> samples;
  dojio::OperationId timer{};
  dojio::OperationId recv_op{};
  std::chrono::steady_clock::time_point started = std::chrono::steady_clock::now();
  bool done = false;
};

void select_finish(dojio::RingEngine& ring, dojio::SharedValue<SelectState> self, Result<DerpRegion> region);
void select_recv_loop(dojio::RingEngine& ring, dojio::SharedValue<SelectState> self);
void select_choose(dojio::RingEngine& ring, dojio::SharedValue<SelectState> self);
void select_on_response(dojio::RingEngine& ring, dojio::SharedValue<SelectState> self,
                        std::span<const std::uint8_t> packet);

[[nodiscard]] bool all_probed_regions_sampled(const SelectState& self) {
  for (const auto& [region_id, endpoint] : self.probing) {
    (void)endpoint;
    if (!self.samples.contains(region_id)) {
      return false;
    }
  }
  return !self.probing.empty();
}

void select_start(dojio::RingEngine& ring, dojio::SharedValue<SelectState> self) {
  if (self->done) {
    return;
  }
  if (self->requested_region_id > 0) {
    const auto* region = self->map.region(self->requested_region_id);
    if (region == nullptr) {
      select_finish(ring, self,
                    tl::unexpected(make_error(
                        ErrorOpcode::InvalidAddress,
                        fmt::format("DERP region {} does not exist in the DERP map", self->requested_region_id))));
      return;
    }
    select_finish(ring, self, copy_region(*region, self->resource));
    return;
  }
  if (self->map.regions.empty()) {
    select_finish(ring, self, tl::unexpected(make_error(ErrorOpcode::InvalidAddress, "DERP map has no regions")));
    return;
  }
  if (self->map.regions.size() == 1U) {
    select_finish(ring, self, copy_region(self->map.regions.begin()->second, self->resource));
    return;
  }

  const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    select_finish(ring, self, tl::unexpected(make_error(ErrorOpcode::IoFailure, "netcheck socket() failed", errno)));
    return;
  }
  self->fd = dojio::FileDescriptor{fd};
  sockaddr_in local{};
  local.sin_family = AF_INET;
  local.sin_addr.s_addr = htonl(INADDR_ANY);
  local.sin_port = 0;
  if (::bind(fd, reinterpret_cast<sockaddr*>(&local), sizeof(local)) != 0) {
    select_finish(ring, self, tl::unexpected(make_error(ErrorOpcode::IoFailure, "netcheck bind() failed", errno)));
    return;
  }

  for (const auto& [region_id, region] : self->map.regions) {
    if (!region_has_relay(region)) {
      continue; // STUN-only region: it can never host the DERP connection
    }
    const auto endpoints = stun_endpoints_for(region);
    for (const auto& endpoint : endpoints) {
      const auto request = make_stun_binding_request();
      auto packet = encode_stun_binding_request(request, "tailpeer-netcheck", self->resource);
      self->pending[request.tx_id] = region_id;
      self->probing.emplace_back(region_id, endpoint);
      ring.submit(dojio::send_to(self->fd, std::move(packet), dojio::IpEndpoint{endpoint}),
                  [](dojio::RingEngine&, dojio::Result<dojio::SendToResult<PmrVector<std::uint8_t>>>) {});
      log(LogLevel::Debug, "netcheck: STUN probe -> region {} at {}", region_id, endpoint_to_string(endpoint));
    }
  }

  if (self->probing.empty()) {
    // No synchronously probeable STUN servers (DNS-only or STUN-disabled map):
    // fall back to a random region exactly like tailcat's netcheck fallback.
    select_choose(ring, self);
    return;
  }

  self->timer =
      ring.submit(dojio::Timer{k_region_probe_timeout},
                  [self](dojio::RingEngine& r, dojio::Result<dojio::TimeoutResult>) { select_choose(r, self); });
  select_recv_loop(ring, self);
}

void select_recv_loop(dojio::RingEngine& ring, dojio::SharedValue<SelectState> self) {
  if (self->done || !self->fd) {
    return;
  }
  self->recv_buffer.resize(2048U);
  self->recv_op = ring.submit(
      dojio::recv_from(self->fd, std::move(self->recv_buffer), 0),
      [self](dojio::RingEngine& r, dojio::Result<dojio::RecvFromResult<PmrVector<std::uint8_t>>> result) {
        if (self->done) {
          return;
        }
        if (!result) {
          // A persistent socket error must not spin the ring: retry
          // after a short delay; the probe timeout ends the run.
          r.submit(dojio::Timer{std::chrono::milliseconds{100}},
                   [self](dojio::RingEngine& r2, dojio::Result<dojio::TimeoutResult>) { select_recv_loop(r2, self); });
          return;
        }
        const auto count = static_cast<std::size_t>(result->size);
        self->recv_buffer = std::move(result->buffer);
        select_on_response(r, self, std::span<const std::uint8_t>(self->recv_buffer.data(), count));
        if (!self->done) {
          select_recv_loop(r, self);
        }
      });
}

void select_on_response(dojio::RingEngine& ring, dojio::SharedValue<SelectState> self,
                        std::span<const std::uint8_t> packet) {
  if (packet.size() < 20U || !is_stun_response(packet)) {
    return;
  }
  StunTxId tx_id{};
  std::copy(packet.begin() + 8, packet.begin() + 20, tx_id.begin());
  const auto it = self->pending.find(tx_id);
  if (it == self->pending.end()) {
    return;
  }
  const std::int64_t region_id = it->second;
  if (!self->samples.contains(region_id)) {
    self->samples.emplace(region_id, std::chrono::steady_clock::now() - self->started);
  }
  self->pending.erase(it);
  // Finish as soon as every probed region has answered instead of waiting the
  // full probe timeout (tailcat's netcheck does the same).
  if (all_probed_regions_sampled(*self)) {
    select_choose(ring, self);
  }
}

void select_choose(dojio::RingEngine& ring, dojio::SharedValue<SelectState> self) {
  if (self->done) {
    return;
  }
  PmrVector<RegionLatency> samples(self->resource);
  samples.reserve(self->samples.size());
  for (const auto& [region_id, rtt] : self->samples) {
    samples.push_back(RegionLatency{region_id, rtt});
  }
  std::int64_t best = pick_best_region(samples);
  if (best == 0) {
    // tailcat expands -1 with a random region when netcheck produced no
    // usable latency, instead of piling every client onto region 1. Only
    // regions that actually host a (non-STUN-only) relay are eligible.
    PmrVector<std::int64_t> eligible(self->resource);
    for (const auto& [region_id, region] : self->map.regions) {
      if (region_has_relay(region)) {
        eligible.push_back(region_id);
      }
    }
    if (eligible.empty()) {
      select_finish(
          ring, self,
          tl::unexpected(make_error(ErrorOpcode::InvalidAddress, "DERP map has no region with a relay node")));
      return;
    }
    std::random_device device;
    std::mt19937 generator(device());
    std::uniform_int_distribution<std::size_t> distribution(0U, eligible.size() - 1U);
    best = eligible[distribution(generator)];
  }
  const auto* region = self->map.region(best);
  if (region == nullptr) {
    select_finish(ring, self,
                  tl::unexpected(make_error(ErrorOpcode::InvalidAddress, "selected DERP region is absent")));
    return;
  }
  select_finish(ring, self, copy_region(*region, self->resource));
}

void select_finish(dojio::RingEngine& ring, dojio::SharedValue<SelectState> self, Result<DerpRegion> region) {
  if (self->done) {
    return;
  }
  self->done = true;
  if (self->timer != dojio::k_invalid_operation_id) {
    ring.cancel(self->timer);
    self->timer = dojio::k_invalid_operation_id;
  }
  if (self->recv_op != dojio::k_invalid_operation_id) {
    ring.cancel(self->recv_op);
    self->recv_op = dojio::k_invalid_operation_id;
  }
  if (self->fd) {
    ::close(self->fd.value());
    self->fd = dojio::FileDescriptor{};
  }
  auto callback = std::move(self->callback);
  callback(std::move(region));
}

} // namespace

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

void select_region(dojio::RingEngine& ring, DerpMap map, std::int64_t requested_region_id, RegionCallback callback,
                   std::pmr::memory_resource* resource) {
  auto self = dojio::SharedValue<SelectState>::make(resource, std::move(map), requested_region_id, std::move(callback),
                                                    resource);
  select_start(ring, std::move(self));
}

} // namespace tailpeer::detail
