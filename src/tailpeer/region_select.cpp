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

class SelectState {
public:
  SelectState(dojio::RingEngine& ring, DerpMap map, std::int64_t requested_region_id, RegionCallback callback,
              std::pmr::memory_resource* resource)
      : ring_(ring), map_(std::move(map)), requested_region_id_(requested_region_id), callback_(std::move(callback)),
        resource_(resource), recv_buffer_(resource) {}

  /// The state is owned by a dojio::SharedValue (never a std::shared_ptr, per
  /// misc/DOJIO_USAGE_GUIDELINE.md rule #2); the dojio completion callbacks below
  /// capture a copy of it by value, which keeps the state alive while operations
  /// are in flight.
  void start(dojio::SharedValue<SelectState> self) {
    self_ = std::move(self);
    if (done_) {
      return;
    }
    if (requested_region_id_ > 0) {
      const auto* region = map_.region(requested_region_id_);
      if (region == nullptr) {
        finish(tl::unexpected(
            make_error(ErrorOpcode::InvalidAddress,
                       fmt::format("DERP region {} does not exist in the DERP map", requested_region_id_))));
        return;
      }
      finish(copy_region(*region, resource_));
      return;
    }
    if (map_.regions.empty()) {
      finish(tl::unexpected(make_error(ErrorOpcode::InvalidAddress, "DERP map has no regions")));
      return;
    }
    if (map_.regions.size() == 1U) {
      finish(copy_region(map_.regions.begin()->second, resource_));
      return;
    }

    const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
      finish(tl::unexpected(make_error(ErrorOpcode::IoFailure, "netcheck socket() failed", errno)));
      return;
    }
    fd_ = dojio::FileDescriptor{fd};
    sockaddr_in local{};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_ANY);
    local.sin_port = 0;
    if (::bind(fd, reinterpret_cast<sockaddr*>(&local), sizeof(local)) != 0) {
      finish(tl::unexpected(make_error(ErrorOpcode::IoFailure, "netcheck bind() failed", errno)));
      return;
    }

    for (const auto& [region_id, region] : map_.regions) {
      if (!region_has_relay(region)) {
        continue; // STUN-only region: it can never host the DERP connection
      }
      const auto endpoints = stun_endpoints_for(region);
      for (const auto& endpoint : endpoints) {
        const auto request = make_stun_binding_request();
        auto packet = encode_stun_binding_request(request, "tailpeer-netcheck", resource_);
        pending_[request.tx_id] = region_id;
        probing_.emplace_back(region_id, endpoint);
        ring_.submit(dojio::send_to(fd_, std::move(packet), dojio::IpEndpoint{endpoint}),
                     [](dojio::RingEngine&, dojio::Result<dojio::SendToResult<PmrVector<std::uint8_t>>>) {});
        log(LogLevel::Debug, "netcheck: STUN probe -> region {} at {}", region_id, endpoint_to_string(endpoint));
      }
    }

    if (probing_.empty()) {
      // No synchronously probeable STUN servers (DNS-only or STUN-disabled map):
      // fall back to a random region exactly like tailcat's netcheck fallback.
      choose();
      return;
    }

    timer_ = ring_.submit(dojio::Timer{k_region_probe_timeout},
                          [self = self_](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult>) { self->choose(); });
    recv_loop();
  }

private:
  void recv_loop() {
    if (done_ || !fd_) {
      return;
    }
    recv_buffer_.resize(2048U);
    recv_op_ = ring_.submit(
        dojio::recv_from(fd_, std::move(recv_buffer_), 0),
        [self = self_](dojio::RingEngine&, dojio::Result<dojio::RecvFromResult<PmrVector<std::uint8_t>>> result) {
          if (self->done_) {
            return;
          }
          if (!result) {
            // A persistent socket error must not spin the ring: retry
            // after a short delay; the probe timeout ends the run.
            self->ring_.submit(dojio::Timer{std::chrono::milliseconds{100}},
                               [self](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult>) { self->recv_loop(); });
            return;
          }
          const auto count = static_cast<std::size_t>(result->size);
          self->recv_buffer_ = std::move(result->buffer);
          self->on_response(std::span<const std::uint8_t>(self->recv_buffer_.data(), count));
          if (!self->done_) {
            self->recv_loop();
          }
        });
  }

  void on_response(std::span<const std::uint8_t> packet) {
    if (packet.size() < 20U || !is_stun_response(packet)) {
      return;
    }
    StunTxId tx_id{};
    std::copy(packet.begin() + 8, packet.begin() + 20, tx_id.begin());
    const auto it = pending_.find(tx_id);
    if (it == pending_.end()) {
      return;
    }
    const std::int64_t region_id = it->second;
    if (!samples_.contains(region_id)) {
      samples_.emplace(region_id, std::chrono::steady_clock::now() - started_);
    }
    pending_.erase(it);
    // Finish as soon as every probed region has answered instead of waiting the
    // full probe timeout (tailcat's netcheck does the same).
    if (all_probed_regions_sampled()) {
      choose();
    }
  }

  [[nodiscard]] bool all_probed_regions_sampled() const {
    for (const auto& [region_id, endpoint] : probing_) {
      (void)endpoint;
      if (!samples_.contains(region_id)) {
        return false;
      }
    }
    return !probing_.empty();
  }

  void choose() {
    if (done_) {
      return;
    }
    PmrVector<RegionLatency> samples(resource_);
    samples.reserve(samples_.size());
    for (const auto& [region_id, rtt] : samples_) {
      samples.push_back(RegionLatency{region_id, rtt});
    }
    std::int64_t best = pick_best_region(samples);
    if (best == 0) {
      // tailcat expands -1 with a random region when netcheck produced no
      // usable latency, instead of piling every client onto region 1. Only
      // regions that actually host a (non-STUN-only) relay are eligible.
      PmrVector<std::int64_t> eligible(resource_);
      for (const auto& [region_id, region] : map_.regions) {
        if (region_has_relay(region)) {
          eligible.push_back(region_id);
        }
      }
      if (eligible.empty()) {
        finish(tl::unexpected(make_error(ErrorOpcode::InvalidAddress, "DERP map has no region with a relay node")));
        return;
      }
      std::random_device device;
      std::mt19937 generator(device());
      std::uniform_int_distribution<std::size_t> distribution(0U, eligible.size() - 1U);
      best = eligible[distribution(generator)];
    }
    const auto* region = map_.region(best);
    if (region == nullptr) {
      finish(tl::unexpected(make_error(ErrorOpcode::InvalidAddress, "selected DERP region is absent")));
      return;
    }
    finish(copy_region(*region, resource_));
  }

  void finish(Result<DerpRegion> region) {
    if (done_) {
      return;
    }
    done_ = true;
    if (timer_ != dojio::k_invalid_operation_id) {
      ring_.cancel(timer_);
      timer_ = dojio::k_invalid_operation_id;
    }
    if (recv_op_ != dojio::k_invalid_operation_id) {
      ring_.cancel(recv_op_);
      recv_op_ = dojio::k_invalid_operation_id;
    }
    if (fd_) {
      ::close(fd_.value());
      fd_ = dojio::FileDescriptor{};
    }
    // Break the self-reference cycle: self_ holds a strong reference to this
    // state, so a completed selection would otherwise stay alive forever. The
    // local keeps this alive through the callback and drops the last reference
    // on scope exit (resetting the member directly would write to this object's
    // own freed storage).
    [[maybe_unused]] auto self = std::move(self_);
    auto callback = std::move(callback_);
    callback(std::move(region));
  }

  dojio::RingEngine& ring_;
  DerpMap map_;
  std::int64_t requested_region_id_ = 0;
  RegionCallback callback_;
  std::pmr::memory_resource* resource_;
  dojio::FileDescriptor fd_;
  PmrVector<std::uint8_t> recv_buffer_;
  PmrVector<std::pair<std::int64_t, dojio::Ipv4Endpoint>> probing_{resource_};
  std::map<StunTxId, std::int64_t> pending_;
  std::map<std::int64_t, std::chrono::nanoseconds> samples_;
  dojio::OperationId timer_{};
  dojio::OperationId recv_op_{};
  std::chrono::steady_clock::time_point started_ = std::chrono::steady_clock::now();
  bool done_ = false;
  dojio::SharedValue<SelectState> self_;
};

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
  auto state = dojio::SharedValue<SelectState>::make(resource, ring, std::move(map), requested_region_id,
                                                     std::move(callback), resource);
  state->start(state);
}

} // namespace tailpeer::detail
