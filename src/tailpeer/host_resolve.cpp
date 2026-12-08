#include "host_resolve.hpp"

#include "derp_node_util.hpp"

#include <memory>
#include <utility>

#include <dojio/dojio_memory.hpp>
#include <fmt/format.h>

#include <kiwaii/dns/resolver.hpp>

namespace tailpeer::detail {

void resolve_ipv4(dojio::RingEngine& ring, std::string_view host, std::uint16_t port, ResolveIpv4Callback callback,
                  std::pmr::memory_resource* resource) {
  if (host.empty()) {
    callback(tl::unexpected(make_error(ErrorOpcode::InvalidAddress, "empty host name")));
    return;
  }
  const auto literal = dojio::Ipv4Endpoint::parse(std::string(host), port);
  if (literal) {
    callback(*literal);
    return;
  }
  const std::string host_name{host};
  if (host_name == "localhost") {
    callback(dojio::Ipv4Endpoint::loopback(port));
    return;
  }

  auto resolver = kiwaii::dns::Resolver::create(ring);
  if (!resolver) {
    callback(tl::unexpected(
        make_error(ErrorOpcode::IoFailure, fmt::format("cannot create DNS resolver for '{}'", host_name))));
    return;
  }
  // The resolver and the callback travel to the resolver's completion callback as
  // dojio::SharedValue copies (value semantics), never as std::shared_ptr, per
  // misc/DOJIO_USAGE_GUIDELINE.md rules #1/#2.
  auto shared = dojio::SharedValue<kiwaii::dns::Resolver>::make(std::pmr::new_delete_resource(), std::move(*resolver));
  auto state = dojio::SharedValue<ResolveIpv4Callback>::make(resource, std::move(callback));
  shared->resolve(
      host_name, kiwaii::dns::RecordType::A,
      [shared, state, port, host_name](dojio::Result<std::vector<kiwaii::dns::ResourceRecord>> result) {
        if (!result) {
          (*state)(
              tl::unexpected(make_error(ErrorOpcode::IoFailure, fmt::format("DNS lookup of '{}' failed", host_name))));
          return;
        }
        for (const auto& record : *result) {
          if (record.type == kiwaii::dns::RecordType::A && record.ipv4 != 0U) {
            (*state)(dojio::Ipv4Endpoint{record.ipv4, port});
            return;
          }
        }
        (*state)(tl::unexpected(make_error(ErrorOpcode::InvalidAddress,
                                           fmt::format("DNS lookup of '{}' returned no IPv4 address", host_name))));
      });
}

namespace {

/// A DERP region has a handful of nodes in practice; cap the list so a hostile
/// (or corrupted) DERP map cannot make synchronous resolution recurse without
/// bound in `resolve_stun_step`.
constexpr std::size_t k_max_stun_nodes = 64;

struct StunResolveState {
  dojio::RingEngine* ring = nullptr;
  std::pmr::memory_resource* resource = nullptr;
  StunServersCallback callback;
  std::vector<std::pair<std::string, std::uint16_t>> pending;
  std::vector<IpEndpoint> servers;
  std::size_t next = 0;
  std::size_t outstanding = 0;
  bool finished = false;
};

void resolve_stun_step(dojio::SharedValue<StunResolveState> state) {
  if (state->finished) {
    return;
  }
  while (state->next < state->pending.size() && state->outstanding == 0U) {
    const auto host = state->pending[state->next].first;
    const auto port = state->pending[state->next].second;
    state->next += 1U;
    const auto v4 = dojio::Ipv4Endpoint::parse(host, port);
    if (v4) {
      state->servers.push_back(*v4);
      continue;
    }
    const auto v6 = dojio::Ipv6Endpoint::parse(host, port);
    if (v6) {
      state->servers.push_back(*v6);
      continue;
    }
    state->outstanding += 1U;
    resolve_ipv4(
        *state->ring, host, port,
        [state](Result<dojio::Ipv4Endpoint> endpoint) {
          state->outstanding -= 1U;
          if (endpoint) {
            state->servers.push_back(*endpoint);
          }
          resolve_stun_step(state);
        },
        state->resource);
  }
  if (!state->finished && state->next >= state->pending.size() && state->outstanding == 0U) {
    state->finished = true;
    auto callback = std::move(state->callback);
    callback(std::move(state->servers));
  }
}

} // namespace

void resolve_stun_servers(dojio::RingEngine& ring, const DerpRegion& region, StunServersCallback callback,
                          std::pmr::memory_resource* resource) {
  auto state = dojio::SharedValue<StunResolveState>::make(resource);
  state->ring = &ring;
  state->resource = resource;
  state->callback = std::move(callback);
  for (const auto& node : region.nodes) {
    if (state->pending.size() >= k_max_stun_nodes) {
      break;
    }
    if (node.stun_port == -1) {
      continue;
    }
    const auto port = static_cast<std::uint16_t>(node.stun_port == 0 ? 3478 : node.stun_port);
    const std::string host = node_transport_host(node);
    if (!host.empty()) {
      state->pending.emplace_back(host, port);
    }
  }
  resolve_stun_step(state);
}

} // namespace tailpeer::detail
