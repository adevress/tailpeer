#pragma once

#include <cstdint>
#include <functional>
#include <memory_resource>
#include <string>
#include <string_view>
#include <vector>

#include <dojio/ring_engine.hpp>
#include <dojio/socket.hpp>

#include <tailpeer/addr.hpp>
#include <tailpeer/error.hpp>
#include <tailpeer/pmr.hpp>

namespace tailpeer::detail {

/// Resolves an IPv4 endpoint for a DERP node / DERP map host. IP literals and
/// "localhost" are answered synchronously; DNS names go through kiwaii's async
/// resolver on the ring (A records only, the DERP transport is IPv4 for now).
using ResolveIpv4Callback = std::function<void(Result<dojio::Ipv4Endpoint>)>;

void resolve_ipv4(dojio::RingEngine& ring, std::string_view host, std::uint16_t port, ResolveIpv4Callback callback,
                  std::pmr::memory_resource* resource = default_resource());

/// Resolves every STUN endpoint of a DERP region (default port 3478, `-1`
/// skipped, STUN-only nodes included). Host names without an IPv4 literal are
/// resolved through kiwaii's DNS resolver, so a DERP map node that only carries
/// a HostName still yields a usable STUN server for reflexive endpoints.
using StunServersCallback = std::function<void(std::vector<IpEndpoint>)>;

void resolve_stun_servers(dojio::RingEngine& ring, const DerpRegion& region, StunServersCallback callback,
                          std::pmr::memory_resource* resource = default_resource());

} // namespace tailpeer::detail
