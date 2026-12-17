#pragma once

/// Direct-style DNS resolution helpers used by the relay/DERP map fetch.

#include <cstdint>
#include <memory_resource>
#include <string_view>
#include <vector>

#include <dojio/socket.hpp>

#include <tailpeer/addr.hpp>
#include <tailpeer/derp_map.hpp>
#include <tailpeer/error.hpp>
#include <tailpeer/pmr.hpp>

namespace tailpeer::detail {

/// Resolves host to an IPv4 endpoint (literal, localhost, or kiwaii DNS).
[[nodiscard]] Result<dojio::Ipv4Endpoint> resolve_ipv4(std::string_view host, std::uint16_t port,
                                                       std::pmr::memory_resource* resource = default_resource());

/// Resolves the STUN servers advertised by a DERP region (skipping stun_port ==
/// -1, defaulting 0 to 3478). Caps the number of probed nodes.
[[nodiscard]] Result<std::vector<IpEndpoint>>
resolve_stun_servers(const DerpRegion& region, std::pmr::memory_resource* resource = default_resource());

} // namespace tailpeer::detail
