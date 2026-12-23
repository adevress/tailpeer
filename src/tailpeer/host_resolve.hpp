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

/// Resolves host to an IPv6 endpoint (literal, localhost, or kiwaii DNS AAAA).
[[nodiscard]] Result<dojio::Ipv6Endpoint> resolve_ipv6(std::string_view host, std::uint16_t port,
                                                       std::pmr::memory_resource* resource = default_resource());

/// Resolves host to all usable IPv4 and IPv6 endpoints (literals or DNS A/AAAA).
[[nodiscard]] Result<std::vector<IpEndpoint>>
resolve_endpoints(std::string_view host, std::uint16_t port, std::pmr::memory_resource* resource = default_resource());

/// Resolves both IPv4 and IPv6 STUN servers advertised by a DERP region
/// (skipping stun_port == -1, defaulting 0 to 3478). Caps the number of probed nodes.
[[nodiscard]] Result<std::vector<IpEndpoint>>
resolve_stun_servers(const DerpRegion& region, std::pmr::memory_resource* resource = default_resource());

/// Resolves STUN servers for the selected region plus up to one secondary region
/// from `map` (when available) so Magicsock can detect Endpoint-Dependent Mapping
/// (MappingVariesByDestIP) across >= 2 distinct STUN IPs.
[[nodiscard]] Result<std::vector<IpEndpoint>>
resolve_stun_servers_with_map(const DerpRegion& region, const DerpMap* map,
                              std::pmr::memory_resource* resource = default_resource());

} // namespace tailpeer::detail
