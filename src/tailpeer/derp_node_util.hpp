#pragma once

#include <string>

#include <tailpeer/addr.hpp>

namespace tailpeer::detail {

/// The production DERP map uses the sentinel string "none" for the IPv4 field
/// of IPv6-only nodes (tailcfg.DERPNode.IPv4). Treat it as absent so callers
/// fall back to HostName instead of trying to resolve a host literally named
/// "none".
[[nodiscard]] inline bool node_has_ipv4(const DerpNode& node) { return !node.ipv4.empty() && node.ipv4 != "none"; }

/// Host used for dialing a DERP node: the IPv4 literal when usable, else the
/// DNS name.
[[nodiscard]] inline std::string node_transport_host(const DerpNode& node) {
  return node_has_ipv4(node) ? node.ipv4 : node.host_name;
}

} // namespace tailpeer::detail
