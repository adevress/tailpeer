#pragma once

#include <string>

#include <tailpeer/addr.hpp>

namespace tailpeer::detail {

/// The production DERP map uses the sentinel string "none" for the IPv4 field
/// of IPv6-only nodes (tailcfg.DERPNode.IPv4). Treat it as absent so callers
/// fall back to HostName instead of trying to resolve a host literally named
/// "none".
[[nodiscard]] inline bool node_has_ipv4(const DerpNode& node) { return !node.ipv4.empty() && node.ipv4 != "none"; }

/// The production DERP map uses the sentinel string "none" for the IPv6 field
/// of IPv4-only nodes (tailcfg.DERPNode.IPv6).
[[nodiscard]] inline bool node_has_ipv6(const DerpNode& node) { return !node.ipv6.empty() && node.ipv6 != "none"; }

/// Host used for dialing a DERP node: the IPv4 literal when usable, else the
/// IPv6 literal, else the DNS name.
[[nodiscard]] inline std::string node_transport_host(const DerpNode& node) {
  if (node_has_ipv4(node)) {
    return node.ipv4;
  }
  if (node_has_ipv6(node)) {
    return node.ipv6;
  }
  return node.host_name;
}

} // namespace tailpeer::detail
