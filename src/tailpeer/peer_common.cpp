#include "peer_common.hpp"

#include <algorithm>
#include <string>
#include <string_view>
#include <utility>

#include <tailpeer/disco.hpp>

#include "derp_node_util.hpp"
#include "log.hpp"

namespace tailpeer::detail {

bool is_disco_payload(const PmrVector<std::uint8_t>& payload) noexcept {
  return payload.size() >= 6U && std::equal(std::begin(k_disco_magic), std::end(k_disco_magic), payload.begin());
}

RelayNode relay_node_for(const DerpNode& node) {
  RelayNode out;
  out.host = node_transport_host(node);
  if (node_has_ipv6(node) && out.host != node.ipv6) {
    out.ipv6_host = node.ipv6;
  }
  out.port = (node.derp_port > 0 && node.derp_port <= 65535) ? static_cast<std::uint16_t>(node.derp_port)
                                                             : k_default_derp_port;
  if (!node.cert_name.empty()) {
    out.tls_name = node.cert_name;
  } else {
    out.tls_name = node.host_name.empty() ? out.host : node.host_name;
  }
  out.insecure_for_tests = node.insecure_for_tests;
  return out;
}

Result<DerpRelayClient> connect_relay(const DerpRegion& region, const NodePrivate& key, std::string_view role,
                                      std::pmr::memory_resource* resource, dojio::effio::Switch& sw) {
  std::vector<RelayNode> candidates;
  for (const auto& node : region.nodes) {
    if (node.stun_only) {
      continue;
    }
    RelayNode relay_node = relay_node_for(node);
    if (!relay_node.host.empty()) {
      candidates.push_back(std::move(relay_node));
    }
  }
  if (candidates.empty()) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidAddress, "selected DERP region has no relay node"));
  }
  TailpeerError last_error = make_error(ErrorOpcode::IoFailure, "cannot connect to any DERP relay");
  for (const auto& node : candidates) {
    DerpRelayClient relay(key, node, resource);
    auto connected = relay.connect(sw);
    if (connected) {
      return relay;
    }
    last_error = connected.error();
    log(LogLevel::Warn, "{}: DERP relay attempt failed: {}", role, last_error.message);
  }
  return tl::unexpected(last_error);
}

} // namespace tailpeer::detail
