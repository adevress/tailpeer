#include "host_resolve.hpp"

#include <cstdint>
#include <memory_resource>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <dojio/error.hpp>
#include <dojio/result.hpp>
#include <fmt/format.h>

#include <kiwaii/dns/message.hpp>
#include <kiwaii/dns/resolver.hpp>

#include "derp_node_util.hpp"
#include "log.hpp"
#include "net_util.hpp"

namespace tailpeer::detail {
namespace {

/// STUN port of a DERP node that leaves STUNPort unset (tailcfg default).
constexpr std::int32_t k_default_stun_port = 3478;

/// A DERP region has a handful of nodes in practice; cap the list so a hostile
/// (or corrupted) DERP map cannot make resolution run without bound.
constexpr std::uint64_t k_max_stun_nodes = 64;

/// Parses a dotted-quad IPv4 literal or the "localhost" shorthand; nullopt when
/// the host really needs a DNS lookup.
std::optional<dojio::Ipv4Endpoint> literal_ipv4(std::string_view host, std::uint16_t port) {
  if (auto literal = dojio::Ipv4Endpoint::parse(host, port)) {
    return *literal;
  }
  if (host == "localhost") {
    return dojio::Ipv4Endpoint::loopback(port);
  }
  return std::nullopt;
}

/// Creates the kiwaii DNS resolver, mapping its error to a tailpeer one.
Result<kiwaii::dns::Resolver> make_resolver(std::string_view host_name) {
  auto resolver = kiwaii::dns::Resolver::create();
  if (!resolver) {
    return tl::unexpected(from_dojio_error(
        resolver.error(), fmt::format("cannot create the DNS resolver for '{}'", host_name), ErrorOpcode::DnsFailure));
  }
  return std::move(*resolver);
}

} // namespace

Result<dojio::Ipv4Endpoint> resolve_ipv4(std::string_view host, std::uint16_t port,
                                         std::pmr::memory_resource* resource) {
  if (host.empty()) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidAddress, "empty host name"));
  }
  if (const auto literal = literal_ipv4(host, port)) {
    return *literal;
  }

  const std::pmr::string host_name{host, resource};
  auto resolver = make_resolver(host_name);
  if (!resolver) {
    return tl::unexpected(resolver.error());
  }
  auto answer = resolver->resolve(host_name, kiwaii::dns::RecordType::A);
  if (!answer) {
    return tl::unexpected(
        from_dojio_error(answer.error(), fmt::format("DNS lookup of '{}' failed", host_name), ErrorOpcode::DnsFailure));
  }
  for (const auto& record : *answer) {
    if (record.type != kiwaii::dns::RecordType::A) {
      continue;
    }
    const auto* a_record = std::get_if<kiwaii::dns::ARecord>(&record.data);
    if (a_record != nullptr && a_record->address != 0U) {
      return dojio::Ipv4Endpoint{a_record->address, port};
    }
  }
  return tl::unexpected(
      make_error(ErrorOpcode::DnsFailure, fmt::format("DNS lookup of '{}' returned no IPv4 address", host_name)));
}

Result<std::vector<IpEndpoint>> resolve_stun_servers(const DerpRegion& region, std::pmr::memory_resource* resource) {
  std::vector<IpEndpoint> servers;
  std::uint64_t node_count = 0;
  for (const auto& node : region.nodes) {
    if (node_count >= k_max_stun_nodes) {
      break;
    }
    if (node.stun_port < 0 || node.stun_port > 65535) {
      continue;
    }
    const auto port = static_cast<std::uint16_t>(node.stun_port == 0 ? k_default_stun_port : node.stun_port);
    const std::string host = node_transport_host(node);
    if (host.empty()) {
      continue;
    }
    node_count += 1;
    if (auto literal = dojio::Ipv4Endpoint::parse(host, port)) {
      servers.emplace_back(*literal);
      continue;
    }
    if (auto literal = dojio::Ipv6Endpoint::parse(host, port)) {
      servers.emplace_back(*literal);
      continue;
    }
    auto resolved = resolve_ipv4(host, port, resource);
    if (!resolved) {
      // One unresolvable STUN host must not hide the other servers of the region.
      log(LogLevel::Debug, "stun: skipping unresolvable STUN host {}: {}", host, resolved.error().message);
      continue;
    }
    servers.emplace_back(*resolved);
  }
  return servers;
}

} // namespace tailpeer::detail
