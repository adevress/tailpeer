#include "host_resolve.hpp"

#include <algorithm>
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

std::optional<dojio::Ipv6Endpoint> literal_ipv6(std::string_view host, std::uint16_t port) {
  if (host.size() >= 2U && host.front() == '[' && host.back() == ']') {
    host = host.substr(1U, host.size() - 2U);
  }
  if (auto literal = dojio::Ipv6Endpoint::parse(host, port)) {
    return *literal;
  }
  return std::nullopt;
}

bool is_zero_v6(const std::array<std::uint8_t, 16>& bytes) noexcept {
  for (const auto b : bytes) {
    if (b != 0U) {
      return false;
    }
  }
  return true;
}

void append_unique_endpoint(std::vector<IpEndpoint>& out, const IpEndpoint& endpoint) {
  if (std::find(out.begin(), out.end(), endpoint) == out.end()) {
    out.push_back(endpoint);
  }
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

void collect_region_stun_servers(const DerpRegion& region, std::vector<IpEndpoint>& servers, std::uint64_t& node_count,
                                 std::pmr::memory_resource* resource) {
  for (const auto& node : region.nodes) {
    if (node_count >= k_max_stun_nodes) {
      break;
    }
    if (node.stun_port < 0 || node.stun_port > 65535) {
      continue;
    }
    const auto port = static_cast<std::uint16_t>(node.stun_port == 0 ? k_default_stun_port : node.stun_port);
    bool added_literal = false;
    if (node_has_ipv4(node)) {
      if (auto literal = dojio::Ipv4Endpoint::parse(node.ipv4, port)) {
        append_unique_endpoint(servers, IpEndpoint{*literal});
        added_literal = true;
      }
    }
    if (node_has_ipv6(node)) {
      if (auto literal = literal_ipv6(node.ipv6, port)) {
        append_unique_endpoint(servers, IpEndpoint{*literal});
        added_literal = true;
      }
    }
    if (added_literal) {
      node_count += 1U;
      continue;
    }
    if (node.host_name.empty()) {
      continue;
    }
    node_count += 1U;
    if (auto literal = literal_ipv4(node.host_name, port)) {
      append_unique_endpoint(servers, IpEndpoint{*literal});
      continue;
    }
    if (auto literal = literal_ipv6(node.host_name, port)) {
      append_unique_endpoint(servers, IpEndpoint{*literal});
      continue;
    }
    auto resolved = resolve_endpoints(node.host_name, port, resource);
    if (!resolved) {
      // One unresolvable STUN host must not hide the other servers of the region.
      log(LogLevel::Debug, "stun: skipping unresolvable STUN host {}: {}", node.host_name, resolved.error().message);
      continue;
    }
    for (const auto& endpoint : *resolved) {
      append_unique_endpoint(servers, endpoint);
    }
  }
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

Result<dojio::Ipv6Endpoint> resolve_ipv6(std::string_view host, std::uint16_t port,
                                         std::pmr::memory_resource* resource) {
  if (host.empty()) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidAddress, "empty host name"));
  }
  if (const auto literal = literal_ipv6(host, port)) {
    return *literal;
  }
  if (host == "localhost") {
    return dojio::Ipv6Endpoint::loopback(port);
  }

  const std::pmr::string host_name{host, resource};
  auto resolver = make_resolver(host_name);
  if (!resolver) {
    return tl::unexpected(resolver.error());
  }
  auto answer = resolver->resolve(host_name, kiwaii::dns::RecordType::Aaaa);
  if (!answer) {
    return tl::unexpected(from_dojio_error(answer.error(), fmt::format("DNS AAAA lookup of '{}' failed", host_name),
                                           ErrorOpcode::DnsFailure));
  }
  for (const auto& record : *answer) {
    if (record.type != kiwaii::dns::RecordType::Aaaa) {
      continue;
    }
    const auto* aaaa_record = std::get_if<kiwaii::dns::AaaaRecord>(&record.data);
    if (aaaa_record != nullptr && !is_zero_v6(aaaa_record->address)) {
      return dojio::Ipv6Endpoint{aaaa_record->address, port};
    }
  }
  return tl::unexpected(
      make_error(ErrorOpcode::DnsFailure, fmt::format("DNS lookup of '{}' returned no IPv6 address", host_name)));
}

Result<std::vector<IpEndpoint>> resolve_endpoints(std::string_view host, std::uint16_t port,
                                                  std::pmr::memory_resource* resource) {
  if (host.empty()) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidAddress, "empty host name"));
  }
  if (const auto literal4 = dojio::Ipv4Endpoint::parse(host, port)) {
    return std::vector<IpEndpoint>{*literal4};
  }
  if (const auto literal6 = literal_ipv6(host, port)) {
    return std::vector<IpEndpoint>{*literal6};
  }
  if (host == "localhost") {
    return std::vector<IpEndpoint>{dojio::Ipv4Endpoint::loopback(port), dojio::Ipv6Endpoint::loopback(port)};
  }

  std::vector<IpEndpoint> out;
  TailpeerError last_error =
      make_error(ErrorOpcode::DnsFailure, fmt::format("DNS lookup of '{}' returned no addresses", host));
  if (auto v4 = resolve_ipv4(host, port, resource); v4) {
    append_unique_endpoint(out, IpEndpoint{*v4});
  } else {
    last_error = v4.error();
  }
  if (auto v6 = resolve_ipv6(host, port, resource); v6) {
    append_unique_endpoint(out, IpEndpoint{*v6});
  } else if (out.empty()) {
    last_error = v6.error();
  }
  if (out.empty()) {
    return tl::unexpected(last_error);
  }
  return out;
}

Result<std::vector<IpEndpoint>> resolve_stun_servers(const DerpRegion& region, std::pmr::memory_resource* resource) {
  std::vector<IpEndpoint> servers;
  std::uint64_t node_count = 0;
  collect_region_stun_servers(region, servers, node_count, resource);
  return servers;
}

Result<std::vector<IpEndpoint>> resolve_stun_servers_with_map(const DerpRegion& region, const DerpMap* map,
                                                              std::pmr::memory_resource* resource) {
  std::vector<IpEndpoint> servers;
  std::uint64_t node_count = 0;
  collect_region_stun_servers(region, servers, node_count, resource);

  if (map == nullptr) {
    return servers;
  }
  // Ensure at least two distinct IPv4 STUN servers when available in the map so
  // Magicsock can detect MappingVariesByDestIP (symmetric NAT) and port stride.
  auto count_distinct_v4 = [&servers]() {
    std::vector<std::uint32_t> ips;
    for (const auto& ep : servers) {
      if (const auto* v4 = std::get_if<dojio::Ipv4Endpoint>(&ep)) {
        if (std::find(ips.begin(), ips.end(), v4->address) == ips.end()) {
          ips.push_back(v4->address);
        }
      }
    }
    return ips.size();
  };
  if (count_distinct_v4() >= 2U) {
    return servers;
  }
  for (const auto& [other_id, other_region] : map->regions) {
    if (other_id == region.region_id) {
      continue;
    }
    collect_region_stun_servers(other_region, servers, node_count, resource);
    if (count_distinct_v4() >= 2U) {
      break;
    }
  }
  return servers;
}

} // namespace tailpeer::detail
