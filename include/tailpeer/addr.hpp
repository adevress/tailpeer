#pragma once

#include <cstdint>
#include <memory_resource>
#include <string>
#include <string_view>

#include <variant>

#include <dojio/socket.hpp>
#include <tailpeer/error.hpp>
#include <tailpeer/key.hpp>
#include <tailpeer/pmr.hpp>

namespace tailpeer {

/// IPv4 or IPv6 endpoint, as used by NAT64/exit-node forwarding.
using IpEndpoint = std::variant<dojio::Ipv4Endpoint, dojio::Ipv6Endpoint>;

struct DerpMap;

/// One DERP relay node, mirroring the tailcfg.DERPNode subset used by tailcat.
struct DerpNode {
  std::string name;
  std::int64_t region_id = 0;
  std::string host_name;
  std::string cert_name;
  std::string ipv4;
  std::string ipv6;
  std::int32_t stun_port = 0;
  std::int32_t derp_port = 0;
  bool stun_only = false;
  bool insecure_for_tests = false;
};

/// One DERP region, mirroring tailcfg.DERPRegion.
struct DerpRegion {
  DerpRegion() = default;
  explicit DerpRegion(std::pmr::memory_resource* resource) : nodes(resource) {}

  std::int64_t region_id = 0;
  std::string region_code;
  std::string region_name;
  PmrVector<DerpNode> nodes;
};

/// Connection information carried by a "tc..." address.
struct ConnInfo {
  ConnInfo() = default;
  explicit ConnInfo(std::pmr::memory_resource* resource) : region(resource) {}

  NodePublic server_public{};
  DiscoPublic server_disco_public{};
  PresharedKey preshared_key{};
  bool hybrid = false;
  PmrVector<DerpRegion> region;
  std::int64_t region_id = 0;

  /// Encodes this ConnInfo into a compact "tc..." Addr string.
  [[nodiscard]] std::string to_addr() const;
};

/// A Tailcat address: "tc" followed by unpadded base64url CBOR.
class Addr {
public:
  Addr() = default;
  explicit Addr(std::string raw) : raw_(std::move(raw)) {}

  [[nodiscard]] std::string_view view() const noexcept { return raw_; }
  [[nodiscard]] const std::string& str() const noexcept { return raw_; }
  [[nodiscard]] bool empty() const noexcept { return raw_.empty(); }

  [[nodiscard]] Result<ConnInfo> parse(std::pmr::memory_resource* resource = default_resource()) const;
  [[nodiscard]] Result<std::string> parse_raw_json(std::pmr::memory_resource* resource = default_resource()) const;

  /// Resolves an address against a DERP map.  Addresses that already embed a
  /// region are returned unchanged (matching Addr.Resolve in the Go library).
  [[nodiscard]] Result<Addr> resolve(const DerpMap& map) const;

  bool operator==(const Addr& other) const = default;

private:
  std::string raw_{};
};

/// Parses a "tc..." string into a ConnInfo.
[[nodiscard]] Result<ConnInfo> parse_addr(std::string_view text,
                                          std::pmr::memory_resource* resource = default_resource());

/// Decodes a "tc..." address and returns its raw wire form as JSON, for the
/// `tailpeer parse` subcommand.
[[nodiscard]] Result<std::string> parse_addr_raw_json(std::string_view text,
                                                      std::pmr::memory_resource* resource = default_resource());

/// Deterministic IPv6 ULA address (fd7a:115c:a1e0::/48) from a NodePublic key.
[[nodiscard]] dojio::Ipv6Endpoint tc_addr_for_key(const NodePublic& key, std::uint16_t port = 0) noexcept;

/// Renders an endpoint as "a.b.c.d:port" or "[x:x:...:x]:port" for logs and
/// error messages.
[[nodiscard]] std::string endpoint_to_string(const IpEndpoint& endpoint);

/// Maps an IPv4 endpoint into the 64:ff9b::/96 NAT64 prefix.
[[nodiscard]] dojio::Ipv6Endpoint nat64_addr(dojio::Ipv4Endpoint endpoint) noexcept;

/// Extracts an IPv4 endpoint from a NAT64 address, if the address is in the
/// 64:ff9b::/96 prefix.
[[nodiscard]] Result<dojio::Ipv4Endpoint> nat64_to_ipv4(dojio::Ipv6Endpoint endpoint) noexcept;

} // namespace tailpeer
