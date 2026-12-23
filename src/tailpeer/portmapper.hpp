#pragma once

/// Async router port-mapping client supporting PCP (RFC 6887), NAT-PMP
/// (RFC 6886), and hardened UPnP IGD v1/v2 on top of dojio::effio.
///
/// Security invariants:
/// - PCP / NAT-PMP responses are accepted only from the discovered default
///   gateway IP and port 5351 (and PCP validates the 96-bit random nonce).
/// - UPnP SSDP LOCATION URLs are strictly pinned to http://<gateway-ip>:<port>/...
///   with no DNS resolution, no redirects, bounded response bodies (<= 64 KiB),
///   and a non-expanding XML scanner (immune to XXE / entity expansion).

#include <array>
#include <chrono>
#include <cstdint>
#include <memory_resource>
#include <optional>
#include <string>

#include <dojio/socket.hpp>
#include <tailpeer/error.hpp>
#include <tailpeer/pmr.hpp>

namespace tailpeer::detail {

enum class PortMapProtocol : std::uint8_t {
  None = 0,
  Pcp = 1,
  NatPmp = 2,
  UpnpIgd = 3,
};

struct PortMapping {
  PortMapProtocol protocol = PortMapProtocol::None;
  dojio::Ipv4Endpoint external{};
  dojio::Ipv4Endpoint internal{};
  dojio::Ipv4Endpoint gateway{};
  std::chrono::steady_clock::time_point good_until{};
  std::chrono::steady_clock::time_point renew_after{};
  std::array<std::uint8_t, 12> pcp_nonce{};
  std::string upnp_control_path{};
  std::string upnp_service_type{};
  std::uint16_t upnp_http_port = 0;
};

struct GatewayInfo {
  std::uint32_t gateway_ip = 0; // host byte order
  std::uint32_t local_ip = 0;   // host byte order
};

struct PortMapperOptions {
  bool disable_upnp = false;
  /// Test overrides: bypass /proc/net/route and target a local mock gateway.
  std::optional<GatewayInfo> test_gateway{};
  std::uint16_t pxp_port = 5351;
  std::optional<dojio::Ipv4Endpoint> test_ssdp_target{};
  std::chrono::nanoseconds probe_timeout = std::chrono::milliseconds{250};
  std::chrono::nanoseconds http_timeout = std::chrono::milliseconds{2000};
};

/// Discovers the Linux default IPv4 gateway and primary LAN IP via
/// /proc/net/route + getifaddrs(). Returns nullopt if no private/CGNAT default
/// gateway exists (e.g. cloud VM with public gateway or offline host).
[[nodiscard]] std::optional<GatewayInfo> discover_default_ipv4_gateway();

/// Validates a UPnP SSDP LOCATION URL against the expected gateway IP.
/// Rejects non-http schemes, DNS hostnames, mismatched IPs (SSRF), control
/// characters, and invalid ports.
struct ValidatedUpnpLocation {
  std::uint32_t host_ip = 0;
  std::uint16_t port = 0;
  std::string path{};
};

[[nodiscard]] std::optional<ValidatedUpnpLocation> validate_upnp_location(std::string_view location,
                                                                          std::uint32_t expected_gateway_ip);

/// Attempts to create (or renew) an inbound UDP port mapping for `local_port`
/// via PCP -> NAT-PMP -> UPnP IGD. Must be called inside a dojio::effio fiber.
[[nodiscard]] Result<PortMapping>
create_or_renew_port_mapping(std::uint16_t local_port, std::uint16_t suggested_external_port,
                             const PortMapperOptions& options = {}, const PortMapping* existing = nullptr,
                             std::pmr::memory_resource* resource = default_resource());

/// Sends a best-effort unmap (lifetime = 0 / DeletePortMapping) for `mapping`.
void release_port_mapping(const PortMapping& mapping, const PortMapperOptions& options = {},
                          std::pmr::memory_resource* resource = default_resource());

} // namespace tailpeer::detail
