#pragma once

#include <array>
#include <cstdint>
#include <set>
#include <span>

#include <dojio/socket.hpp>
#include <tailpeer/addr.hpp>
#include <tailpeer/error.hpp>
#include <tailpeer/pmr.hpp>

namespace tailpeer {

inline constexpr std::uint8_t k_ipv6_next_tcp = 6;
inline constexpr std::uint8_t k_ipv6_next_udp = 17;

struct PortRange {
  std::uint16_t first = 0;
  std::uint16_t last = 65535;
};

/// Parsed view of an IPv6 packet (no extension headers).
struct Ipv6Packet {
  dojio::Ipv6Endpoint source{};
  dojio::Ipv6Endpoint destination{};
  std::uint8_t next_header = 0;
  std::uint8_t hop_limit = 0;
  std::uint16_t payload_length = 0;
  std::span<const std::uint8_t> payload;
};

/// Parses an IPv6 packet and returns its header fields and payload slice.
[[nodiscard]] Result<Ipv6Packet> parse_ipv6_packet(std::span<const std::uint8_t> packet);

/// Extracts the destination port from a TCP or UDP payload.
[[nodiscard]] Result<std::uint16_t> ipv6_destination_port(const Ipv6Packet& packet);

/// Inbound packet filter matching the tailcat rules.
class PacketFilter {
public:
  PacketFilter() = default;

  void set_server_ula(dojio::Ipv6Endpoint address) noexcept { server_ula_ = address; }
  void set_served_tcp_ranges(PmrVector<PortRange> ranges) { served_tcp_ranges = std::move(ranges); }
  void set_served_udp_ranges(PmrVector<PortRange> ranges) { served_udp_ranges = std::move(ranges); }
  void add_listener_port(std::uint16_t port) { listener_ports.insert(port); }
  void remove_listener_port(std::uint16_t port) { listener_ports.erase(port); }
  void set_exit_node_enabled(bool enabled) noexcept { exit_node_enabled = enabled; }

  [[nodiscard]] bool admits(std::span<const std::uint8_t> packet) const;

  [[nodiscard]] static bool is_nat64(std::span<const std::uint8_t, 16> address) noexcept;

  PmrVector<PortRange> served_tcp_ranges{};
  PmrVector<PortRange> served_udp_ranges{};
  std::set<std::uint16_t> listener_ports{};
  bool exit_node_enabled = false;

private:
  dojio::Ipv6Endpoint server_ula_{};
};

} // namespace tailpeer
