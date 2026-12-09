#include <tailpeer/filter.hpp>

#include <algorithm>

namespace tailpeer {
namespace {

constexpr std::uint8_t k_next_header_tcp = 6;
constexpr std::uint8_t k_next_header_udp = 17;
constexpr std::uint8_t k_next_header_ipv6 = 41;
constexpr std::uint8_t k_next_header_fragment = 44;

bool port_in_ranges(std::uint16_t port, std::span<const PortRange> ranges) {
  for (const auto& range : ranges) {
    if (port >= range.first && port <= range.last) {
      return true;
    }
  }
  return false;
}

/// True for IPv4 addresses that must never be an exit-node destination:
/// unspecified, private, loopback, link-local/metadata, CGNAT, benchmarking or
/// reserved/multicast space (H-08).
bool is_blocked_v4(std::uint32_t v4) noexcept {
  const auto a = static_cast<std::uint8_t>((v4 >> 24U) & 0xFFU);
  const auto b = static_cast<std::uint8_t>((v4 >> 16U) & 0xFFU);
  if (a == 0U || a == 10U || a == 127U || a >= 224U) {
    return true;
  }
  if (a == 100U && b >= 64U && b <= 127U) {
    return true; // 100.64.0.0/10 CGNAT
  }
  if (a == 169U && b == 254U) {
    return true; // 169.254.0.0/16 link-local (incl. 169.254.169.254 metadata)
  }
  if (a == 172U && b >= 16U && b <= 31U) {
    return true; // 172.16.0.0/12
  }
  if (a == 192U && (b == 168U || b == 0U)) {
    return true; // 192.168.0.0/16, 192.0.0.0/24, 192.0.2.0/24
  }
  if (a == 198U && (b == 18U || b == 19U)) {
    return true; // benchmarking
  }
  return false;
}

/// True when an exit-node destination must be denied: loopback, unspecified,
/// link-local, ULA, multicast, or a NAT64 / IPv4-mapped private address (H-08).
bool is_blocked_exit_destination(std::span<const std::uint8_t, 16> addr) noexcept {
  bool all_zero = true;
  for (const auto byte : addr) {
    if (byte != 0U) {
      all_zero = false;
      break;
    }
  }
  if (all_zero) {
    return true; // ::
  }
  if (addr[0] == 0xFEU && (addr[1] & 0xC0U) == 0x80U) {
    return true; // fe80::/10 link-local
  }
  if ((addr[0] & 0xFEU) == 0xFCU) {
    return true; // fc00::/7 ULA
  }
  if (addr[0] == 0xFFU) {
    return true; // ff00::/8 multicast
  }
  bool loopback6 = true;
  for (std::size_t i = 0; i < 15U; i += 1U) {
    if (addr[i] != 0U) {
      loopback6 = false;
      break;
    }
  }
  if (loopback6 && addr[15] == 1U) {
    return true; // ::1
  }
  const auto v4_of = [&addr](std::size_t offset) noexcept -> std::uint32_t {
    return (static_cast<std::uint32_t>(addr[offset]) << 24U) | (static_cast<std::uint32_t>(addr[offset + 1U]) << 16U) |
           (static_cast<std::uint32_t>(addr[offset + 2U]) << 8U) | static_cast<std::uint32_t>(addr[offset + 3U]);
  };
  bool mapped = true;
  for (std::size_t i = 0; i < 10U; i += 1U) {
    if (addr[i] != 0U) {
      mapped = false;
      break;
    }
  }
  if (mapped && addr[10] == 0xFFU && addr[11] == 0xFFU) {
    return is_blocked_v4(v4_of(12U)); // ::ffff:a.b.c.d
  }
  if (PacketFilter::is_nat64(addr)) {
    return is_blocked_v4(v4_of(12U)); // 64:ff9b::/96
  }
  return false;
}

} // namespace

Result<Ipv6Packet> parse_ipv6_packet(std::span<const std::uint8_t> data) {
  if (data.size() < 40) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "IPv6 packet too short"));
  }
  const std::uint8_t version = static_cast<std::uint8_t>(data[0] >> 4U);
  if (version != 6) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "not an IPv6 packet"));
  }
  Ipv6Packet packet;
  packet.payload_length = static_cast<std::uint16_t>((static_cast<std::uint16_t>(data[4]) << 8U) | data[5]);
  packet.next_header = data[6];
  packet.hop_limit = data[7];
  std::copy(data.begin() + 8, data.begin() + 24, packet.source.address.begin());
  std::copy(data.begin() + 24, data.begin() + 40, packet.destination.address.begin());
  const std::size_t total = 40U + packet.payload_length;
  if (data.size() < total) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "truncated IPv6 payload"));
  }
  packet.payload = data.subspan(40, packet.payload_length);
  return packet;
}

Result<std::uint16_t> ipv6_destination_port(const Ipv6Packet& packet) {
  if (packet.next_header != k_next_header_tcp && packet.next_header != k_next_header_udp) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "unsupported IPv6 next header"));
  }
  if (packet.payload.size() < 4) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "truncated transport header"));
  }
  return static_cast<std::uint16_t>((static_cast<std::uint16_t>(packet.payload[2]) << 8U) | packet.payload[3]);
}

bool PacketFilter::admits(std::span<const std::uint8_t> packet) const {
  const auto parsed = parse_ipv6_packet(packet);
  if (!parsed) {
    return false;
  }
  const auto port = ipv6_destination_port(*parsed);
  if (!port) {
    return false;
  }
  const bool is_tcp = parsed->next_header == k_ipv6_next_tcp;
  const bool is_udp = parsed->next_header == k_ipv6_next_udp;
  const bool to_server =
      std::equal(parsed->destination.address.begin(), parsed->destination.address.end(), server_ula_.address.begin());
  if (to_server) {
    // Port ranges are protocol-specific: a TCP-only port must not admit UDP and
    // vice versa (H-08).
    if ((is_tcp && port_in_ranges(*port, served_tcp_ranges)) || (is_udp && port_in_ranges(*port, served_udp_ranges))) {
      return true;
    }
    for (const auto listener_port : listener_ports) {
      if (*port == listener_port) {
        return true;
      }
    }
    return false;
  }
  if (exit_node_enabled) {
    // Never forward to loopback, link-local/metadata, private or ULA space
    // (H-08).
    return !is_blocked_exit_destination(parsed->destination.address);
  }
  return false;
}

bool PacketFilter::is_nat64(std::span<const std::uint8_t, 16> address) noexcept {
  static constexpr std::array<std::uint8_t, 12> prefix = {0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0};
  return std::equal(prefix.begin(), prefix.end(), address.begin());
}

} // namespace tailpeer
