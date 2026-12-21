#include <tailpeer/filter.hpp>

#include <algorithm>
#include <array>

namespace tailpeer {
namespace {

constexpr std::uint8_t k_next_header_tcp = 6;
constexpr std::uint8_t k_next_header_udp = 17;

bool port_in_ranges(std::uint16_t port, std::span<const PortRange> ranges) {
  for (const auto& range : ranges) {
    if (port >= range.first && port <= range.last) {
      return true;
    }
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
  const bool to_server =
      std::equal(parsed->destination.address.begin(), parsed->destination.address.end(), server_ula_.address.begin());
  if (to_server) {
    if (parsed->next_header == k_next_header_tcp && port_in_ranges(*port, served_tcp_ranges)) {
      return true;
    }
    if (parsed->next_header == k_next_header_udp && port_in_ranges(*port, served_udp_ranges)) {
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
    return true;
  }
  return false;
}

bool PacketFilter::is_nat64(std::span<const std::uint8_t, 16> address) noexcept {
  static constexpr std::array<std::uint8_t, 12> prefix = {0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0};
  return std::equal(prefix.begin(), prefix.end(), address.begin());
}

} // namespace tailpeer
