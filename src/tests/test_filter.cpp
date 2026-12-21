#include <doctest/doctest.h>

#include <array>
#include <cstdint>
#include <vector>

#include <tailpeer/filter.hpp>

using namespace tailpeer;

namespace {

std::vector<std::uint8_t> make_ipv6_tcp_packet(std::array<std::uint8_t, 16> destination, std::uint16_t port) {
  std::vector<std::uint8_t> packet(40U + 20U, 0);
  packet[0] = 0x60;
  packet[4] = 0;
  packet[5] = 20;
  packet[6] = k_ipv6_next_tcp;
  packet[7] = 64;
  for (std::size_t i = 0; i < 16; i += 1) {
    packet[8 + i] = static_cast<std::uint8_t>(0x10U + i);
    packet[24 + i] = destination[i];
  }
  packet[40 + 2] = static_cast<std::uint8_t>((port >> 8U) & 0xFFU);
  packet[40 + 3] = static_cast<std::uint8_t>(port & 0xFFU);
  return packet;
}

} // namespace

TEST_CASE("IPv6 parser extracts addresses and destination port") {
  std::array<std::uint8_t, 16> destination{};
  destination.fill(0x42);
  const auto packet = make_ipv6_tcp_packet(destination, 8080);
  const auto parsed = parse_ipv6_packet(packet);
  REQUIRE(parsed.has_value());
  CHECK(parsed->next_header == k_ipv6_next_tcp);
  CHECK(parsed->destination.address == destination);
  const auto port = ipv6_destination_port(*parsed);
  REQUIRE(port.has_value());
  CHECK(*port == 8080);
}

TEST_CASE("PacketFilter admits served and listener ports") {
  std::array<std::uint8_t, 16> destination{};
  destination.fill(0x42);
  dojio::Ipv6Endpoint server{};
  server.address = destination;
  PacketFilter filter;
  filter.set_server_ula(server);
  filter.set_served_tcp_ranges({PortRange{8000, 8100}});
  filter.add_listener_port(22);

  CHECK(filter.admits(make_ipv6_tcp_packet(destination, 8080)));
  CHECK(filter.admits(make_ipv6_tcp_packet(destination, 22)));
  CHECK_FALSE(filter.admits(make_ipv6_tcp_packet(destination, 9000)));

  // UDP packet to a TCP-only served port must be rejected, and vice versa.
  auto udp_8080 = make_ipv6_tcp_packet(destination, 8080);
  udp_8080[6] = k_ipv6_next_udp;
  CHECK_FALSE(filter.admits(udp_8080));

  filter.set_served_udp_ranges({PortRange{5000, 5010}});
  auto udp_5005 = make_ipv6_tcp_packet(destination, 5005);
  udp_5005[6] = k_ipv6_next_udp;
  CHECK(filter.admits(udp_5005));
  CHECK_FALSE(filter.admits(make_ipv6_tcp_packet(destination, 5005)));
}

TEST_CASE("PacketFilter allows exit-node traffic only when enabled") {
  std::array<std::uint8_t, 16> destination{};
  destination.fill(0x99);
  dojio::Ipv6Endpoint server{};
  server.address.fill(0x42);
  PacketFilter filter;
  filter.set_server_ula(server);
  CHECK_FALSE(filter.admits(make_ipv6_tcp_packet(destination, 443)));
  filter.set_exit_node_enabled(true);
  CHECK(filter.admits(make_ipv6_tcp_packet(destination, 443)));
}

TEST_CASE("PacketFilter recognizes the NAT64 prefix") {
  std::array<std::uint8_t, 16> address{};
  address[1] = 0x64;
  address[2] = 0xff;
  address[3] = 0x9b;
  CHECK(PacketFilter::is_nat64(address));
  address[0] = 1;
  CHECK_FALSE(PacketFilter::is_nat64(address));
}
