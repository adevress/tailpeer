#include <tailpeer/meow.hpp>

#include <algorithm>

namespace tailpeer {

bool is_meow_packet(std::span<const std::uint8_t> packet) noexcept {
  return packet.size() >= 4U && std::equal(std::begin(k_meow_magic), std::end(k_meow_magic), packet.begin());
}

bool is_meowed_packet(std::span<const std::uint8_t> packet) noexcept {
  return packet.size() >= 5U && is_meow_packet(packet) && packet[4] == k_meow_type_pong;
}

PmrVector<std::uint8_t> encode_meow_ping(const NodePublic& node, const DiscoPublic& disco,
                                         std::pmr::memory_resource* resource) {
  PmrVector<std::uint8_t> out(resource);
  out.reserve(k_meowed_size + 32U + 32U);
  out.insert(out.end(), std::begin(k_meow_magic), std::end(k_meow_magic));
  out.push_back(k_meow_type_ping);
  const auto node_raw = node.raw();
  const auto disco_raw = disco.raw();
  out.insert(out.end(), node_raw.begin(), node_raw.end());
  out.insert(out.end(), disco_raw.begin(), disco_raw.end());
  return out;
}

PmrVector<std::uint8_t> encode_meowed(std::pmr::memory_resource* resource) {
  PmrVector<std::uint8_t> out(resource);
  out.reserve(k_meowed_size);
  out.insert(out.end(), std::begin(k_meow_magic), std::end(k_meow_magic));
  out.push_back(k_meow_type_pong);
  return out;
}

Result<MeowPing> parse_meow_ping(std::span<const std::uint8_t> packet) {
  if (packet.size() < 69U) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "meow ping too short"));
  }
  if (!is_meow_packet(packet)) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "not a meow packet"));
  }
  if (packet[4] != k_meow_type_ping) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "not a meow ping"));
  }
  KeyBytes node_bytes{};
  KeyBytes disco_bytes{};
  std::copy(packet.begin() + 5, packet.begin() + 5 + 32, node_bytes.begin());
  std::copy(packet.begin() + 37, packet.begin() + 37 + 32, disco_bytes.begin());
  const DiscoPublic disco{disco_bytes};
  if (disco.is_zero()) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "meow ping has zero disco key"));
  }
  return MeowPing{NodePublic{node_bytes}, disco};
}

} // namespace tailpeer
