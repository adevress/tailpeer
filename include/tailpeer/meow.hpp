#pragma once

#include <cstddef>
#include <cstdint>
#include <memory_resource>
#include <span>

#include <tailpeer/key.hpp>
#include <tailpeer/pmr.hpp>

namespace tailpeer {

inline constexpr std::uint8_t k_meow_magic[4] = {'m', 'e', 'o', 'w'};
inline constexpr std::uint8_t k_meow_type_ping = 0x01;
inline constexpr std::uint8_t k_meow_type_pong = 0x02;
inline constexpr std::size_t k_meow_ping_size = 69;
inline constexpr std::size_t k_meowed_size = 5;

/// True when the packet starts with the 4-byte "meow" magic.
[[nodiscard]] bool is_meow_packet(std::span<const std::uint8_t> packet) noexcept;

/// True when the packet is a server "meowed" acknowledgment (>= 5 bytes).
[[nodiscard]] bool is_meowed_packet(std::span<const std::uint8_t> packet) noexcept;

/// Encodes a 69-byte client MeowPing.
[[nodiscard]] PmrVector<std::uint8_t> encode_meow_ping(const NodePublic& node, const DiscoPublic& disco,
                                                       std::pmr::memory_resource* resource = default_resource());

/// Encodes a 5-byte server Meowed packet.
[[nodiscard]] PmrVector<std::uint8_t> encode_meowed(std::pmr::memory_resource* resource = default_resource());

struct MeowPing {
  NodePublic node_public{};
  DiscoPublic disco_public{};
};

/// Parses a MeowPing. Rejects short packets, wrong message type, and a
/// zero DiscoPublic key. Trailing bytes are ignored.
[[nodiscard]] Result<MeowPing> parse_meow_ping(std::span<const std::uint8_t> packet);

} // namespace tailpeer
