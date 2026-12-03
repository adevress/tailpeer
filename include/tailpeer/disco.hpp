#pragma once

#include <array>
#include <cstdint>
#include <memory_resource>
#include <span>

#include <dojio/socket.hpp>
#include <tailpeer/error.hpp>
#include <tailpeer/key.hpp>
#include <tailpeer/pmr.hpp>

namespace tailpeer {

inline constexpr std::uint8_t k_disco_magic[6] = {0x54, 0x53, 0xf0, 0x9f, 0x92, 0xac};
inline constexpr std::uint8_t k_disco_ping = 0x01;
inline constexpr std::uint8_t k_disco_pong = 0x02;
inline constexpr std::uint8_t k_disco_call_me_maybe = 0x03;
inline constexpr std::size_t k_disco_nonce_size = 24;
inline constexpr std::size_t k_disco_txid_size = 12;

using DiscoTxId = std::array<std::uint8_t, k_disco_txid_size>;
using DiscoNonce = std::array<std::uint8_t, k_disco_nonce_size>;

/// A 16-byte IPv6 address + 2-byte port entry used by Disco.
struct DiscoAddrPort {
  dojio::Ipv6Endpoint endpoint{};
  bool port_big_endian = true;
};

/// Decoded Disco message payloads.
struct DiscoPing {
  DiscoTxId tx_id{};
  NodePublic sender{};
};

struct DiscoPong {
  DiscoTxId tx_id{};
  dojio::Ipv6Endpoint source{};
  std::uint16_t port = 0;
  bool port_big_endian = false;
};

struct DiscoCallMeMaybe {
  DiscoCallMeMaybe() = default;
  explicit DiscoCallMeMaybe(std::pmr::memory_resource* resource) : endpoints(resource) {}

  PmrVector<dojio::Ipv6Endpoint> endpoints;
};

/// Encodes a Disco Ping sealed with NaCl crypto_box.
[[nodiscard]] Result<PmrVector<std::uint8_t>>
encode_disco_ping(const DiscoPrivate& sender_private, const DiscoPublic& peer_public, const NodePublic& sender_node,
                  const DiscoTxId& tx_id, std::pmr::memory_resource* resource = default_resource());

/// Encodes a Disco Pong sealed with NaCl crypto_box.
[[nodiscard]] Result<PmrVector<std::uint8_t>>
encode_disco_pong(const DiscoPrivate& sender_private, const DiscoPublic& peer_public, const DiscoTxId& tx_id,
                  dojio::Ipv6Endpoint source, std::pmr::memory_resource* resource = default_resource());

/// Encodes a CallMeMaybe carrying IPv6 endpoints (ports big-endian).
[[nodiscard]] Result<PmrVector<std::uint8_t>>
encode_disco_call_me_maybe(const DiscoPrivate& sender_private, const DiscoPublic& peer_public,
                           std::span<const dojio::Ipv6Endpoint> endpoints,
                           std::pmr::memory_resource* resource = default_resource());

/// In-place variants of the encoders above: they clear `out` and write the sealed
/// envelope into it, so a caller recycling packet buffers performs no allocation.
/// The wire format is byte-identical to the returning variants.
[[nodiscard]] Result<void> encode_disco_ping_into(PmrVector<std::uint8_t>& out, const DiscoPrivate& sender_private,
                                                  const DiscoPublic& peer_public, const NodePublic& sender_node,
                                                  const DiscoTxId& tx_id);
[[nodiscard]] Result<void> encode_disco_pong_into(PmrVector<std::uint8_t>& out, const DiscoPrivate& sender_private,
                                                  const DiscoPublic& peer_public, const DiscoTxId& tx_id,
                                                  dojio::Ipv6Endpoint source);
[[nodiscard]] Result<void> encode_disco_call_me_maybe_into(PmrVector<std::uint8_t>& out,
                                                           const DiscoPrivate& sender_private,
                                                           const DiscoPublic& peer_public,
                                                           std::span<const dojio::Ipv6Endpoint> endpoints,
                                                           std::pmr::memory_resource* resource = default_resource());

/// Decodes the common Disco envelope. The payload is returned in plaintext.
struct DiscoEnvelope {
  DiscoEnvelope() = default;
  explicit DiscoEnvelope(std::pmr::memory_resource* resource) : plaintext(resource) {}

  DiscoPublic sender{};
  DiscoNonce nonce{};
  PmrVector<std::uint8_t> plaintext;
};

[[nodiscard]] Result<DiscoEnvelope> decode_disco_envelope(const DiscoPrivate& receiver_private,
                                                          const DiscoPublic& sender_public,
                                                          std::span<const std::uint8_t> packet,
                                                          std::pmr::memory_resource* resource = default_resource());

/// Decodes a Ping from a plaintext Disco payload.
[[nodiscard]] Result<DiscoPing> decode_disco_ping(std::span<const std::uint8_t> plaintext);

/// Decodes a Pong from a plaintext Disco payload.
[[nodiscard]] Result<DiscoPong> decode_disco_pong(std::span<const std::uint8_t> plaintext);

/// Decodes a CallMeMaybe from a plaintext Disco payload.
[[nodiscard]] Result<DiscoCallMeMaybe>
decode_disco_call_me_maybe(std::span<const std::uint8_t> plaintext,
                           std::pmr::memory_resource* resource = default_resource());

} // namespace tailpeer
