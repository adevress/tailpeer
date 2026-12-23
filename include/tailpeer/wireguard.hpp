#pragma once

#include <array>
#include <cstdint>
#include <memory_resource>
#include <span>

#include <tailpeer/error.hpp>
#include <tailpeer/key.hpp>
#include <tailpeer/pmr.hpp>

namespace tailpeer {

inline constexpr std::size_t k_wg_initiation_size = 148;
inline constexpr std::size_t k_wg_response_size = 92;
inline constexpr std::size_t k_wg_cookie_reply_size = 64;
inline constexpr std::size_t k_wg_transport_header_size = 16;
inline constexpr std::size_t k_wg_tag_size = 16;

using WgKey = std::array<std::uint8_t, 32>;

/// Derives the WireGuard transport keys after a completed handshake.
struct WireGuardTransportKeys {
  WgKey sending{};
  WgKey receiving{};
  std::uint32_t local_index = 0;
  std::uint32_t remote_index = 0;
};

/// Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s handshake state machine.
class WireGuardHandshake {
public:
  enum class Role : std::uint8_t { Initiator, Responder };

  WireGuardHandshake() = default;
  ~WireGuardHandshake();
  WireGuardHandshake(WireGuardHandshake&&) noexcept = default;
  WireGuardHandshake& operator=(WireGuardHandshake&&) noexcept = default;
  WireGuardHandshake(const WireGuardHandshake&) = default;
  WireGuardHandshake& operator=(const WireGuardHandshake&) = default;

  static Result<WireGuardHandshake> create_initiator(const NodePrivate& local_private, const NodePublic& peer_public,
                                                     const PresharedKey& preshared_key, std::uint32_t local_index);

  static Result<WireGuardHandshake> create_responder(const NodePrivate& local_private, const NodePublic& peer_public,
                                                     const PresharedKey& preshared_key, std::uint32_t local_index);

  [[nodiscard]] Role role() const noexcept { return role_; }
  [[nodiscard]] bool complete() const noexcept { return complete_; }
  [[nodiscard]] std::uint32_t local_index() const noexcept { return local_index_; }
  [[nodiscard]] std::uint32_t remote_index() const noexcept { return remote_index_; }
  [[nodiscard]] const NodePublic& peer_public() const noexcept { return peer_public_; }
  [[nodiscard]] bool has_last_timestamp() const noexcept { return has_last_timestamp_; }
  [[nodiscard]] const std::array<std::uint8_t, 12>& last_timestamp() const noexcept { return last_timestamp_; }
  void set_last_timestamp(const std::array<std::uint8_t, 12>& timestamp) noexcept {
    last_timestamp_ = timestamp;
    has_last_timestamp_ = true;
  }

  /// Initiator: builds a 148-byte handshake initiation.
  [[nodiscard]] Result<PmrVector<std::uint8_t>>
  create_initiation(std::pmr::memory_resource* resource = default_resource());

  /// Responder: consumes an initiation and derives the response.
  [[nodiscard]] Result<void> consume_initiation(std::span<const std::uint8_t> message);

  /// Responder: builds a 92-byte handshake response.
  [[nodiscard]] Result<PmrVector<std::uint8_t>>
  create_response(std::pmr::memory_resource* resource = default_resource());

  /// Initiator: consumes the response and derives transport keys.
  [[nodiscard]] Result<void> consume_response(std::span<const std::uint8_t> message);

  /// After a completed handshake, returns the transport keys.
  [[nodiscard]] Result<WireGuardTransportKeys> transport_keys() const;

private:
  Role role_ = Role::Initiator;
  bool complete_ = false;
  NodePrivate local_private_{};
  NodePublic local_public_{};
  NodePublic peer_public_{};
  PresharedKey preshared_key_{};
  std::uint32_t local_index_ = 0;
  std::uint32_t remote_index_ = 0;
  NodePublic peer_static_{};
  std::array<std::uint8_t, 32> chain_key_{};
  std::array<std::uint8_t, 32> hash_{};
  std::array<std::uint8_t, 32> ephemeral_private_{};
  std::array<std::uint8_t, 32> ephemeral_public_{};
  std::array<std::uint8_t, 32> remote_ephemeral_{};
  std::array<std::uint8_t, 12> last_timestamp_{};
  bool has_last_timestamp_ = false;
};

/// Encrypts a plaintext packet into a WireGuard Type 4 transport message.
[[nodiscard]] Result<PmrVector<std::uint8_t>>
wireguard_encrypt(const WgKey& key, std::uint32_t receiver_index, std::uint64_t counter,
                  std::span<const std::uint8_t> plaintext, std::pmr::memory_resource* resource = default_resource());

/// Decrypts a WireGuard Type 4 transport message. Returns the plaintext.
[[nodiscard]] Result<PmrVector<std::uint8_t>>
wireguard_decrypt(const WgKey& key, std::uint64_t counter, std::span<const std::uint8_t> packet,
                  std::pmr::memory_resource* resource = default_resource());

/// Constant-time MAC1 for a handshake message prefix.
[[nodiscard]] std::array<std::uint8_t, 16> wireguard_mac1(const NodePublic& peer_static,
                                                          std::span<const std::uint8_t> message_prefix);

} // namespace tailpeer
