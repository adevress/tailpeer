#pragma once

#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

#include <tailpeer/error.hpp>

namespace tailpeer {

inline constexpr std::uint64_t k_key_size = 32;
inline constexpr std::uint64_t k_hybrid_psk_size = 16;

using KeyBytes = std::array<std::uint8_t, k_key_size>;

/// 32-byte X25519 public key of a node (the "nodekey" identity).
class NodePublic {
public:
  constexpr NodePublic() = default;
  explicit constexpr NodePublic(KeyBytes raw) noexcept : raw_(raw) {}

  static Result<NodePublic> parse(std::string_view text);
  [[nodiscard]] std::string to_string() const;
  [[nodiscard]] bool is_zero() const noexcept;
  [[nodiscard]] std::span<const std::uint8_t, k_key_size> raw() const noexcept { return raw_; }
  [[nodiscard]] const KeyBytes& bytes() const noexcept { return raw_; }

  bool operator==(const NodePublic& other) const = default;
  bool operator<(const NodePublic& other) const noexcept { return raw_ < other.raw_; }

private:
  KeyBytes raw_{};
};

/// 32-byte X25519 public key used for path discovery (the "discokey").
class DiscoPublic {
public:
  constexpr DiscoPublic() = default;
  explicit constexpr DiscoPublic(KeyBytes raw) noexcept : raw_(raw) {}

  static Result<DiscoPublic> parse(std::string_view text);
  [[nodiscard]] std::string to_string() const;
  [[nodiscard]] bool is_zero() const noexcept;
  [[nodiscard]] std::span<const std::uint8_t, k_key_size> raw() const noexcept { return raw_; }
  [[nodiscard]] const KeyBytes& bytes() const noexcept { return raw_; }

  bool operator==(const DiscoPublic& other) const = default;

private:
  KeyBytes raw_{};
};

/// 32-byte X25519 private scalar for a node. Zeroized on destruction and move.
class NodePrivate {
public:
  NodePrivate() noexcept = default;
  explicit NodePrivate(KeyBytes raw) noexcept;
  NodePrivate(const NodePrivate& other) noexcept = default;
  NodePrivate& operator=(const NodePrivate& other) noexcept = default;
  NodePrivate(NodePrivate&& other) noexcept;
  NodePrivate& operator=(NodePrivate&& other) noexcept;
  ~NodePrivate() noexcept;

  static NodePrivate generate();
  static Result<NodePrivate> parse(std::string_view text);
  [[nodiscard]] NodePublic public_key() const noexcept;
  [[nodiscard]] DiscoPublic disco_public_key() const noexcept;
  [[nodiscard]] std::string to_string() const;
  [[nodiscard]] bool is_zero() const noexcept;
  [[nodiscard]] std::span<const std::uint8_t, k_key_size> raw() const noexcept { return raw_; }
  [[nodiscard]] const KeyBytes& bytes() const noexcept { return raw_; }

private:
  KeyBytes raw_{};
};

/// 32-byte X25519 private scalar used for Disco path discovery. Zeroized on
/// destruction and move.
class DiscoPrivate {
public:
  DiscoPrivate() noexcept = default;
  explicit DiscoPrivate(KeyBytes raw) noexcept;
  DiscoPrivate(const DiscoPrivate& other) noexcept = default;
  DiscoPrivate& operator=(const DiscoPrivate& other) noexcept = default;
  DiscoPrivate(DiscoPrivate&& other) noexcept;
  DiscoPrivate& operator=(DiscoPrivate&& other) noexcept;
  ~DiscoPrivate() noexcept;

  static DiscoPrivate generate();
  static Result<DiscoPrivate> parse(std::string_view text);
  [[nodiscard]] DiscoPublic public_key() const noexcept;
  [[nodiscard]] std::string to_string() const;
  [[nodiscard]] bool is_zero() const noexcept;
  [[nodiscard]] std::span<const std::uint8_t, k_key_size> raw() const noexcept { return raw_; }
  [[nodiscard]] const KeyBytes& bytes() const noexcept { return raw_; }

private:
  KeyBytes raw_{};
};

/// WireGuard pre-shared key. In hybrid mode only the first 16 bytes are used.
/// Zeroized on destruction and move.
class PresharedKey {
public:
  PresharedKey() noexcept = default;
  explicit PresharedKey(KeyBytes raw) noexcept;
  PresharedKey(const PresharedKey& other) noexcept = default;
  PresharedKey& operator=(const PresharedKey& other) noexcept = default;
  PresharedKey(PresharedKey&& other) noexcept;
  PresharedKey& operator=(PresharedKey&& other) noexcept;
  ~PresharedKey() noexcept;

  static PresharedKey generate();
  static Result<PresharedKey> parse(std::string_view text);
  [[nodiscard]] PresharedKey for_hybrid() const noexcept;
  [[nodiscard]] std::string to_string() const;
  [[nodiscard]] bool is_zero() const noexcept;
  [[nodiscard]] std::span<const std::uint8_t, k_key_size> raw() const noexcept { return raw_; }
  [[nodiscard]] const KeyBytes& bytes() const noexcept { return raw_; }

  bool operator==(const PresharedKey& other) const noexcept;

private:
  KeyBytes raw_{};
};

/// Deterministic Disco key derivation:
/// HMAC-SHA256(node_private, "github.com/tailscale/tailcat disco key v1"),
/// clamped to an X25519 scalar.
[[nodiscard]] DiscoPrivate disco_private_for_node(const NodePrivate& node) noexcept;

/// X25519 scalar clamping helper, exposed for tests and deterministic keys.
[[nodiscard]] KeyBytes clamp_x25519_scalar(KeyBytes raw) noexcept;

} // namespace tailpeer
