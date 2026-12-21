#include <tailpeer/key.hpp>
#include <tailpeer/secure_zero.hpp>

#include <array>

#include "crypto.hpp"

namespace tailpeer {
namespace {

constexpr std::string_view k_node_public_prefix = "nodekey:";
constexpr std::string_view k_node_private_prefix = "privkey:";
constexpr std::string_view k_disco_public_prefix = "discokey:";
constexpr std::string_view k_disco_private_prefix = "discopriv:";
constexpr std::string_view k_psk_prefix = "psk:";
constexpr std::string_view k_disco_label = "github.com/tailscale/tailcat disco key v1";

Result<KeyBytes> parse_hex_key(std::string_view text, std::string_view prefix, std::string_view what) {
  if (!text.starts_with(prefix)) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "missing " + std::string(what) + " prefix"));
  }
  const std::string_view hex = text.substr(prefix.size());
  if (hex.size() != 64U) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, std::string(what) + " must be 64 hex characters"));
  }
  KeyBytes raw{};
  for (std::size_t i = 0; i < raw.size(); i += 1) {
    const char high = hex[i * 2U];
    const char low = hex[i * 2U + 1U];
    const auto digit = [](char c) -> int {
      if (c >= '0' && c <= '9') {
        return c - '0';
      }
      if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
      }
      if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
      }
      return -1;
    };
    const int hi = digit(high);
    const int lo = digit(low);
    if (hi < 0 || lo < 0) {
      return tl::unexpected(
          make_error(ErrorOpcode::InvalidArgument, std::string(what) + " contains non-hex characters"));
    }
    raw[i] = static_cast<std::uint8_t>((hi << 4) | lo);
  }
  return raw;
}

std::string to_hex(std::span<const std::uint8_t> raw) {
  static constexpr char k_hex[] = "0123456789abcdef";
  std::string out;
  out.reserve(raw.size() * 2U);
  for (const std::uint8_t byte : raw) {
    out.push_back(k_hex[(byte >> 4U) & 0x0FU]);
    out.push_back(k_hex[byte & 0x0FU]);
  }
  return out;
}

bool is_zero_bytes(std::span<const std::uint8_t> raw) noexcept {
  std::uint8_t accumulator = 0;
  for (const std::uint8_t byte : raw) {
    accumulator = static_cast<std::uint8_t>(accumulator | byte);
  }
  return accumulator == 0;
}

} // namespace

KeyBytes clamp_x25519_scalar(KeyBytes raw) noexcept {
  raw[0] = static_cast<std::uint8_t>(raw[0] & 248U);
  raw[31] = static_cast<std::uint8_t>(raw[31] & 127U);
  raw[31] = static_cast<std::uint8_t>(raw[31] | 64U);
  return raw;
}

Result<NodePublic> NodePublic::parse(std::string_view text) {
  const auto raw = parse_hex_key(text, k_node_public_prefix, "nodekey");
  if (!raw) {
    return tl::unexpected(raw.error());
  }
  return NodePublic{*raw};
}

std::string NodePublic::to_string() const { return std::string(k_node_public_prefix) + to_hex(raw_); }

bool NodePublic::is_zero() const noexcept { return is_zero_bytes(raw_); }

Result<DiscoPublic> DiscoPublic::parse(std::string_view text) {
  const auto raw = parse_hex_key(text, k_disco_public_prefix, "discokey");
  if (!raw) {
    return tl::unexpected(raw.error());
  }
  return DiscoPublic{*raw};
}

std::string DiscoPublic::to_string() const { return std::string(k_disco_public_prefix) + to_hex(raw_); }

bool DiscoPublic::is_zero() const noexcept { return is_zero_bytes(raw_); }

NodePrivate::NodePrivate(KeyBytes raw) noexcept : raw_(clamp_x25519_scalar(raw)) { secure_zero(raw); }

NodePrivate::NodePrivate(NodePrivate&& other) noexcept : raw_(other.raw_) { secure_zero(other.raw_); }

NodePrivate& NodePrivate::operator=(NodePrivate&& other) noexcept {
  if (this != &other) {
    secure_zero(raw_);
    raw_ = other.raw_;
    secure_zero(other.raw_);
  }
  return *this;
}

NodePrivate::~NodePrivate() noexcept { secure_zero(raw_); }

NodePrivate NodePrivate::generate() {
  crypto::ensure_initialized();
  KeyBytes raw{};
  crypto::random_bytes(raw);
  NodePrivate key{raw};
  secure_zero(raw);
  return key;
}

Result<NodePrivate> NodePrivate::parse(std::string_view text) {
  auto raw = parse_hex_key(text, k_node_private_prefix, "privkey");
  if (!raw) {
    return tl::unexpected(raw.error());
  }
  NodePrivate key{*raw};
  secure_zero(*raw);
  return key;
}

std::string NodePrivate::to_string() const { return std::string(k_node_private_prefix) + to_hex(raw_); }

bool NodePrivate::is_zero() const noexcept { return is_zero_bytes(raw_); }

NodePublic NodePrivate::public_key() const noexcept {
  const auto pub = crypto::x25519_public(raw_);
  return NodePublic{KeyBytes{pub}};
}

DiscoPublic NodePrivate::disco_public_key() const noexcept {
  const auto disco = disco_private_for_node(*this);
  return DiscoPublic{KeyBytes{crypto::x25519_public(disco.raw())}};
}

DiscoPrivate disco_private_for_node(const NodePrivate& node) noexcept {
  auto digest = crypto::hmac_sha256(
      node.raw(),
      std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(k_disco_label.data()), k_disco_label.size()));
  DiscoPrivate key{KeyBytes{digest}};
  secure_zero(digest);
  return key;
}

DiscoPrivate::DiscoPrivate(KeyBytes raw) noexcept : raw_(clamp_x25519_scalar(raw)) { secure_zero(raw); }

DiscoPrivate::DiscoPrivate(DiscoPrivate&& other) noexcept : raw_(other.raw_) { secure_zero(other.raw_); }

DiscoPrivate& DiscoPrivate::operator=(DiscoPrivate&& other) noexcept {
  if (this != &other) {
    secure_zero(raw_);
    raw_ = other.raw_;
    secure_zero(other.raw_);
  }
  return *this;
}

DiscoPrivate::~DiscoPrivate() noexcept { secure_zero(raw_); }

DiscoPrivate DiscoPrivate::generate() {
  crypto::ensure_initialized();
  KeyBytes raw{};
  crypto::random_bytes(raw);
  DiscoPrivate key{raw};
  secure_zero(raw);
  return key;
}

Result<DiscoPrivate> DiscoPrivate::parse(std::string_view text) {
  auto raw = parse_hex_key(text, k_disco_private_prefix, "discopriv");
  if (!raw) {
    return tl::unexpected(raw.error());
  }
  DiscoPrivate key{*raw};
  secure_zero(*raw);
  return key;
}

std::string DiscoPrivate::to_string() const { return std::string(k_disco_private_prefix) + to_hex(raw_); }

bool DiscoPrivate::is_zero() const noexcept { return is_zero_bytes(raw_); }

DiscoPublic DiscoPrivate::public_key() const noexcept { return DiscoPublic{KeyBytes{crypto::x25519_public(raw_)}}; }

PresharedKey::PresharedKey(KeyBytes raw) noexcept : raw_(raw) { secure_zero(raw); }

PresharedKey::PresharedKey(PresharedKey&& other) noexcept : raw_(other.raw_) { secure_zero(other.raw_); }

PresharedKey& PresharedKey::operator=(PresharedKey&& other) noexcept {
  if (this != &other) {
    secure_zero(raw_);
    raw_ = other.raw_;
    secure_zero(other.raw_);
  }
  return *this;
}

PresharedKey::~PresharedKey() noexcept { secure_zero(raw_); }

PresharedKey PresharedKey::generate() {
  crypto::ensure_initialized();
  KeyBytes raw{};
  crypto::random_bytes(raw);
  if (is_zero_bytes(raw)) {
    raw[0] = 1;
  }
  PresharedKey key{raw};
  secure_zero(raw);
  return key;
}

Result<PresharedKey> PresharedKey::parse(std::string_view text) {
  auto raw = parse_hex_key(text, k_psk_prefix, "psk");
  if (!raw) {
    return tl::unexpected(raw.error());
  }
  PresharedKey key{*raw};
  secure_zero(*raw);
  return key;
}

std::string PresharedKey::to_string() const { return std::string(k_psk_prefix) + to_hex(raw_); }

bool PresharedKey::is_zero() const noexcept { return is_zero_bytes(raw_); }

PresharedKey PresharedKey::for_hybrid() const noexcept {
  KeyBytes raw = raw_;
  for (std::uint64_t i = 16; i < raw.size(); i += 1) {
    raw[i] = 0;
  }
  PresharedKey key{raw};
  secure_zero(raw);
  return key;
}

bool PresharedKey::operator==(const PresharedKey& other) const noexcept {
  return crypto::constant_time_equal(raw_, other.raw_);
}

} // namespace tailpeer
