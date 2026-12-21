#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace tailpeer::crypto {

using Blake2sDigest = std::array<std::uint8_t, 32>;

namespace detail {

/// Incremental BLAKE2s-256 state. Exposed so callers can hash several spans
/// without concatenating them into a temporary buffer first. An empty key
/// selects the unkeyed digest; a non-empty key (1..32 bytes per RFC 7693;
/// longer keys are clamped to 32 bytes) selects the keyed variant.
class Blake2sState {
public:
  explicit Blake2sState(std::span<const std::uint8_t> key = {});
  ~Blake2sState();
  void update(std::span<const std::uint8_t> data);
  Blake2sDigest final();

private:
  void compress(bool last);

  std::size_t output_size_ = 32;
  std::array<std::uint32_t, 8> h_{};
  std::array<std::uint8_t, 64> buffer_{};
  std::size_t buffer_size_ = 0;
  std::uint64_t t_ = 0;
};

} // namespace detail

/// Unkeyed BLAKE2s-256.
Blake2sDigest blake2s_digest(std::span<const std::uint8_t> data);

/// Keyed BLAKE2s-256 (key length 1..32).
Blake2sDigest blake2s_keyed_digest(std::span<const std::uint8_t> key, std::span<const std::uint8_t> data);

/// HMAC-BLAKE2s-256 (block size 64).
Blake2sDigest hmac_blake2s_digest(std::span<const std::uint8_t> key, std::span<const std::uint8_t> data);

} // namespace tailpeer::crypto
