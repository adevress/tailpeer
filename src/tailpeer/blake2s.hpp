#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace tailpeer::crypto {

using Blake2sDigest = std::array<std::uint8_t, 32>;

/// Unkeyed BLAKE2s-256.
Blake2sDigest blake2s_digest(std::span<const std::uint8_t> data);

/// Keyed BLAKE2s-256 (key length 1..32).
Blake2sDigest blake2s_keyed_digest(std::span<const std::uint8_t> key, std::span<const std::uint8_t> data);

/// HMAC-BLAKE2s-256 (block size 64).
Blake2sDigest hmac_blake2s_digest(std::span<const std::uint8_t> key, std::span<const std::uint8_t> data);

} // namespace tailpeer::crypto
