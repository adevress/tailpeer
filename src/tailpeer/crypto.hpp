#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory_resource>
#include <span>

#include <tailpeer/error.hpp>
#include <tailpeer/key.hpp>
#include <tailpeer/pmr.hpp>
#include <tailpeer/secure_zero.hpp>

namespace tailpeer::crypto {

using Digest32 = std::array<std::uint8_t, 32>;

void ensure_initialized();

void random_bytes(std::span<std::uint8_t> out);

/// Securely overwrites sensitive bytes in memory (forwards to tailpeer::secure_zero).
inline void zeroize(std::span<std::uint8_t> bytes) noexcept { tailpeer::secure_zero(bytes); }

/// Precondition: private_key.size() == 32.
Digest32 x25519_public(std::span<const std::uint8_t> private_key);
/// Precondition: private_key.size() == 32 && public_key.size() == 32.
/// Returns an all-zero digest when X25519 fails (e.g. low-order point).
Digest32 x25519_shared(std::span<const std::uint8_t> private_key, std::span<const std::uint8_t> public_key);
/// Checked variant returning InvalidArgument on size mismatch or low-order point.
[[nodiscard]] Result<Digest32> x25519_shared_checked(std::span<const std::uint8_t> private_key,
                                                     std::span<const std::uint8_t> public_key);

Digest32 hmac_sha256(std::span<const std::uint8_t> key, std::span<const std::uint8_t> data);
Digest32 blake2s(std::span<const std::uint8_t> data);
Digest32 hmac_blake2s(std::span<const std::uint8_t> key, std::span<const std::uint8_t> data);

/// HKDF-expand with BLAKE2s-HMAC, producing out.size() bytes.
PmrVector<std::uint8_t> hkdf_blake2s(std::span<const std::uint8_t> chain_key, std::span<const std::uint8_t> input,
                                     std::size_t output_size, std::pmr::memory_resource* resource = default_resource());

PmrVector<std::uint8_t> chacha20poly1305_encrypt(std::span<const std::uint8_t> key, std::span<const std::uint8_t> nonce,
                                                 std::span<const std::uint8_t> plaintext,
                                                 std::span<const std::uint8_t> aad,
                                                 std::pmr::memory_resource* resource = default_resource());

Result<PmrVector<std::uint8_t>> chacha20poly1305_decrypt(std::span<const std::uint8_t> key,
                                                         std::span<const std::uint8_t> nonce,
                                                         std::span<const std::uint8_t> ciphertext,
                                                         std::span<const std::uint8_t> aad,
                                                         std::pmr::memory_resource* resource = default_resource());

PmrVector<std::uint8_t> crypto_box_encrypt(std::span<const std::uint8_t> plaintext, std::span<const std::uint8_t> nonce,
                                           std::span<const std::uint8_t> recipient_public,
                                           std::span<const std::uint8_t> sender_private,
                                           std::pmr::memory_resource* resource = default_resource());

Result<PmrVector<std::uint8_t>> crypto_box_decrypt(std::span<const std::uint8_t> ciphertext,
                                                   std::span<const std::uint8_t> nonce,
                                                   std::span<const std::uint8_t> sender_public,
                                                   std::span<const std::uint8_t> recipient_private,
                                                   std::pmr::memory_resource* resource = default_resource());

bool constant_time_equal(std::span<const std::uint8_t> a, std::span<const std::uint8_t> b) noexcept;

} // namespace tailpeer::crypto
