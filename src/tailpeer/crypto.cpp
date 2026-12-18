#include "crypto.hpp"

#include <algorithm>
#include <limits>
#include <mutex>

#include <openssl/hmac.h>

#include "blake2s.hpp"
#include <sodium.h>

namespace tailpeer {

void secure_zero(std::span<std::byte> bytes) noexcept {
  if (!bytes.empty()) {
    sodium_memzero(bytes.data(), static_cast<std::size_t>(bytes.size()));
  }
}

void secure_zero(std::span<std::uint8_t> bytes) noexcept {
  if (!bytes.empty()) {
    sodium_memzero(bytes.data(), static_cast<std::size_t>(bytes.size()));
  }
}

} // namespace tailpeer

namespace tailpeer::crypto {
namespace {

void ensure_sodium() {
  static std::once_flag once;
  std::call_once(once, []() {
    if (sodium_init() < 0) {
      std::abort();
    }
  });
}

Result<PmrVector<std::uint8_t>> crypto_failure(std::string_view message) {
  return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, std::string(message)));
}

} // namespace

void ensure_initialized() { ensure_sodium(); }

void random_bytes(std::span<std::uint8_t> out) {
  ensure_sodium();
  if (!out.empty()) {
    randombytes_buf(out.data(), static_cast<std::size_t>(out.size()));
  }
}

Digest32 x25519_public(std::span<const std::uint8_t> private_key) {
  ensure_sodium();
  Digest32 out{};
  if (private_key.size() != crypto_scalarmult_curve25519_SCALARBYTES) {
    return out;
  }
  crypto_scalarmult_curve25519_base(out.data(), private_key.data());
  return out;
}

Digest32 x25519_shared(std::span<const std::uint8_t> private_key, std::span<const std::uint8_t> public_key) {
  const auto result = x25519_shared_checked(private_key, public_key);
  if (!result) {
    return Digest32{};
  }
  return *result;
}

Result<Digest32> x25519_shared_checked(std::span<const std::uint8_t> private_key,
                                       std::span<const std::uint8_t> public_key) {
  ensure_sodium();
  if (private_key.size() != crypto_scalarmult_curve25519_SCALARBYTES ||
      public_key.size() != crypto_scalarmult_curve25519_BYTES) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "x25519 key size mismatch"));
  }
  Digest32 out{};
  if (crypto_scalarmult_curve25519(out.data(), private_key.data(), public_key.data()) != 0) {
    zeroize(out);
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "x25519 shared secret failed"));
  }
  return out;
}

Digest32 hmac_sha256(std::span<const std::uint8_t> key, std::span<const std::uint8_t> data) {
  Digest32 out{};
  if (key.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
    return out;
  }
  unsigned int length = 0;
  const unsigned char* result =
      HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()), data.data(), data.size(), out.data(), &length);
  if (result == nullptr || length != out.size()) {
    out.fill(0);
  }
  return out;
}

Digest32 blake2s(std::span<const std::uint8_t> data) {
  const auto digest = crypto::blake2s_digest(data);
  return Digest32{digest};
}

Digest32 hmac_blake2s(std::span<const std::uint8_t> key, std::span<const std::uint8_t> data) {
  const auto digest = crypto::hmac_blake2s_digest(key, data);
  return Digest32{digest};
}

PmrVector<std::uint8_t> hkdf_blake2s(std::span<const std::uint8_t> chain_key, std::span<const std::uint8_t> input,
                                     std::size_t output_size, std::pmr::memory_resource* resource) {
  // WireGuard / Noise HKDF(chaining_key, input):
  //   temp_key = HMAC-BLAKE2s(chaining_key, input)
  //   T1       = HMAC-BLAKE2s(temp_key, 0x01)
  //   Ti       = HMAC-BLAKE2s(temp_key, T_{i-1} || i)
  constexpr std::size_t k_max_hkdf_output = 255U * 32U;
  const std::size_t clamped_size = std::min(output_size, k_max_hkdf_output);
  Digest32 prk = hmac_blake2s(chain_key, input);
  PmrVector<std::uint8_t> out(resource);
  out.reserve(clamped_size);
  std::array<std::uint8_t, 33> block{};
  Digest32 previous{};
  std::uint8_t counter = 1;
  while (out.size() < clamped_size) {
    std::size_t block_len = 0;
    if (counter > 1U) {
      std::copy(previous.begin(), previous.end(), block.begin());
      block_len = previous.size();
    }
    block[block_len] = counter;
    block_len += 1U;
    previous = hmac_blake2s(prk, std::span<const std::uint8_t>(block.data(), block_len));
    const std::size_t remaining = clamped_size - out.size();
    const std::size_t take = std::min(remaining, previous.size());
    out.insert(out.end(), previous.begin(), previous.begin() + static_cast<std::ptrdiff_t>(take));
    if (counter == 255U) {
      break;
    }
    counter = static_cast<std::uint8_t>(counter + 1U);
  }
  zeroize(prk);
  zeroize(previous);
  zeroize(block);
  return out;
}

PmrVector<std::uint8_t> chacha20poly1305_encrypt(std::span<const std::uint8_t> key, std::span<const std::uint8_t> nonce,
                                                 std::span<const std::uint8_t> plaintext,
                                                 std::span<const std::uint8_t> aad,
                                                 std::pmr::memory_resource* resource) {
  ensure_sodium();
  if (key.size() != crypto_aead_chacha20poly1305_ietf_KEYBYTES ||
      nonce.size() != crypto_aead_chacha20poly1305_ietf_NPUBBYTES) {
    return PmrVector<std::uint8_t>(resource);
  }
  PmrVector<std::uint8_t> out(plaintext.size() + crypto_aead_chacha20poly1305_ietf_ABYTES, resource);
  unsigned long long out_len = 0;
  crypto_aead_chacha20poly1305_ietf_encrypt(out.data(), &out_len, plaintext.data(), plaintext.size(), aad.data(),
                                            aad.size(), nullptr, nonce.data(), key.data());
  out.resize(static_cast<std::size_t>(out_len));
  return out;
}

Result<PmrVector<std::uint8_t>> chacha20poly1305_decrypt(std::span<const std::uint8_t> key,
                                                         std::span<const std::uint8_t> nonce,
                                                         std::span<const std::uint8_t> ciphertext,
                                                         std::span<const std::uint8_t> aad,
                                                         std::pmr::memory_resource* resource) {
  ensure_sodium();
  if (key.size() != crypto_aead_chacha20poly1305_ietf_KEYBYTES ||
      nonce.size() != crypto_aead_chacha20poly1305_ietf_NPUBBYTES) {
    return crypto_failure("chacha20poly1305 key or nonce size mismatch");
  }
  if (ciphertext.size() < crypto_aead_chacha20poly1305_ietf_ABYTES) {
    return crypto_failure("chacha20poly1305 ciphertext too short");
  }
  PmrVector<std::uint8_t> out(ciphertext.size() - crypto_aead_chacha20poly1305_ietf_ABYTES, resource);
  unsigned long long out_len = 0;
  const int rc =
      crypto_aead_chacha20poly1305_ietf_decrypt(out.data(), &out_len, nullptr, ciphertext.data(), ciphertext.size(),
                                                aad.data(), aad.size(), nonce.data(), key.data());
  if (rc != 0) {
    return crypto_failure("chacha20poly1305 authentication failed");
  }
  out.resize(static_cast<std::size_t>(out_len));
  return out;
}

PmrVector<std::uint8_t> crypto_box_encrypt(std::span<const std::uint8_t> plaintext, std::span<const std::uint8_t> nonce,
                                           std::span<const std::uint8_t> recipient_public,
                                           std::span<const std::uint8_t> sender_private,
                                           std::pmr::memory_resource* resource) {
  ensure_sodium();
  if (nonce.size() != crypto_box_NONCEBYTES || recipient_public.size() != crypto_box_PUBLICKEYBYTES ||
      sender_private.size() != crypto_box_SECRETKEYBYTES) {
    return PmrVector<std::uint8_t>(resource);
  }
  PmrVector<std::uint8_t> out(plaintext.size() + crypto_box_MACBYTES, resource);
  if (crypto_box_easy(out.data(), plaintext.data(), plaintext.size(), nonce.data(), recipient_public.data(),
                      sender_private.data()) != 0) {
    out.clear();
  }
  return out;
}

Result<PmrVector<std::uint8_t>> crypto_box_decrypt(std::span<const std::uint8_t> ciphertext,
                                                   std::span<const std::uint8_t> nonce,
                                                   std::span<const std::uint8_t> sender_public,
                                                   std::span<const std::uint8_t> recipient_private,
                                                   std::pmr::memory_resource* resource) {
  ensure_sodium();
  if (nonce.size() != crypto_box_NONCEBYTES || sender_public.size() != crypto_box_PUBLICKEYBYTES ||
      recipient_private.size() != crypto_box_SECRETKEYBYTES) {
    return crypto_failure("crypto_box key or nonce size mismatch");
  }
  if (ciphertext.size() < crypto_box_MACBYTES) {
    return crypto_failure("crypto_box ciphertext too short");
  }
  PmrVector<std::uint8_t> out(ciphertext.size() - crypto_box_MACBYTES, resource);
  if (crypto_box_open_easy(out.data(), ciphertext.data(), ciphertext.size(), nonce.data(), sender_public.data(),
                           recipient_private.data()) != 0) {
    return crypto_failure("crypto_box authentication failed");
  }
  return out;
}

bool constant_time_equal(std::span<const std::uint8_t> a, std::span<const std::uint8_t> b) noexcept {
  if (a.size() != b.size()) {
    return false;
  }
  return sodium_memcmp(a.data(), b.data(), a.size()) == 0;
}

} // namespace tailpeer::crypto
