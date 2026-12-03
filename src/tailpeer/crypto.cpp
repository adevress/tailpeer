#include "crypto.hpp"

#include <algorithm>
#include <cstring>
#include <mutex>

#include <openssl/hmac.h>

#include "blake2s.hpp"
#include <sodium.h>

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
    randombytes_buf(out.data(), out.size());
  }
}

Digest32 x25519_public(std::span<const std::uint8_t> private_key) {
  ensure_sodium();
  Digest32 out{};
  crypto_scalarmult_curve25519_base(out.data(), private_key.data());
  return out;
}

Digest32 x25519_shared(std::span<const std::uint8_t> private_key, std::span<const std::uint8_t> public_key) {
  ensure_sodium();
  Digest32 out{};
  if (crypto_scalarmult_curve25519(out.data(), private_key.data(), public_key.data()) != 0) {
    out.fill(0);
  }
  return out;
}

Digest32 hmac_sha256(std::span<const std::uint8_t> key, std::span<const std::uint8_t> data) {
  Digest32 out{};
  unsigned int length = 0;
  const unsigned char* result = HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()), data.data(),
                                     data.size(), out.data(), &length);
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

PmrVector<std::uint8_t> hkdf_blake2s(std::span<const std::uint8_t> chain_key,
                                    std::span<const std::uint8_t> input, std::size_t output_size,
                                    std::pmr::memory_resource* resource) {
  const Digest32 prk = hmac_blake2s(chain_key, input);
  PmrVector<std::uint8_t> out(resource);
  out.reserve(output_size);
  // Reused across iterations so the HKDF loop allocates only `out`.
  PmrVector<std::uint8_t> block(resource);
  block.reserve(32U + input.size() + 1U);
  Digest32 previous{};
  std::uint8_t counter = 1;
  while (out.size() < output_size) {
    block.clear();
    block.insert(block.end(), previous.begin(), previous.end());
    block.insert(block.end(), input.begin(), input.end());
    block.push_back(counter);
    previous = hmac_blake2s(prk, block);
    const std::size_t remaining = output_size - out.size();
    const std::size_t take = std::min(remaining, previous.size());
    out.insert(out.end(), previous.begin(), previous.begin() + static_cast<std::ptrdiff_t>(take));
    counter = static_cast<std::uint8_t>(counter + 1U);
  }
  return out;
}

PmrVector<std::uint8_t> chacha20poly1305_encrypt(std::span<const std::uint8_t> key,
                                                 std::span<const std::uint8_t> nonce,
                                                 std::span<const std::uint8_t> plaintext,
                                                 std::span<const std::uint8_t> aad,
                                                 std::pmr::memory_resource* resource) {
  ensure_sodium();
  PmrVector<std::uint8_t> out(plaintext.size() + crypto_aead_chacha20poly1305_ietf_ABYTES, resource);
  unsigned long long out_len = 0;
  crypto_aead_chacha20poly1305_ietf_encrypt(out.data(), &out_len, plaintext.data(), plaintext.size(),
                                            aad.data(), aad.size(), nullptr, nonce.data(), key.data());
  out.resize(static_cast<std::size_t>(out_len));
  return out;
}

Result<PmrVector<std::uint8_t>> chacha20poly1305_decrypt(std::span<const std::uint8_t> key,
                                                         std::span<const std::uint8_t> nonce,
                                                         std::span<const std::uint8_t> ciphertext,
                                                         std::span<const std::uint8_t> aad,
                                                         std::pmr::memory_resource* resource) {
  ensure_sodium();
  if (ciphertext.size() < crypto_aead_chacha20poly1305_ietf_ABYTES) {
    return crypto_failure("chacha20poly1305 ciphertext too short");
  }
  PmrVector<std::uint8_t> out(ciphertext.size() - crypto_aead_chacha20poly1305_ietf_ABYTES, resource);
  unsigned long long out_len = 0;
  const int rc = crypto_aead_chacha20poly1305_ietf_decrypt(out.data(), &out_len, nullptr, ciphertext.data(),
                                                           ciphertext.size(), aad.data(), aad.size(),
                                                           nonce.data(), key.data());
  if (rc != 0) {
    return crypto_failure("chacha20poly1305 authentication failed");
  }
  out.resize(static_cast<std::size_t>(out_len));
  return out;
}

PmrVector<std::uint8_t> crypto_box_encrypt(std::span<const std::uint8_t> plaintext,
                                           std::span<const std::uint8_t> nonce,
                                           std::span<const std::uint8_t> recipient_public,
                                           std::span<const std::uint8_t> sender_private,
                                           std::pmr::memory_resource* resource) {
  ensure_sodium();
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
