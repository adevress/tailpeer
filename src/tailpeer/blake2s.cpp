#include "blake2s.hpp"

#include <algorithm>
#include <sodium.h>

namespace tailpeer::crypto {
namespace {

constexpr std::array<std::uint32_t, 8> k_iv = {
    0x6A09E667U, 0xBB67AE85U, 0x3C6EF372U, 0xA54FF53AU, 0x510E527FU, 0x9B05688CU, 0x1F83D9ABU, 0x5BE0CD19U,
};

constexpr std::array<std::array<std::uint8_t, 16>, 10> k_sigma = {{
    {{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}},
    {{14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3}},
    {{11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4}},
    {{7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8}},
    {{9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13}},
    {{2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9}},
    {{12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11}},
    {{13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10}},
    {{6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5}},
    {{10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0}},
}};

inline std::uint32_t rotr(std::uint32_t value, unsigned shift) noexcept {
  return (value >> shift) | (value << (32U - shift));
}

inline void g(std::array<std::uint32_t, 16>& v, std::size_t a, std::size_t b, std::size_t c, std::size_t d,
              std::uint32_t x, std::uint32_t y) noexcept {
  v[a] = v[a] + v[b] + x;
  v[d] = rotr(v[d] ^ v[a], 16U);
  v[c] = v[c] + v[d];
  v[b] = rotr(v[b] ^ v[c], 12U);
  v[a] = v[a] + v[b] + y;
  v[d] = rotr(v[d] ^ v[a], 8U);
  v[c] = v[c] + v[d];
  v[b] = rotr(v[b] ^ v[c], 7U);
}

} // namespace

namespace detail {

Blake2sState::Blake2sState(std::span<const std::uint8_t> key) {
  // RFC 7693 limits BLAKE2s keys to 32 bytes; clamp defensively so copying
  // into the 64-byte input block can never overflow.
  const std::size_t key_len = std::min<std::size_t>(key.size(), 32U);
  h_ = k_iv;
  h_[0] ^= 0x01010000U ^ (static_cast<std::uint32_t>(key_len) << 8U) ^ static_cast<std::uint32_t>(output_size_);
  if (key_len > 0U) {
    std::array<std::uint8_t, 64> block{};
    std::copy_n(key.begin(), key_len, block.begin());
    update(std::span<const std::uint8_t>(block.data(), block.size()));
    sodium_memzero(block.data(), block.size());
  }
}

Blake2sState::~Blake2sState() {
  sodium_memzero(h_.data(), h_.size() * sizeof(std::uint32_t));
  sodium_memzero(buffer_.data(), buffer_.size());
}

void Blake2sState::update(std::span<const std::uint8_t> data) {
  for (const std::uint8_t byte : data) {
    if (buffer_size_ == 64U) {
      t_ += 64U;
      compress(false);
      buffer_size_ = 0;
    }
    buffer_[buffer_size_++] = byte;
  }
}

Blake2sDigest Blake2sState::final() {
  t_ += buffer_size_;
  while (buffer_size_ < 64U) {
    buffer_[buffer_size_++] = 0;
  }
  compress(true);
  Blake2sDigest out{};
  for (std::size_t i = 0; i < out.size(); i += 1) {
    out[i] = static_cast<std::uint8_t>((h_[i / 4U] >> (8U * (i % 4U))) & 0xFFU);
  }
  return out;
}

void Blake2sState::compress(bool last) {
  std::array<std::uint32_t, 16> m{};
  for (std::size_t i = 0; i < 16; i += 1) {
    m[i] = static_cast<std::uint32_t>(buffer_[i * 4U]) | (static_cast<std::uint32_t>(buffer_[i * 4U + 1U]) << 8U) |
           (static_cast<std::uint32_t>(buffer_[i * 4U + 2U]) << 16U) |
           (static_cast<std::uint32_t>(buffer_[i * 4U + 3U]) << 24U);
  }
  std::array<std::uint32_t, 16> v{};
  std::copy(h_.begin(), h_.end(), v.begin());
  v[8] = 0x6A09E667U;
  v[9] = 0xBB67AE85U;
  v[10] = 0x3C6EF372U;
  v[11] = 0xA54FF53AU;
  v[12] = static_cast<std::uint32_t>(t_ & 0xFFFFFFFFU);
  v[13] = static_cast<std::uint32_t>((t_ >> 32U) & 0xFFFFFFFFU);
  v[14] = last ? 0xFFFFFFFFU : 0U;
  v[15] = 0U;
  for (std::size_t round = 0; round < 10; round += 1) {
    const auto& s = k_sigma[round];
    g(v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
    g(v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
    g(v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
    g(v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
    g(v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
    g(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
    g(v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
    g(v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
  }
  for (std::size_t i = 0; i < 8; i += 1) {
    h_[i] ^= v[i] ^ v[i + 8U];
  }
}

} // namespace detail

Blake2sDigest blake2s_digest(std::span<const std::uint8_t> data) {
  detail::Blake2sState state;
  state.update(data);
  return state.final();
}

Blake2sDigest blake2s_keyed_digest(std::span<const std::uint8_t> key, std::span<const std::uint8_t> data) {
  detail::Blake2sState state(key);
  state.update(data);
  return state.final();
}

Blake2sDigest hmac_blake2s_digest(std::span<const std::uint8_t> key, std::span<const std::uint8_t> data) {
  constexpr std::size_t block_size = 64;
  std::array<std::uint8_t, block_size> key_block{};
  if (key.size() > block_size) {
    const auto digest = blake2s_digest(key);
    std::copy(digest.begin(), digest.end(), key_block.begin());
  } else {
    std::copy(key.begin(), key.end(), key_block.begin());
  }
  std::array<std::uint8_t, block_size> inner{};
  std::array<std::uint8_t, block_size> outer{};
  for (std::size_t i = 0; i < block_size; i += 1) {
    inner[i] = static_cast<std::uint8_t>(key_block[i] ^ 0x36U);
    outer[i] = static_cast<std::uint8_t>(key_block[i] ^ 0x5CU);
  }
  detail::Blake2sState inner_state;
  inner_state.update(inner);
  inner_state.update(data);
  const auto inner_digest = inner_state.final();
  detail::Blake2sState outer_state;
  outer_state.update(outer);
  outer_state.update(inner_digest);
  const auto result = outer_state.final();
  sodium_memzero(key_block.data(), key_block.size());
  sodium_memzero(inner.data(), inner.size());
  sodium_memzero(outer.data(), outer.size());
  return result;
}

} // namespace tailpeer::crypto
