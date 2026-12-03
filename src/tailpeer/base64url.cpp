#include "base64url.hpp"

#include <array>

namespace tailpeer::base64url {
namespace {

constexpr char k_alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

constexpr std::array<std::int16_t, 256> make_reverse_table() {
  std::array<std::int16_t, 256> table{};
  table.fill(-1);
  for (std::int16_t i = 0; i < 64; i += 1) {
    table[static_cast<std::uint8_t>(k_alphabet[i])] = i;
  }
  return table;
}

constexpr auto k_reverse = make_reverse_table();

} // namespace

std::string encode(std::span<const std::uint8_t> data) {
  std::string out;
  out.reserve(((data.size() + 2U) / 3U) * 4U);
  std::size_t i = 0;
  while (i + 3U <= data.size()) {
    const std::uint32_t value = (static_cast<std::uint32_t>(data[i]) << 16U) |
                                (static_cast<std::uint32_t>(data[i + 1U]) << 8U) |
                                static_cast<std::uint32_t>(data[i + 2U]);
    out.push_back(k_alphabet[(value >> 18U) & 0x3FU]);
    out.push_back(k_alphabet[(value >> 12U) & 0x3FU]);
    out.push_back(k_alphabet[(value >> 6U) & 0x3FU]);
    out.push_back(k_alphabet[value & 0x3FU]);
    i += 3U;
  }
  const std::size_t remaining = data.size() - i;
  if (remaining == 1U) {
    const std::uint32_t value = static_cast<std::uint32_t>(data[i]) << 16U;
    out.push_back(k_alphabet[(value >> 18U) & 0x3FU]);
    out.push_back(k_alphabet[(value >> 12U) & 0x3FU]);
  } else if (remaining == 2U) {
    const std::uint32_t value = (static_cast<std::uint32_t>(data[i]) << 16U) |
                                (static_cast<std::uint32_t>(data[i + 1U]) << 8U);
    out.push_back(k_alphabet[(value >> 18U) & 0x3FU]);
    out.push_back(k_alphabet[(value >> 12U) & 0x3FU]);
    out.push_back(k_alphabet[(value >> 6U) & 0x3FU]);
  }
  return out;
}

Result<PmrVector<std::uint8_t>> decode(std::string_view text, std::pmr::memory_resource* resource) {
  if (text.size() % 4U == 1U) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidAddress, "invalid base64url length"));
  }
  PmrVector<std::uint8_t> out(resource);
  out.reserve((text.size() / 4U) * 3U + 2U);
  std::uint32_t accumulator = 0;
  std::uint32_t bits = 0;
  for (const char c : text) {
    if (c == '=') {
      return tl::unexpected(make_error(ErrorOpcode::InvalidAddress, "base64url padding is not allowed"));
    }
    const auto value = k_reverse[static_cast<std::uint8_t>(c)];
    if (value < 0) {
      return tl::unexpected(make_error(ErrorOpcode::InvalidAddress, "invalid base64url character"));
    }
    accumulator = (accumulator << 6U) | static_cast<std::uint32_t>(value);
    bits += 6U;
    if (bits >= 8U) {
      bits -= 8U;
      out.push_back(static_cast<std::uint8_t>((accumulator >> bits) & 0xFFU));
    }
  }
  if (bits > 0U && (accumulator & ((1U << bits) - 1U)) != 0U) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidAddress, "non-zero base64url padding bits"));
  }
  return out;
}

} // namespace tailpeer::base64url
