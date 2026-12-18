#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

#include <tailpeer/pmr.hpp>

namespace tailpeer::detail {

inline void put_be16(PmrVector<std::uint8_t>& out, std::uint16_t value) {
  out.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xFFU));
  out.push_back(static_cast<std::uint8_t>(value & 0xFFU));
}

inline void put_be32(PmrVector<std::uint8_t>& out, std::uint32_t value) {
  out.push_back(static_cast<std::uint8_t>((value >> 24U) & 0xFFU));
  out.push_back(static_cast<std::uint8_t>((value >> 16U) & 0xFFU));
  out.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xFFU));
  out.push_back(static_cast<std::uint8_t>(value & 0xFFU));
}

inline void put_be64(PmrVector<std::uint8_t>& out, std::uint64_t value) {
  for (std::uint32_t shift = 56U;; shift -= 8U) {
    out.push_back(static_cast<std::uint8_t>((value >> shift) & 0xFFU));
    if (shift == 0U) {
      break;
    }
  }
}

[[nodiscard]] inline std::uint16_t read_be16(std::span<const std::uint8_t> data, std::size_t offset) noexcept {
  return static_cast<std::uint16_t>((static_cast<std::uint16_t>(data[offset]) << 8U) |
                                    static_cast<std::uint16_t>(data[offset + 1U]));
}

[[nodiscard]] inline std::uint32_t read_be32(std::span<const std::uint8_t> data, std::size_t offset) noexcept {
  return (static_cast<std::uint32_t>(data[offset]) << 24U) | (static_cast<std::uint32_t>(data[offset + 1U]) << 16U) |
         (static_cast<std::uint32_t>(data[offset + 2U]) << 8U) | static_cast<std::uint32_t>(data[offset + 3U]);
}

[[nodiscard]] inline std::uint64_t read_be64(std::span<const std::uint8_t> data, std::size_t offset) noexcept {
  std::uint64_t value = 0;
  for (std::size_t i = 0; i < 8U; i += 1U) {
    value = (value << 8U) | static_cast<std::uint64_t>(data[offset + i]);
  }
  return value;
}

inline void put_le32(PmrVector<std::uint8_t>& out, std::uint32_t value) {
  out.push_back(static_cast<std::uint8_t>(value & 0xFFU));
  out.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xFFU));
  out.push_back(static_cast<std::uint8_t>((value >> 16U) & 0xFFU));
  out.push_back(static_cast<std::uint8_t>((value >> 24U) & 0xFFU));
}

inline void put_le64(PmrVector<std::uint8_t>& out, std::uint64_t value) {
  for (std::uint32_t i = 0; i < 8U; i += 1U) {
    out.push_back(static_cast<std::uint8_t>((value >> (8U * i)) & 0xFFU));
  }
}

[[nodiscard]] inline std::uint32_t read_le32(std::span<const std::uint8_t> data, std::size_t offset) noexcept {
  return static_cast<std::uint32_t>(data[offset]) | (static_cast<std::uint32_t>(data[offset + 1U]) << 8U) |
         (static_cast<std::uint32_t>(data[offset + 2U]) << 16U) |
         (static_cast<std::uint32_t>(data[offset + 3U]) << 24U);
}

[[nodiscard]] inline std::uint64_t read_le64(std::span<const std::uint8_t> data, std::size_t offset) noexcept {
  std::uint64_t value = 0;
  for (std::uint32_t i = 0; i < 8U; i += 1U) {
    value |= static_cast<std::uint64_t>(data[offset + i]) << (8U * i);
  }
  return value;
}

} // namespace tailpeer::detail
