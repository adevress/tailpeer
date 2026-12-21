#pragma once

#include <cstdint>
#include <memory_resource>
#include <span>
#include <string>
#include <string_view>

#include <tailpeer/error.hpp>
#include <tailpeer/pmr.hpp>

namespace tailpeer::cbor {

class Writer {
public:
  explicit Writer(std::pmr::memory_resource* resource = default_resource()) : out_(resource) {}

  void map(std::uint64_t count);
  void array(std::uint64_t count);
  void text(std::string_view value);
  void bytes(std::span<const std::uint8_t> value);
  void uint(std::uint64_t value);
  void integer(std::int64_t value);
  void boolean(bool value);
  void null();

  [[nodiscard]] const PmrVector<std::uint8_t>& data() const noexcept { return out_; }
  [[nodiscard]] PmrVector<std::uint8_t> take() { return std::move(out_); }

private:
  void head(std::uint8_t major, std::uint64_t value);

  PmrVector<std::uint8_t> out_;
};

class Reader {
public:
  explicit Reader(std::span<const std::uint8_t> data) : data_(data) {}

  [[nodiscard]] bool at_end() const noexcept { return pos_ >= data_.size(); }
  [[nodiscard]] std::size_t position() const noexcept { return pos_; }

  Result<std::uint64_t> map_start();
  Result<std::uint64_t> array_start();
  Result<std::string> text();
  Result<PmrVector<std::uint8_t>> bytes(std::pmr::memory_resource* resource = default_resource());
  Result<std::uint64_t> uint();
  Result<std::int64_t> integer();
  Result<bool> boolean();
  Result<bool> is_null();
  Result<void> skip();

  /// True when the next byte is CBOR null (0xf6).
  [[nodiscard]] bool next_is_null() const noexcept;

private:
  static constexpr std::uint32_t k_max_skip_depth = 32;

  Result<std::uint8_t> peek();
  Result<std::uint8_t> take();
  Result<std::uint64_t> head(std::uint8_t& major);
  Result<std::uint64_t> read_uint_value(std::uint8_t additional);
  Result<void> skip_depth(std::uint32_t depth);

  std::span<const std::uint8_t> data_{};
  std::size_t pos_ = 0;
};

} // namespace tailpeer::cbor
