#include "cbor_codec.hpp"

#include <cstring>
#include <limits>

namespace tailpeer::cbor {
namespace {

/// Maximum CBOR nesting depth accepted while skipping unknown values (H-06).
constexpr std::size_t k_max_cbor_depth = 32U;

TailpeerError cbor_error(std::string_view message) {
  return make_error(ErrorOpcode::InvalidAddress, std::string(message));
}

} // namespace

void Writer::head(std::uint8_t major, std::uint64_t value) {
  const auto base = static_cast<std::uint8_t>(major << 5U);
  if (value < 24U) {
    out_.push_back(static_cast<std::uint8_t>(base | value));
  } else if (value <= 0xFFU) {
    out_.push_back(static_cast<std::uint8_t>(base | 24U));
    out_.push_back(static_cast<std::uint8_t>(value));
  } else if (value <= 0xFFFFU) {
    out_.push_back(static_cast<std::uint8_t>(base | 25U));
    out_.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xFFU));
    out_.push_back(static_cast<std::uint8_t>(value & 0xFFU));
  } else if (value <= 0xFFFFFFFFULL) {
    out_.push_back(static_cast<std::uint8_t>(base | 26U));
    for (int shift = 24; shift >= 0; shift -= 8) {
      out_.push_back(static_cast<std::uint8_t>((value >> static_cast<std::uint32_t>(shift)) & 0xFFU));
    }
  } else {
    out_.push_back(static_cast<std::uint8_t>(base | 27U));
    for (int shift = 56; shift >= 0; shift -= 8) {
      out_.push_back(static_cast<std::uint8_t>((value >> static_cast<std::uint32_t>(shift)) & 0xFFU));
    }
  }
}

void Writer::map(std::uint64_t count) { head(5U, count); }
void Writer::array(std::uint64_t count) { head(4U, count); }
void Writer::text(std::string_view value) {
  head(3U, value.size());
  out_.insert(out_.end(), value.begin(), value.end());
}
void Writer::bytes(std::span<const std::uint8_t> value) {
  head(2U, value.size());
  out_.insert(out_.end(), value.begin(), value.end());
}
void Writer::uint(std::uint64_t value) { head(0U, value); }
void Writer::integer(std::int64_t value) {
  if (value >= 0) {
    head(0U, static_cast<std::uint64_t>(value));
  } else {
    head(1U, static_cast<std::uint64_t>(-1 - value));
  }
}
void Writer::boolean(bool value) { out_.push_back(value ? 0xF5U : 0xF4U); }
void Writer::null() { out_.push_back(0xF6U); }

Result<std::uint8_t> Reader::peek() {
  if (pos_ >= data_.size()) {
    return tl::unexpected(cbor_error("unexpected end of CBOR"));
  }
  return data_[pos_];
}

Result<std::uint8_t> Reader::take() {
  if (pos_ >= data_.size()) {
    return tl::unexpected(cbor_error("unexpected end of CBOR"));
  }
  return data_[pos_++];
}

Result<std::uint64_t> Reader::read_uint_value(std::uint8_t additional) {
  if (additional < 24U) {
    return static_cast<std::uint64_t>(additional);
  }
  std::size_t count = 0;
  if (additional == 24U) {
    count = 1;
  } else if (additional == 25U) {
    count = 2;
  } else if (additional == 26U) {
    count = 4;
  } else if (additional == 27U) {
    count = 8;
  } else {
    return tl::unexpected(cbor_error("unsupported CBOR additional information"));
  }
  if (data_.size() - pos_ < count) {
    return tl::unexpected(cbor_error("truncated CBOR integer"));
  }
  std::uint64_t value = 0;
  for (std::size_t i = 0; i < count; i += 1) {
    value = (value << 8U) | static_cast<std::uint64_t>(data_[pos_ + i]);
  }
  pos_ += count;
  return value;
}

Result<std::uint64_t> Reader::head(std::uint8_t& major) {
  const auto first = take();
  if (!first) {
    return tl::unexpected(first.error());
  }
  major = static_cast<std::uint8_t>((*first >> 5U) & 0x07U);
  const auto additional = static_cast<std::uint8_t>(*first & 0x1FU);
  return read_uint_value(additional);
}

Result<std::uint64_t> Reader::map_start() {
  std::uint8_t major = 0;
  const auto count = head(major);
  if (!count) {
    return count;
  }
  if (major != 5U) {
    return tl::unexpected(cbor_error("expected CBOR map"));
  }
  return count;
}

Result<std::uint64_t> Reader::array_start() {
  std::uint8_t major = 0;
  const auto count = head(major);
  if (!count) {
    return count;
  }
  if (major != 4U) {
    return tl::unexpected(cbor_error("expected CBOR array"));
  }
  return count;
}

Result<std::string> Reader::text() {
  std::uint8_t major = 0;
  const auto length = head(major);
  if (!length) {
    return tl::unexpected(length.error());
  }
  if (major != 3U) {
    return tl::unexpected(cbor_error("expected CBOR text string"));
  }
  if (data_.size() - pos_ < *length) {
    return tl::unexpected(cbor_error("truncated CBOR text string"));
  }
  std::string out(reinterpret_cast<const char*>(data_.data() + pos_), static_cast<std::size_t>(*length));
  pos_ += static_cast<std::size_t>(*length);
  return out;
}

Result<PmrVector<std::uint8_t>> Reader::bytes(std::pmr::memory_resource* resource) {
  std::uint8_t major = 0;
  const auto length = head(major);
  if (!length) {
    return tl::unexpected(length.error());
  }
  if (major != 2U) {
    return tl::unexpected(cbor_error("expected CBOR byte string"));
  }
  if (data_.size() - pos_ < *length) {
    return tl::unexpected(cbor_error("truncated CBOR byte string"));
  }
  PmrVector<std::uint8_t> out(data_.begin() + static_cast<std::ptrdiff_t>(pos_),
                              data_.begin() + static_cast<std::ptrdiff_t>(pos_ + *length), resource);
  pos_ += static_cast<std::size_t>(*length);
  return out;
}

Result<std::uint64_t> Reader::uint() {
  std::uint8_t major = 0;
  const auto value = head(major);
  if (!value) {
    return value;
  }
  if (major != 0U) {
    return tl::unexpected(cbor_error("expected CBOR unsigned integer"));
  }
  return value;
}

Result<std::int64_t> Reader::integer() {
  std::uint8_t major = 0;
  const auto value = head(major);
  if (!value) {
    return tl::unexpected(value.error());
  }
  if (major == 0U) {
    if (*value > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
      return tl::unexpected(cbor_error("CBOR integer overflow"));
    }
    return static_cast<std::int64_t>(*value);
  }
  if (major == 1U) {
    if (*value > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
      return tl::unexpected(cbor_error("CBOR negative integer overflow"));
    }
    return -1 - static_cast<std::int64_t>(*value);
  }
  return tl::unexpected(cbor_error("expected CBOR integer"));
}

Result<bool> Reader::boolean() {
  const auto value = take();
  if (!value) {
    return tl::unexpected(value.error());
  }
  if (*value == 0xF5U) {
    return true;
  }
  if (*value == 0xF4U) {
    return false;
  }
  return tl::unexpected(cbor_error("expected CBOR boolean"));
}

Result<bool> Reader::is_null() {
  const auto value = peek();
  if (!value) {
    return tl::unexpected(value.error());
  }
  return *value == 0xF6U;
}

bool Reader::next_is_null() const noexcept { return pos_ < data_.size() && data_[pos_] == 0xF6U; }

Result<void> Reader::skip() { return skip_depth(0); }

Result<void> Reader::skip_depth(std::size_t depth) {
  // Bound recursion: an untrusted tc... address can carry deeply nested 1-byte
  // CBOR arrays that would otherwise overflow the thread stack (H-06).
  if (depth > k_max_cbor_depth) {
    return tl::unexpected(cbor_error("CBOR nesting too deep"));
  }
  const auto value = peek();
  if (!value) {
    return tl::unexpected(value.error());
  }
  std::uint8_t major = 0;
  const auto length = head(major);
  if (!length) {
    return tl::unexpected(length.error());
  }
  switch (major) {
  case 0U:
  case 1U:
  case 7U:
    return {};
  case 2U:
  case 3U:
    if (data_.size() - pos_ < *length) {
      return tl::unexpected(cbor_error("truncated CBOR string"));
    }
    pos_ += static_cast<std::size_t>(*length);
    return {};
  case 4U:
    // Every element needs at least one byte; reject an impossible length before
    // iterating (also avoids any length arithmetic overflow) (H-06).
    if (*length > data_.size() - pos_) {
      return tl::unexpected(cbor_error("CBOR array length exceeds input"));
    }
    for (std::uint64_t i = 0; i < *length; i += 1U) {
      const auto result = skip_depth(depth + 1U);
      if (!result) {
        return result;
      }
    }
    return {};
  case 5U:
    // A map needs two one-byte tokens per entry; `*length * 2` would overflow
    // uint64 for a crafted length, so bound it by the remaining input and loop
    // over entries instead (H-06).
    if (*length > (data_.size() - pos_) / 2U) {
      return tl::unexpected(cbor_error("CBOR map length exceeds input"));
    }
    for (std::uint64_t i = 0; i < *length; i += 1U) {
      auto result = skip_depth(depth + 1U);
      if (!result) {
        return result;
      }
      result = skip_depth(depth + 1U);
      if (!result) {
        return result;
      }
    }
    return {};
  default:
    return tl::unexpected(cbor_error("unsupported CBOR major type"));
  }
}

} // namespace tailpeer::cbor
