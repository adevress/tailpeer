#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <string_view>

#include <tailpeer/error.hpp>

namespace tailpeer::base64url {

[[nodiscard]] std::string encode(std::span<const std::uint8_t> data);

[[nodiscard]] Result<std::vector<std::uint8_t>> decode(std::string_view text);

} // namespace tailpeer::base64url
