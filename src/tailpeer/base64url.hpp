#pragma once

#include <cstdint>
#include <memory_resource>
#include <span>
#include <string>
#include <string_view>

#include <tailpeer/error.hpp>
#include <tailpeer/pmr.hpp>

namespace tailpeer::base64url {

[[nodiscard]] std::string encode(std::span<const std::uint8_t> data);

[[nodiscard]] Result<PmrVector<std::uint8_t>> decode(std::string_view text,
                                                     std::pmr::memory_resource* resource = default_resource());

} // namespace tailpeer::base64url
