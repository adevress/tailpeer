#pragma once

#include <string_view>
#include <utility>

#include <fmt/format.h>

#include <tailpeer/diagnostics.hpp>

namespace tailpeer::detail {

/// Forwards an already formatted message to the installed log handler.
/// Implemented in diagnostics.cpp.
void log_message(LogLevel level, std::string_view message);

/// Formats and emits one diagnostic message when `level` is enabled.
template <typename... Args> void log(LogLevel level, fmt::format_string<Args...> format, Args&&... args) {
  if (!log_enabled(level)) {
    return;
  }
  log_message(level, fmt::format(format, std::forward<Args>(args)...));
}

} // namespace tailpeer::detail
