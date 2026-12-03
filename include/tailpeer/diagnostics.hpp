#pragma once

#include <cstdint>
#include <functional>
#include <string_view>

namespace tailpeer {

/// Severity of a diagnostic message emitted by the tunnel internals.
enum class LogLevel : std::uint8_t {
  Debug = 0, ///< per-phase tracing of tunnel setup, hole punching and queries (--verbose)
  Info = 1,  ///< high-level lifecycle events
  Warn = 2,  ///< recoverable anomalies (default)
  Error = 3, ///< failed operations
};

/// Sink for diagnostic messages. Installed process-wide (see set_log_handler).
using LogHandler = std::function<void(LogLevel level, std::string_view message)>;

/// Installs the process-wide diagnostic sink. An empty handler disables all
/// diagnostics, which is the default (the library never writes to stdout/stderr
/// on its own).
void set_log_handler(LogHandler handler);

/// Minimum level forwarded to the installed handler (default: LogLevel::Warn).
void set_log_level(LogLevel level) noexcept;
[[nodiscard]] LogLevel log_level() noexcept;

/// True when a message of `level` would reach the installed handler. Callers
/// can use it to skip building expensive diagnostics.
[[nodiscard]] bool log_enabled(LogLevel level) noexcept;

/// Short lower-case name of a level ("debug", "info", "warn", "error").
[[nodiscard]] std::string_view to_string(LogLevel level) noexcept;

} // namespace tailpeer
