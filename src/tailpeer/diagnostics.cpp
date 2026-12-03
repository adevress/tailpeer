#include <tailpeer/diagnostics.hpp>

#include <utility>

#include "log.hpp"

namespace tailpeer {

namespace {

/// Process-wide diagnostic state. Diagnostics are emitted from the single
/// dojio::RingEngine thread, so no synchronisation is needed.
struct LogState {
  LogHandler handler{};
  LogLevel level = LogLevel::Warn;
};

LogState& state() noexcept {
  static LogState instance;
  return instance;
}

} // namespace

void set_log_handler(LogHandler handler) { state().handler = std::move(handler); }

void set_log_level(LogLevel level) noexcept { state().level = level; }

LogLevel log_level() noexcept { return state().level; }

bool log_enabled(LogLevel level) noexcept {
  const auto& current = state();
  return static_cast<bool>(current.handler) && level >= current.level;
}

std::string_view to_string(LogLevel level) noexcept {
  switch (level) {
  case LogLevel::Debug:
    return "debug";
  case LogLevel::Info:
    return "info";
  case LogLevel::Warn:
    return "warn";
  case LogLevel::Error:
    return "error";
  }
  return "?";
}

namespace detail {

void log_message(LogLevel level, std::string_view message) {
  const auto& current = state();
  if (current.handler && level >= current.level) {
    current.handler(level, message);
  }
}

} // namespace detail

} // namespace tailpeer
