#include <tailpeer/diagnostics.hpp>

#include <mutex>
#include <utility>

#include "log.hpp"

namespace tailpeer {

namespace {

/// Process-wide diagnostic state, guarded because a process may run multiple
/// schedulers on different threads.
struct LogState {
  LogHandler handler{};
  LogLevel level = LogLevel::Warn;
};

std::mutex& state_mutex() {
  static std::mutex mutex;
  return mutex;
}

LogState& state() noexcept {
  static LogState instance;
  return instance;
}

} // namespace

void set_log_handler(LogHandler handler) {
  const std::lock_guard<std::mutex> lock(state_mutex());
  state().handler = std::move(handler);
}

void set_log_level(LogLevel level) noexcept {
  const std::lock_guard<std::mutex> lock(state_mutex());
  state().level = level;
}

LogLevel log_level() noexcept {
  const std::lock_guard<std::mutex> lock(state_mutex());
  return state().level;
}

bool log_enabled(LogLevel level) noexcept {
  const std::lock_guard<std::mutex> lock(state_mutex());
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
  LogHandler handler{};
  {
    const std::lock_guard<std::mutex> lock(state_mutex());
    const auto& current = state();
    if (!current.handler || level < current.level) {
      return;
    }
    handler = current.handler;
  }
  handler(level, message);
}

} // namespace detail

} // namespace tailpeer
