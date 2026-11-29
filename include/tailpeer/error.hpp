#pragma once

#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>

#include <tl/expected.hpp>

namespace tailpeer {

/// High-level error category reported by tailpeer operations.
enum class ErrorOpcode : std::uint32_t {
  InvalidArgument = 1,
  InvalidAddress = 2,
  DerpMapFetch = 3,
  DerpProtocol = 4,
  MeowTimeout = 5,
  WireGuardHandshake = 6,
  ConnectionRefused = 7,
  ConnectionReset = 8,
  EndOfFile = 9,
  Closed = 10,
  Timeout = 11,
  Cancelled = 12,
  IoFailure = 13,
  TlsFailure = 14,
  DnsFailure = 15,
  Unsupported = 16,
};

struct TailpeerError {
  ErrorOpcode opcode = ErrorOpcode::InvalidArgument;
  std::int32_t sys_errno = 0;
  std::string message;

  bool operator==(const TailpeerError& other) const = default;
};

template <typename T> using Result = tl::expected<T, TailpeerError>;

/// Builds a TailpeerError without repeating the struct name at every call site.
[[nodiscard]] TailpeerError make_error(ErrorOpcode opcode, std::string message,
                                       std::int32_t sys_errno = 0);

/// Convenience helper for demos and CLI (mirrors dojio::result_or_fail).
template <typename T> T result_or_fail(Result<T> result, std::string_view context) {
  if (!result) {
    throw std::runtime_error(std::string(context) + ": " + result.error().message);
  }
  return std::move(*result);
}

} // namespace tailpeer
