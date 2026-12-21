#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <type_traits>

namespace tailpeer {

/// Securely overwrites sensitive bytes in memory in a way the compiler cannot
/// elide as a dead store (backed by libsodium's `sodium_memzero`).
void secure_zero(std::span<std::byte> bytes) noexcept;

/// Overload for `std::uint8_t` byte buffers.
void secure_zero(std::span<std::uint8_t> bytes) noexcept;

/// Securely zeroes a trivially-copyable object in place (e.g. a fixed-size key
/// array or cipher state struct). Rejects pointers and spans to avoid zeroing a
/// handle instead of the referenced bytes.
template <typename T>
  requires(std::is_trivially_copyable_v<T> && !std::is_const_v<T> && !std::is_pointer_v<T>)
void secure_zero_object(T& value) noexcept {
  secure_zero(std::as_writable_bytes(std::span<T, 1>(&value, 1U)));
}

} // namespace tailpeer
