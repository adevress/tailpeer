#pragma once

// Small direct-style network / file helpers shared by the effio-based modules.

#include <cstdint>
#include <span>
#include <string>
#include <string_view>

#include <dojio/error.hpp>
#include <dojio/fd.hpp>
#include <dojio/result.hpp>
#include <dojio/socket.hpp>

#include <tailpeer/error.hpp>
#include <tailpeer/pmr.hpp>

namespace tailpeer::detail {

/// Converts a dojio ErrorCode into a TailpeerError with a contextual message.
[[nodiscard]] TailpeerError from_dojio_error(const dojio::ErrorCode& error, std::string_view context,
                                             ErrorOpcode opcode = ErrorOpcode::IoFailure);

/// Converts a dojio DojioError into a TailpeerError.
[[nodiscard]] TailpeerError from_dojio_error(const dojio::DojioError& error, std::string_view context,
                                             ErrorOpcode opcode = ErrorOpcode::IoFailure);

/// Writes the whole byte span on a connected stream socket, looping over short
/// writes; suspends the calling fiber through dojio::effio.
[[nodiscard]] Result<void> write_all(dojio::FileDescriptor fd, std::span<const std::uint8_t> bytes);

/// Writes a string on a connected stream socket.
[[nodiscard]] Result<void> write_all(dojio::FileDescriptor fd, std::string_view text);

/// Reads up to buffer.size() bytes from a connected stream socket. Returns the
/// byte count; 0 means EOF.
[[nodiscard]] Result<std::uint64_t> read_some(dojio::FileDescriptor fd, std::span<std::uint8_t> buffer);

/// Writes all bytes to an arbitrary file descriptor (regular file / stdout).
[[nodiscard]] Result<void> file_write_all(dojio::FileDescriptor fd, std::span<const std::byte> bytes);

/// Creates a socket through dojio::create_socket and returns an error on failure.
[[nodiscard]] Result<dojio::FileDescriptor> make_socket(dojio::AddressFamily family, dojio::SocketType type,
                                                        dojio::SocketProtocol protocol);

/// Binds an IPv4 socket to INADDR_ANY:port (port 0 = ephemeral) and returns the
/// assigned port.
[[nodiscard]] Result<std::uint16_t> bind_ipv4_any(dojio::FileDescriptor fd, std::uint16_t port);

/// Converts a string to a PmrVector<uint8_t>.
[[nodiscard]] PmrVector<std::uint8_t> bytes_from_string(std::string_view text,
                                                        std::pmr::memory_resource* resource = default_resource());

} // namespace tailpeer::detail
