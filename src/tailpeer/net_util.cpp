#include "net_util.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <string>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <dojio/fiber.hpp>
#include <dojio/operations.hpp>
#include <dojio/result.hpp>
#include <fmt/format.h>

namespace tailpeer::detail {

namespace {
std::int32_t errno_of(const dojio::ErrorCode& error) noexcept {
  if (const auto* io = std::get_if<dojio::IoError>(&error)) {
    return io->value;
  }
  return 0;
}
} // namespace

TailpeerError from_dojio_error(const dojio::ErrorCode& error, std::string_view context, ErrorOpcode opcode) {
  const std::int32_t code = errno_of(error);
  if (code == 0) {
    return make_error(opcode == ErrorOpcode::IoFailure ? ErrorOpcode::Cancelled : opcode,
                      fmt::format("{}: operation cancelled", context));
  }
  return make_error(opcode, fmt::format("{}: {}", context, dojio::detail::describe(error)), code);
}

TailpeerError from_dojio_error(const dojio::DojioError& error, std::string_view context, ErrorOpcode opcode) {
  return make_error(opcode, fmt::format("{}: {}", context, error.message));
}

Result<void> write_all(dojio::FileDescriptor fd, std::span<const std::uint8_t> bytes) {
  std::uint64_t offset = 0;
  while (offset < bytes.size()) {
    auto sent = dojio::effio::send(fd, bytes.subspan(static_cast<std::size_t>(offset)));
    if (!sent) {
      return tl::unexpected(from_dojio_error(sent.error(), "send failed"));
    }
    if (sent->size == 0) {
      return tl::unexpected(make_error(ErrorOpcode::IoFailure, "send made no progress"));
    }
    offset += sent->size;
  }
  return {};
}

Result<void> write_all(dojio::FileDescriptor fd, std::string_view text) {
  return write_all(fd, std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(text.data()), text.size()));
}

Result<std::uint64_t> read_some(dojio::FileDescriptor fd, std::span<std::uint8_t> buffer) {
  auto recvd = dojio::effio::recv(fd, buffer);
  if (!recvd) {
    return tl::unexpected(from_dojio_error(recvd.error(), "recv failed"));
  }
  return std::min<std::uint64_t>(recvd->size, buffer.size());
}

Result<void> file_write_all(dojio::FileDescriptor fd, std::span<const std::byte> bytes) {
  std::uint64_t offset = 0;
  while (offset < bytes.size()) {
    auto written = dojio::effio::write(fd, bytes.subspan(static_cast<std::size_t>(offset)));
    if (!written) {
      return tl::unexpected(from_dojio_error(written.error(), "write failed"));
    }
    if (written->size == 0) {
      return tl::unexpected(make_error(ErrorOpcode::IoFailure, "write made no progress"));
    }
    offset += written->size;
  }
  return {};
}

Result<dojio::FileDescriptor> make_socket(dojio::AddressFamily family, dojio::SocketType type,
                                          dojio::SocketProtocol protocol) {
  auto created = dojio::create_socket(family, type, protocol, dojio::SocketFlag::CloExec);
  if (!created) {
    return tl::unexpected(from_dojio_error(created.error(), "socket() failed"));
  }
  return *created;
}

Result<std::uint16_t> bind_ipv4_any(dojio::FileDescriptor fd, std::uint16_t port) {
  auto bound = dojio::effio::bind(fd, dojio::Ipv4Endpoint{0U, port});
  if (!bound) {
    return tl::unexpected(from_dojio_error(bound.error(), "bind() failed"));
  }
  sockaddr_in addr{};
  socklen_t len = sizeof(addr);
  if (::getsockname(fd.value(), reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
    return tl::unexpected(make_error(ErrorOpcode::IoFailure, "getsockname() failed", errno));
  }
  return static_cast<std::uint16_t>(ntohs(addr.sin_port));
}

PmrVector<std::uint8_t> bytes_from_string(std::string_view text, std::pmr::memory_resource* resource) {
  PmrVector<std::uint8_t> out(resource);
  out.reserve(text.size());
  for (const char c : text) {
    out.push_back(static_cast<std::uint8_t>(c));
  }
  return out;
}

} // namespace tailpeer::detail
