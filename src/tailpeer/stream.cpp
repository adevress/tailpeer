#include <tailpeer/stream.hpp>

namespace tailpeer {
namespace {

/// Every handle method on a default-constructed (invalid) handle reports the
/// same error instead of dereferencing a null state.
[[nodiscard]] TailpeerError closed_handle_error() {
  return make_error(ErrorOpcode::Closed, "stream handle is not connected");
}

} // namespace

Result<std::uint64_t> TcpStream::read(std::span<std::byte> buffer) {
  if (!state_) {
    return tl::unexpected(closed_handle_error());
  }
  return state_->read(buffer);
}

Result<PmrVector<std::byte>> TcpStream::read_some(std::uint64_t max_bytes, std::pmr::memory_resource* resource) {
  if (!state_) {
    return tl::unexpected(closed_handle_error());
  }
  PmrVector<std::byte> buffer(static_cast<std::size_t>(max_bytes), resource);
  auto count = state_->read(buffer);
  if (!count) {
    return tl::unexpected(count.error());
  }
  buffer.resize(static_cast<std::size_t>(*count));
  return buffer;
}

Result<void> TcpStream::write(std::span<const std::byte> bytes) {
  if (!state_) {
    return tl::unexpected(closed_handle_error());
  }
  return state_->write(bytes);
}

Result<void> TcpStream::close_write() {
  if (!state_) {
    return tl::unexpected(closed_handle_error());
  }
  return state_->close_write();
}

void TcpStream::close() {
  if (auto keep = state_) {
    keep->close();
  }
}

dojio::Ipv6Endpoint TcpStream::local_endpoint() const noexcept {
  return state_ ? state_->local_endpoint() : dojio::Ipv6Endpoint{};
}

dojio::Ipv6Endpoint TcpStream::remote_endpoint() const noexcept {
  return state_ ? state_->remote_endpoint() : dojio::Ipv6Endpoint{};
}

NodePublic TcpStream::peer_key() const noexcept { return state_ ? state_->peer_key() : NodePublic{}; }

Result<std::uint64_t> UdpFlow::receive(std::span<std::byte> buffer) {
  if (!state_) {
    return tl::unexpected(closed_handle_error());
  }
  return state_->receive(buffer);
}

Result<PmrVector<std::byte>> UdpFlow::receive_some(std::uint64_t max_bytes, std::pmr::memory_resource* resource) {
  if (!state_) {
    return tl::unexpected(closed_handle_error());
  }
  PmrVector<std::byte> buffer(static_cast<std::size_t>(max_bytes), resource);
  auto count = state_->receive(buffer);
  if (!count) {
    return tl::unexpected(count.error());
  }
  buffer.resize(static_cast<std::size_t>(*count));
  return buffer;
}

Result<void> UdpFlow::send(std::span<const std::byte> bytes) {
  if (!state_) {
    return tl::unexpected(closed_handle_error());
  }
  return state_->send(bytes);
}

void UdpFlow::close() {
  if (auto keep = state_) {
    keep->close();
  }
}

dojio::Ipv6Endpoint UdpFlow::local_endpoint() const noexcept {
  return state_ ? state_->local_endpoint() : dojio::Ipv6Endpoint{};
}

dojio::Ipv6Endpoint UdpFlow::remote_endpoint() const noexcept {
  return state_ ? state_->remote_endpoint() : dojio::Ipv6Endpoint{};
}

NodePublic UdpFlow::peer_key() const noexcept { return state_ ? state_->peer_key() : NodePublic{}; }

Result<TcpStream> Listener::accept_tcp() {
  if (!state_) {
    return tl::unexpected(closed_handle_error());
  }
  return state_->accept_tcp();
}

Result<UdpFlow> Listener::accept_udp() {
  if (!state_) {
    return tl::unexpected(closed_handle_error());
  }
  return state_->accept_udp();
}

std::uint16_t Listener::port() const noexcept { return state_ ? state_->port() : 0; }

void Listener::close() {
  if (state_) {
    state_->close();
  }
}

} // namespace tailpeer
