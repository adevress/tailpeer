#include <tailpeer/stream.hpp>

namespace tailpeer {

void TcpStream::close() {
  if (state_) {
    state_->close();
  }
}

dojio::Ipv6Endpoint TcpStream::local_endpoint() const noexcept {
  return state_ ? state_->local_endpoint() : dojio::Ipv6Endpoint{};
}

dojio::Ipv6Endpoint TcpStream::remote_endpoint() const noexcept {
  return state_ ? state_->remote_endpoint() : dojio::Ipv6Endpoint{};
}

NodePublic TcpStream::peer_key() const noexcept { return state_ ? state_->peer_key() : NodePublic{}; }

void UdpFlow::close() {
  if (state_) {
    state_->close();
  }
}

dojio::Ipv6Endpoint UdpFlow::local_endpoint() const noexcept {
  return state_ ? state_->local_endpoint() : dojio::Ipv6Endpoint{};
}

dojio::Ipv6Endpoint UdpFlow::remote_endpoint() const noexcept {
  return state_ ? state_->remote_endpoint() : dojio::Ipv6Endpoint{};
}

NodePublic UdpFlow::peer_key() const noexcept { return state_ ? state_->peer_key() : NodePublic{}; }

std::uint16_t Listener::port() const noexcept { return state_ ? state_->port() : 0; }

void Listener::close() {
  if (state_) {
    state_->close();
  }
}

} // namespace tailpeer
