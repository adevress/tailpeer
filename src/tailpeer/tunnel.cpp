#include "tunnel.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <deque>
#include <type_traits>
#include <utility>
#include <variant>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <dojio/operations.hpp>
#include <dojio/result.hpp>
#include <fmt/format.h>

#include "crypto.hpp"

namespace tailpeer::detail {
namespace {

TailpeerError from_dojio(const dojio::ErrorCode& error, std::string_view context) {
  std::string message = std::string(context);
  if (std::holds_alternative<dojio::IoError>(error)) {
    message += ": ";
    message += dojio::detail::describe(error);
  } else {
    message += ": cancelled";
  }
  return make_error(ErrorOpcode::IoFailure, std::move(message));
}

void put_u16(PmrVector<std::uint8_t>& out, std::uint16_t value) {
  out.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xFFU));
  out.push_back(static_cast<std::uint8_t>(value & 0xFFU));
}

std::uint16_t read_u16(std::span<const std::uint8_t> data, std::size_t offset) {
  return static_cast<std::uint16_t>((static_cast<std::uint16_t>(data[offset]) << 8U) |
                                    static_cast<std::uint16_t>(data[offset + 1U]));
}

std::uint32_t read_u32(std::span<const std::uint8_t> data, std::size_t offset) {
  return (static_cast<std::uint32_t>(data[offset]) << 24U) | (static_cast<std::uint32_t>(data[offset + 1U]) << 16U) |
         (static_cast<std::uint32_t>(data[offset + 2U]) << 8U) | static_cast<std::uint32_t>(data[offset + 3U]);
}

std::array<std::uint8_t, 12> make_nonce(std::uint64_t counter) {
  std::array<std::uint8_t, 12> nonce{};
  for (std::size_t i = 0; i < 8U; i += 1U) {
    nonce[11U - i] = static_cast<std::uint8_t>((counter >> (8U * i)) & 0xFFU);
  }
  return nonce;
}

} // namespace

PmrVector<std::uint8_t> encode_tunnel_frame(TunnelFrameType type, std::uint32_t id,
                                            std::span<const std::uint8_t> payload,
                                            std::pmr::memory_resource* resource) {
  // resize() performs the single allocation; the header and payload are then
  // written in place, so the frame is built with exactly one allocation.
  PmrVector<std::uint8_t> out(9U + payload.size(), resource);
  out[0] = static_cast<std::uint8_t>(type);
  const std::uint32_t length = static_cast<std::uint32_t>(payload.size());
  out[1] = static_cast<std::uint8_t>((id >> 24U) & 0xFFU);
  out[2] = static_cast<std::uint8_t>((id >> 16U) & 0xFFU);
  out[3] = static_cast<std::uint8_t>((id >> 8U) & 0xFFU);
  out[4] = static_cast<std::uint8_t>(id & 0xFFU);
  out[5] = static_cast<std::uint8_t>((length >> 24U) & 0xFFU);
  out[6] = static_cast<std::uint8_t>((length >> 16U) & 0xFFU);
  out[7] = static_cast<std::uint8_t>((length >> 8U) & 0xFFU);
  out[8] = static_cast<std::uint8_t>(length & 0xFFU);
  if (!payload.empty()) {
    std::memcpy(out.data() + 9U, payload.data(), payload.size());
  }
  return out;
}

Result<TunnelFrame> decode_tunnel_frame(std::span<const std::uint8_t> bytes, std::pmr::memory_resource* resource) {
  if (bytes.size() < 9U) {
    return tl::unexpected(make_error(ErrorOpcode::DerpProtocol, "tunnel frame too short"));
  }
  const auto type = static_cast<TunnelFrameType>(bytes[0]);
  const std::uint32_t id = read_u32(bytes, 1);
  const std::uint32_t length = read_u32(bytes, 5);
  if (bytes.size() != 9U + static_cast<std::size_t>(length)) {
    return tl::unexpected(make_error(ErrorOpcode::DerpProtocol, "tunnel frame length mismatch"));
  }
  TunnelFrame frame(resource);
  frame.type = type;
  frame.id = id;
  frame.payload.assign(bytes.begin() + 9, bytes.end());
  return frame;
}

// ---------------------------------------------------------------------------
// AsyncConnection
// ---------------------------------------------------------------------------

AsyncConnection::AsyncConnection(dojio::RingEngine& ring, dojio::FileDescriptor fd, FrameHandler on_frame,
                                 CloseHandler on_close, std::pmr::memory_resource* resource)
    : ring_(ring), fd_(fd), resource_(resource), on_frame_(std::move(on_frame)), on_close_(std::move(on_close)),
      parser_(resource), write_queue_(resource) {}

AsyncConnection::~AsyncConnection() = default;

void AsyncConnection::start() { read_loop(); }

void AsyncConnection::read_loop() {
  if (closed_) {
    return;
  }
  // std::uint8_t satisfies dojio::BufferLike, so the recv buffer feeds the
  // parser directly without a std::byte conversion.
  auto buffer = PmrVector<std::uint8_t>(64U * 1024U, resource_);
  ring_.submit(dojio::recv(fd_, std::move(buffer)),
               [self = shared_from_this()](dojio::RingEngine&,
                                           dojio::Result<dojio::RecvResult<PmrVector<std::uint8_t>>> result) {
                 if (self->closed_) {
                   return;
                 }
                 if (!result) {
                   self->fail();
                   return;
                 }
                 if (result->size == 0) {
                   self->close();
                   return;
                 }
                 const auto count = static_cast<std::size_t>(result->size);
                 const auto span = std::span<const std::uint8_t>(result->buffer.data(), count);
                 auto frames = self->parser_.feed(span);
                 if (!frames) {
                   self->fail();
                   return;
                 }
                 for (auto& frame : *frames) {
                   if (self->closed_) {
                     return;
                   }
                   self->on_frame_(self, std::move(frame));
                 }
                 if (!self->closed_) {
                   self->read_loop();
                 }
               });
}

void AsyncConnection::send_frame(DerpFrameType type, PmrVector<std::uint8_t> payload) {
  if (closed_) {
    return;
  }
  write_queue_.push_back(encode_derp_frame(type, payload, resource_));
  if (!writing_) {
    write_loop();
  }
}

void AsyncConnection::write_loop() {
  if (closed_ || write_queue_.empty()) {
    writing_ = false;
    return;
  }
  writing_ = true;
  // Move the queued frame straight into the send operation: no intermediate
  // std::byte copy, no extra allocation.
  auto bytes = std::move(write_queue_.front());
  write_queue_.pop_front();
  ring_.submit(dojio::send(fd_, std::move(bytes)),
               [self = shared_from_this()](dojio::RingEngine&,
                                           dojio::Result<dojio::SendResult<PmrVector<std::uint8_t>>> result) {
                 if (self->closed_) {
                   return;
                 }
                 if (!result) {
                   self->fail();
                   return;
                 }
                 const auto sent = static_cast<std::size_t>(result->size);
                 if (sent < result->buffer.size()) {
                   // Partial write: drop the sent prefix in place (memmove, no
                   // allocation) and requeue the remainder.
                   result->buffer.erase(result->buffer.begin(),
                                        result->buffer.begin() + static_cast<std::ptrdiff_t>(sent));
                   self->write_queue_.push_front(std::move(result->buffer));
                 }
                 if (!self->write_queue_.empty()) {
                   self->write_loop();
                 } else {
                   self->writing_ = false;
                 }
               });
}

void AsyncConnection::close() {
  if (closed_) {
    return;
  }
  closed_ = true;
  if (fd_) {
    ::close(fd_.value());
  }
  if (on_close_) {
    on_close_(shared_from_this());
  }
}

void AsyncConnection::fail() { close(); }

// ---------------------------------------------------------------------------
// DerpConnection
// ---------------------------------------------------------------------------

DerpConnection::DerpConnection(dojio::RingEngine& ring, std::shared_ptr<AsyncConnection> connection, bool is_server,
                               NodePrivate local_key, NodePublic expected_remote, PresharedKey psk,
                               std::pmr::memory_resource* resource)
    : ring_(ring), resource_(resource), connection_(std::move(connection)), is_server_(is_server),
      local_key_(local_key), expected_remote_(expected_remote), psk_(psk), remote_key_(expected_remote) {}

DerpConnection::~DerpConnection() = default;

void DerpConnection::start() {
  connection_->on_frame_ = [self = shared_from_this()](std::shared_ptr<AsyncConnection>, DerpFrame frame) {
    self->handle_frame(std::move(frame));
  };
  connection_->on_close_ = [self = shared_from_this()](std::shared_ptr<AsyncConnection>) {
    if (self->on_close_) {
      self->on_close_(self);
    }
  };
  if (is_server_) {
    connection_->send_frame(DerpFrameType::ServerKey, encode_derp_server_key(local_key_.public_key(), resource_));
  }
  connection_->start();
}

void DerpConnection::handle_frame(DerpFrame frame) {
  if (frame.type == DerpFrameType::KeepAlive) {
    return;
  }
  if (frame.type == DerpFrameType::Ping) {
    connection_->send_frame(DerpFrameType::Pong, frame.payload);
    return;
  }
  if (frame.type == DerpFrameType::Pong) {
    return;
  }
  if (frame.type == DerpFrameType::ServerKey) {
    if (is_server_) {
      return;
    }
    const auto key = parse_derp_server_key(frame.payload);
    if (!key) {
      close();
      return;
    }
    if (!expected_remote_.is_zero() && *key != expected_remote_) {
      close();
      return;
    }
    remote_key_ = *key;
    const auto info =
        encode_derp_client_info(local_key_, remote_key_, R"({"version":2,"canAckPings":true})", resource_);
    if (!info) {
      close();
      return;
    }
    connection_->send_frame(DerpFrameType::ClientInfo, *info);
    return;
  }
  if (frame.type == DerpFrameType::ClientInfo) {
    if (!is_server_) {
      return;
    }
    const auto info = decode_derp_client_info(local_key_, frame.payload, resource_);
    if (!info) {
      close();
      return;
    }
    remote_key_ = info->client;
    const auto server_info =
        encode_derp_server_info(local_key_, remote_key_, R"({"version":2,"canAckPings":true})", resource_);
    if (!server_info) {
      close();
      return;
    }
    connection_->send_frame(DerpFrameType::ServerInfo, *server_info);
    ready_ = true;
    if (on_ready_) {
      on_ready_(shared_from_this(), remote_key_);
    }
    return;
  }
  if (frame.type == DerpFrameType::ServerInfo) {
    if (is_server_) {
      return;
    }
    const auto info = decode_derp_server_info(local_key_, remote_key_, frame.payload, resource_);
    if (!info) {
      close();
      return;
    }
    ready_ = true;
    if (on_ready_) {
      on_ready_(shared_from_this(), remote_key_);
    }
    return;
  }
  if (frame.type == DerpFrameType::SendPacket) {
    if (!is_server_) {
      return;
    }
    const auto packet = decode_derp_packet(frame.payload, resource_);
    if (!packet) {
      close();
      return;
    }
    if (is_meow_packet(packet->second)) {
      const auto meow = parse_meow_ping(packet->second);
      if (meow && on_meow_) {
        on_meow_(shared_from_this(), *meow);
      }
      send_meowed();
      return;
    }
    if (on_packet_) {
      on_packet_(shared_from_this(), packet->second);
    } else {
    }
    return;
  }
  if (frame.type == DerpFrameType::RecvPacket) {
    if (is_server_) {
      return;
    }
    const auto packet = decode_derp_packet(frame.payload, resource_);
    if (!packet) {
      close();
      return;
    }
    if (is_meowed_packet(packet->second)) {
      if (on_meowed_) {
        on_meowed_(shared_from_this());
      }
      return;
    }
    if (on_packet_) {
      on_packet_(shared_from_this(), packet->second);
    }
    return;
  }
}

void DerpConnection::send_meowed() {
  if (is_server_) {
    send_packet(encode_meowed(resource_));
  }
}

void DerpConnection::send_packet(PmrVector<std::uint8_t> payload) {
  if (is_server_) {
    connection_->send_frame(DerpFrameType::RecvPacket, encode_derp_packet(local_key_.public_key(), payload, resource_));
  } else {
    connection_->send_frame(DerpFrameType::SendPacket, encode_derp_packet(expected_remote_, payload, resource_));
  }
}

void DerpConnection::send_ping(std::array<std::uint8_t, 8> payload) {
  connection_->send_frame(DerpFrameType::Ping, encode_derp_ping(payload, resource_));
}

void DerpConnection::close() {
  if (connection_) {
    connection_->close();
  }
}

// ---------------------------------------------------------------------------
// TunnelSession
// ---------------------------------------------------------------------------

TunnelSession::TunnelSession(dojio::RingEngine& ring, std::shared_ptr<DerpConnection> connection, NodePublic local_key,
                             NodePublic remote_key, PresharedKey psk, std::pmr::memory_resource* resource)
    : TunnelSession(ring, std::make_shared<DerpTransport>(std::move(connection)), local_key, remote_key, psk,
                    resource) {}

TunnelSession::TunnelSession(dojio::RingEngine& ring, std::shared_ptr<PacketTransport> transport, NodePublic local_key,
                             NodePublic remote_key, PresharedKey psk, std::pmr::memory_resource* resource)
    : ring_(ring), resource_(resource), transport_(std::move(transport)), local_key_(local_key),
      remote_key_(remote_key), psk_(psk), streams_(resource), flows_(resource), listeners_(resource) {}

TunnelSession::~TunnelSession() = default;

void TunnelSession::set_handlers(TcpHandler on_tcp, UdpHandler on_udp, TcpForwardHandler on_tcp_forward,
                                 UdpForwardHandler on_udp_forward) {
  on_tcp_ = std::move(on_tcp);
  on_udp_ = std::move(on_udp);
  on_tcp_forward_ = std::move(on_tcp_forward);
  on_udp_forward_ = std::move(on_udp_forward);
}

void TunnelSession::register_listener(std::uint16_t port, std::shared_ptr<TunnelListener> listener) {
  listeners_[port] = std::move(listener);
}

void TunnelSession::unregister_listener(std::uint16_t port) { listeners_.erase(port); }

std::uint32_t TunnelSession::next_id() {
  const std::uint32_t id = next_id_;
  next_id_ += 1U;
  if (next_id_ == 0U) {
    next_id_ = 1U;
  }
  return id;
}

Result<TcpStream> TunnelSession::open_tcp(std::uint16_t port) {
  if (closed_) {
    return tl::unexpected(make_error(ErrorOpcode::Closed, "tunnel session closed"));
  }
  const std::uint32_t id = next_id();
  auto stream = std::make_shared<TunnelStream>(ring_, shared_from_this(), id, tc_addr_for_key(local_key_, port),
                                               tc_addr_for_key(remote_key_, 0), remote_key_, resource_);
  streams_[id] = stream;
  TunnelFrame frame(resource_);
  frame.type = TunnelFrameType::OpenTcp;
  frame.id = id;
  put_u16(frame.payload, port);
  send_frame(frame);
  return TcpStream{stream};
}

Result<TcpStream> TunnelSession::open_tcp_forward(IpEndpoint endpoint) {
  if (closed_) {
    return tl::unexpected(make_error(ErrorOpcode::Closed, "tunnel session closed"));
  }
  const std::uint32_t id = next_id();
  dojio::Ipv6Endpoint target = std::visit(
      [](const auto& ep) -> dojio::Ipv6Endpoint {
        using T = std::decay_t<decltype(ep)>;
        if constexpr (std::is_same_v<T, dojio::Ipv4Endpoint>) {
          return nat64_addr(ep);
        } else {
          return ep;
        }
      },
      endpoint);
  auto stream = std::make_shared<TunnelStream>(ring_, shared_from_this(), id, tc_addr_for_key(local_key_, 0), target,
                                               remote_key_, resource_);
  streams_[id] = stream;
  TunnelFrame frame(resource_);
  frame.type = TunnelFrameType::OpenTcpForward;
  frame.id = id;
  frame.payload.assign(target.address.begin(), target.address.end());
  put_u16(frame.payload, target.port);
  send_frame(frame);
  return TcpStream{stream};
}

Result<UdpFlow> TunnelSession::open_udp(std::uint16_t port) {
  if (closed_) {
    return tl::unexpected(make_error(ErrorOpcode::Closed, "tunnel session closed"));
  }
  const std::uint32_t id = next_id();
  auto flow = std::make_shared<TunnelUdpFlow>(ring_, shared_from_this(), id, tc_addr_for_key(local_key_, port),
                                              tc_addr_for_key(remote_key_, 0), remote_key_, resource_);
  flows_[id] = flow;
  TunnelFrame frame(resource_);
  frame.type = TunnelFrameType::OpenUdp;
  frame.id = id;
  put_u16(frame.payload, port);
  send_frame(frame);
  return UdpFlow{flow};
}

Result<UdpFlow> TunnelSession::open_udp_forward(IpEndpoint endpoint) {
  if (closed_) {
    return tl::unexpected(make_error(ErrorOpcode::Closed, "tunnel session closed"));
  }
  const std::uint32_t id = next_id();
  dojio::Ipv6Endpoint target = std::visit(
      [](const auto& ep) -> dojio::Ipv6Endpoint {
        using T = std::decay_t<decltype(ep)>;
        if constexpr (std::is_same_v<T, dojio::Ipv4Endpoint>) {
          return nat64_addr(ep);
        } else {
          return ep;
        }
      },
      endpoint);
  auto flow = std::make_shared<TunnelUdpFlow>(ring_, shared_from_this(), id, tc_addr_for_key(local_key_, 0), target,
                                              remote_key_, resource_);
  flows_[id] = flow;
  TunnelFrame frame(resource_);
  frame.type = TunnelFrameType::OpenUdpForward;
  frame.id = id;
  frame.payload.assign(target.address.begin(), target.address.end());
  put_u16(frame.payload, target.port);
  send_frame(frame);
  return UdpFlow{flow};
}

void TunnelSession::handle_payload(PmrVector<std::uint8_t> payload) {
  if (closed_) {
    return;
  }
  PmrVector<std::uint8_t> plaintext = std::move(payload);
  if (!psk_.is_zero()) {
    const auto key = psk_.raw();
    const auto nonce = make_nonce(recv_counter_);
    recv_counter_ += 1U;
    auto decrypted = crypto::chacha20poly1305_decrypt(key, nonce, plaintext, {}, resource_);
    if (!decrypted) {
      return;
    }
    plaintext = std::move(*decrypted);
  }
  const auto frame = decode_tunnel_frame(plaintext, resource_);
  if (!frame) {
    return;
  }
  switch (frame->type) {
  case TunnelFrameType::OpenTcp: {
    if (frame->payload.size() < 2U) {
      return;
    }
    const std::uint16_t port = read_u16(frame->payload, 0);
    auto stream =
        std::make_shared<TunnelStream>(ring_, shared_from_this(), frame->id, tc_addr_for_key(local_key_, port),
                                       tc_addr_for_key(remote_key_, 0), remote_key_, resource_);
    streams_[frame->id] = stream;
    const auto listener = listeners_.find(port);
    if (listener != listeners_.end()) {
      listener->second->deliver_tcp(stream);
    } else if (on_tcp_) {
      on_tcp_(port, TcpStream{stream});
    } else {
      send_reset(frame->id);
    }
    return;
  }
  case TunnelFrameType::OpenTcpForward: {
    if (frame->payload.size() < 18U) {
      return;
    }
    dojio::Ipv6Endpoint endpoint{};
    std::copy(frame->payload.begin(), frame->payload.begin() + 16, endpoint.address.begin());
    endpoint.port = read_u16(frame->payload, 16);
    auto stream = std::make_shared<TunnelStream>(ring_, shared_from_this(), frame->id, tc_addr_for_key(local_key_, 0),
                                                 endpoint, remote_key_, resource_);
    streams_[frame->id] = stream;
    if (on_tcp_forward_) {
      on_tcp_forward_(endpoint, TcpStream{stream});
    } else {
      send_reset(frame->id);
    }
    return;
  }
  case TunnelFrameType::OpenUdp: {
    if (frame->payload.size() < 2U) {
      return;
    }
    const std::uint16_t port = read_u16(frame->payload, 0);
    auto flow = std::make_shared<TunnelUdpFlow>(ring_, shared_from_this(), frame->id, tc_addr_for_key(local_key_, port),
                                                tc_addr_for_key(remote_key_, 0), remote_key_, resource_);
    flows_[frame->id] = flow;
    const auto listener = listeners_.find(port);
    if (listener != listeners_.end()) {
      listener->second->deliver_udp(flow);
    } else if (on_udp_) {
      on_udp_(port, UdpFlow{flow});
    } else {
      send_close_udp(frame->id);
    }
    return;
  }
  case TunnelFrameType::OpenUdpForward: {
    if (frame->payload.size() < 18U) {
      return;
    }
    dojio::Ipv6Endpoint endpoint{};
    std::copy(frame->payload.begin(), frame->payload.begin() + 16, endpoint.address.begin());
    endpoint.port = read_u16(frame->payload, 16);
    auto flow = std::make_shared<TunnelUdpFlow>(ring_, shared_from_this(), frame->id, tc_addr_for_key(local_key_, 0),
                                                endpoint, remote_key_, resource_);
    flows_[frame->id] = flow;
    if (on_udp_forward_) {
      on_udp_forward_(endpoint, UdpFlow{flow});
    } else {
      send_close_udp(frame->id);
    }
    return;
  }
  case TunnelFrameType::Data: {
    const auto it = streams_.find(frame->id);
    if (it != streams_.end()) {
      it->second->on_data(frame->payload);
    }
    return;
  }
  case TunnelFrameType::Fin: {
    const auto it = streams_.find(frame->id);
    if (it != streams_.end()) {
      it->second->on_fin();
    }
    return;
  }
  case TunnelFrameType::Reset: {
    const auto it = streams_.find(frame->id);
    if (it != streams_.end()) {
      it->second->on_reset();
      streams_.erase(it);
    }
    return;
  }
  case TunnelFrameType::Datagram: {
    const auto it = flows_.find(frame->id);
    if (it != flows_.end()) {
      it->second->on_datagram(frame->payload);
    }
    return;
  }
  case TunnelFrameType::CloseUdp: {
    const auto it = flows_.find(frame->id);
    if (it != flows_.end()) {
      it->second->on_reset();
      flows_.erase(it);
    }
    return;
  }
  }
}

void TunnelSession::send_frame(const TunnelFrame& frame) {
  if (closed_) {
    return;
  }
  send_wire(encode_tunnel_frame(frame, resource_));
}

void TunnelSession::send_wire(PmrVector<std::uint8_t> bytes) {
  if (closed_) {
    return;
  }
  if (!psk_.is_zero()) {
    const auto key = psk_.raw();
    const auto nonce = make_nonce(send_counter_);
    send_counter_ += 1U;
    bytes = crypto::chacha20poly1305_encrypt(key, nonce, bytes, {}, resource_);
  }
  // The path-selection rule lives in the transport: magicsock sends direct over
  // UDP when the hole-punched path is active and falls back to DERP otherwise.
  transport_->send_packet(std::move(bytes));
}

void TunnelSession::send_data(std::uint32_t id, std::span<const std::uint8_t> bytes) {
  // Encode straight from the caller's span: no intermediate TunnelFrame payload.
  send_wire(encode_tunnel_frame(TunnelFrameType::Data, id, bytes, resource_));
}

void TunnelSession::send_fin(std::uint32_t id) {
  TunnelFrame frame;
  frame.type = TunnelFrameType::Fin;
  frame.id = id;
  send_frame(frame);
}

void TunnelSession::send_reset(std::uint32_t id) {
  TunnelFrame frame;
  frame.type = TunnelFrameType::Reset;
  frame.id = id;
  send_frame(frame);
}

void TunnelSession::send_datagram(std::uint32_t id, std::span<const std::uint8_t> bytes) {
  send_wire(encode_tunnel_frame(TunnelFrameType::Datagram, id, bytes, resource_));
}

void TunnelSession::send_close_udp(std::uint32_t id) {
  TunnelFrame frame;
  frame.type = TunnelFrameType::CloseUdp;
  frame.id = id;
  send_frame(frame);
}

void TunnelSession::close() {
  if (closed_) {
    return;
  }
  closed_ = true;
  for (auto& [id, stream] : streams_) {
    stream->on_reset();
  }
  streams_.clear();
  for (auto& [id, flow] : flows_) {
    flow->on_reset();
  }
  flows_.clear();
  if (transport_) {
    transport_->close();
  }
}

// ---------------------------------------------------------------------------
// TunnelStream
// ---------------------------------------------------------------------------

TunnelStream::TunnelStream(dojio::RingEngine& ring, std::shared_ptr<TunnelSession> session, std::uint32_t id,
                           dojio::Ipv6Endpoint local, dojio::Ipv6Endpoint remote, NodePublic peer,
                           std::pmr::memory_resource* resource)
    : ring_(ring), resource_(resource), session_(session), id_(id), local_(local), remote_(remote), peer_(peer),
      read_queue_(resource), pending_buffer_(resource) {}

dojio::OperationId TunnelStream::read_bytes(PmrVector<std::byte> buffer, ReadCallback callback) {
  if (closed_) {
    callback(ring_, tl::unexpected(make_error(ErrorOpcode::Closed, "stream closed")));
    return dojio::k_invalid_operation_id;
  }
  if (read_pending_) {
    callback(ring_, tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "read already pending")));
    return dojio::k_invalid_operation_id;
  }
  if (!read_queue_.empty()) {
    auto& front = read_queue_.front();
    const std::size_t count = std::min(buffer.size(), front.size());
    std::memcpy(buffer.data(), front.data(), count);
    if (count == front.size()) {
      read_queue_.pop_front();
    } else {
      front.erase(front.begin(), front.begin() + static_cast<std::ptrdiff_t>(count));
    }
    buffer.resize(count);
    callback(ring_, std::move(buffer));
    return dojio::k_invalid_operation_id;
  }
  if (eof_) {
    callback(ring_, PmrVector<std::byte>(resource_));
    return dojio::k_invalid_operation_id;
  }
  read_pending_ = true;
  pending_buffer_ = std::move(buffer);
  pending_callback_ = std::move(callback);
  return dojio::OperationId{1};
}

dojio::OperationId TunnelStream::write_bytes(PmrVector<std::byte> bytes, WriteCallback callback) {
  if (closed_) {
    callback(ring_, tl::unexpected(make_error(ErrorOpcode::Closed, "stream closed")));
    return dojio::k_invalid_operation_id;
  }
  const auto session = session_.lock();
  if (!session) {
    callback(ring_, tl::unexpected(make_error(ErrorOpcode::Closed, "session closed")));
    return dojio::k_invalid_operation_id;
  }
  const std::size_t count = bytes.size();
  session->send_data(id_, std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(bytes.data()), count));
  callback(ring_, static_cast<std::uint64_t>(count));
  return dojio::k_invalid_operation_id;
}

void TunnelStream::close_write(CloseWriteCallback callback) {
  const auto session = session_.lock();
  if (session && !closed_) {
    session->send_fin(id_);
  }
  callback(ring_, Result<void>{});
}

void TunnelStream::close() {
  if (closed_) {
    return;
  }
  const auto session = session_.lock();
  if (session) {
    session->send_reset(id_);
    session->streams_.erase(id_);
  }
  closed_ = true;
  fail_pending(ErrorOpcode::Closed);
}

void TunnelStream::on_data(std::span<const std::uint8_t> bytes) {
  if (closed_) {
    return;
  }
  read_queue_.push_back(PmrVector<std::uint8_t>(bytes.begin(), bytes.end(), resource_));
  satisfy_read();
}

void TunnelStream::on_fin() {
  eof_ = true;
  satisfy_read();
}

void TunnelStream::on_reset() {
  closed_ = true;
  eof_ = true;
  fail_pending(ErrorOpcode::ConnectionReset);
}

void TunnelStream::satisfy_read() {
  if (!read_pending_) {
    return;
  }
  if (read_queue_.empty() && !eof_) {
    return;
  }
  read_pending_ = false;
  auto callback = std::move(pending_callback_);
  auto buffer = std::move(pending_buffer_);
  if (read_queue_.empty()) {
    buffer.clear();
    callback(ring_, std::move(buffer));
    return;
  }
  auto& front = read_queue_.front();
  const std::size_t count = std::min(buffer.size(), front.size());
  std::memcpy(buffer.data(), front.data(), count);
  if (count == front.size()) {
    read_queue_.pop_front();
  } else {
    front.erase(front.begin(), front.begin() + static_cast<std::ptrdiff_t>(count));
  }
  buffer.resize(count);
  callback(ring_, std::move(buffer));
}

void TunnelStream::fail_pending(ErrorOpcode opcode) {
  if (!read_pending_) {
    return;
  }
  read_pending_ = false;
  auto callback = std::move(pending_callback_);
  callback(ring_, tl::unexpected(make_error(opcode, "stream closed")));
}

// ---------------------------------------------------------------------------
// TunnelUdpFlow
// ---------------------------------------------------------------------------

TunnelUdpFlow::TunnelUdpFlow(dojio::RingEngine& ring, std::shared_ptr<TunnelSession> session, std::uint32_t id,
                             dojio::Ipv6Endpoint local, dojio::Ipv6Endpoint remote, NodePublic peer,
                             std::pmr::memory_resource* resource)
    : ring_(ring), resource_(resource), session_(session), id_(id), local_(local), remote_(remote), peer_(peer),
      datagrams_(resource), pending_buffer_(resource) {}

dojio::OperationId TunnelUdpFlow::recv_datagram(PmrVector<std::byte> buffer, ReadCallback callback) {
  if (closed_) {
    callback(ring_, tl::unexpected(make_error(ErrorOpcode::Closed, "udp flow closed")));
    return dojio::k_invalid_operation_id;
  }
  if (read_pending_) {
    callback(ring_, tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "recv already pending")));
    return dojio::k_invalid_operation_id;
  }
  if (!datagrams_.empty()) {
    auto& front = datagrams_.front();
    const std::size_t count = std::min(buffer.size(), front.size());
    std::memcpy(buffer.data(), front.data(), count);
    buffer.resize(count);
    datagrams_.pop_front();
    callback(ring_, std::move(buffer));
    return dojio::k_invalid_operation_id;
  }
  read_pending_ = true;
  pending_buffer_ = std::move(buffer);
  pending_callback_ = std::move(callback);
  return dojio::OperationId{1};
}

dojio::OperationId TunnelUdpFlow::send_datagram(PmrVector<std::byte> bytes, WriteCallback callback) {
  if (closed_) {
    callback(ring_, tl::unexpected(make_error(ErrorOpcode::Closed, "udp flow closed")));
    return dojio::k_invalid_operation_id;
  }
  const auto session = session_.lock();
  if (!session) {
    callback(ring_, tl::unexpected(make_error(ErrorOpcode::Closed, "session closed")));
    return dojio::k_invalid_operation_id;
  }
  const std::size_t count = bytes.size();
  session->send_datagram(id_,
                         std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(bytes.data()), count));
  callback(ring_, static_cast<std::uint64_t>(count));
  return dojio::k_invalid_operation_id;
}

void TunnelUdpFlow::close() {
  if (closed_) {
    return;
  }
  const auto session = session_.lock();
  if (session) {
    session->send_close_udp(id_);
    session->flows_.erase(id_);
  }
  closed_ = true;
  if (read_pending_) {
    read_pending_ = false;
    auto callback = std::move(pending_callback_);
    callback(ring_, tl::unexpected(make_error(ErrorOpcode::Closed, "udp flow closed")));
  }
}

void TunnelUdpFlow::on_datagram(std::span<const std::uint8_t> bytes) {
  if (closed_) {
    return;
  }
  datagrams_.push_back(PmrVector<std::uint8_t>(bytes.begin(), bytes.end(), resource_));
  satisfy_read();
}

void TunnelUdpFlow::on_reset() {
  closed_ = true;
  if (read_pending_) {
    read_pending_ = false;
    auto callback = std::move(pending_callback_);
    callback(ring_, tl::unexpected(make_error(ErrorOpcode::ConnectionReset, "udp flow reset")));
  }
}

void TunnelUdpFlow::satisfy_read() {
  if (!read_pending_ || datagrams_.empty()) {
    return;
  }
  read_pending_ = false;
  auto callback = std::move(pending_callback_);
  auto buffer = std::move(pending_buffer_);
  auto& front = datagrams_.front();
  const std::size_t count = std::min(buffer.size(), front.size());
  std::memcpy(buffer.data(), front.data(), count);
  buffer.resize(count);
  datagrams_.pop_front();
  callback(ring_, std::move(buffer));
}

// ---------------------------------------------------------------------------
// TunnelListener
// ---------------------------------------------------------------------------

TunnelListener::TunnelListener(dojio::RingEngine& ring, std::uint16_t port, std::pmr::memory_resource* resource)
    : ring_(ring), resource_(resource), port_(port), tcp_queue_(resource), udp_queue_(resource) {}

dojio::OperationId TunnelListener::accept_tcp(TcpAcceptCallback callback) {
  if (closed_) {
    callback(ring_, tl::unexpected(make_error(ErrorOpcode::Closed, "listener closed")));
    return dojio::k_invalid_operation_id;
  }
  if (!tcp_queue_.empty()) {
    auto stream = tcp_queue_.front();
    tcp_queue_.pop_front();
    callback(ring_, std::move(stream));
    return dojio::k_invalid_operation_id;
  }
  tcp_callback_ = std::move(callback);
  return dojio::OperationId{1};
}

dojio::OperationId TunnelListener::accept_udp(UdpAcceptCallback callback) {
  if (closed_) {
    callback(ring_, tl::unexpected(make_error(ErrorOpcode::Closed, "listener closed")));
    return dojio::k_invalid_operation_id;
  }
  if (!udp_queue_.empty()) {
    auto flow = udp_queue_.front();
    udp_queue_.pop_front();
    callback(ring_, std::move(flow));
    return dojio::k_invalid_operation_id;
  }
  udp_callback_ = std::move(callback);
  return dojio::OperationId{1};
}

void TunnelListener::deliver_tcp(std::shared_ptr<detail::StreamState> stream) {
  if (closed_) {
    return;
  }
  if (tcp_callback_) {
    auto callback = std::move(tcp_callback_);
    callback(ring_, std::move(stream));
    return;
  }
  tcp_queue_.push_back(std::move(stream));
}

void TunnelListener::deliver_udp(std::shared_ptr<detail::UdpFlowState> flow) {
  if (closed_) {
    return;
  }
  if (udp_callback_) {
    auto callback = std::move(udp_callback_);
    callback(ring_, std::move(flow));
    return;
  }
  udp_queue_.push_back(std::move(flow));
}

void TunnelListener::close() {
  if (closed_) {
    return;
  }
  closed_ = true;
  if (tcp_callback_) {
    auto callback = std::move(tcp_callback_);
    callback(ring_, tl::unexpected(make_error(ErrorOpcode::Closed, "listener closed")));
  }
  if (udp_callback_) {
    auto callback = std::move(udp_callback_);
    callback(ring_, tl::unexpected(make_error(ErrorOpcode::Closed, "listener closed")));
  }
  if (on_close_) {
    on_close_();
  }
}

// ---------------------------------------------------------------------------
// DerpServer
// ---------------------------------------------------------------------------

DerpServer::DerpServer(dojio::RingEngine& ring, NodePrivate key, PresharedKey psk, std::pmr::memory_resource* resource)
    : ring_(ring), resource_(resource), key_(key), psk_(psk) {}

DerpServer::~DerpServer() { close(); }

Result<void> DerpServer::start(std::uint16_t port, ConnectionHandler handler, ErrorHandler on_error) {
  handler_ = std::move(handler);
  on_error_ = std::move(on_error);

  const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return tl::unexpected(make_error(ErrorOpcode::IoFailure, "socket() failed", errno));
  }
  int one = 1;
  ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  address.sin_port = htons(port);
  if (::bind(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
    const int saved = errno;
    ::close(fd);
    return tl::unexpected(make_error(ErrorOpcode::IoFailure, "bind() failed", saved));
  }
  if (::listen(fd, 128) != 0) {
    const int saved = errno;
    ::close(fd);
    return tl::unexpected(make_error(ErrorOpcode::IoFailure, "listen() failed", saved));
  }
  socklen_t length = sizeof(address);
  if (::getsockname(fd, reinterpret_cast<sockaddr*>(&address), &length) == 0) {
    port_ = ntohs(address.sin_port);
  } else {
    port_ = port;
  }
  fd_ = dojio::FileDescriptor{fd};
  accept_loop();
  return {};
}

void DerpServer::accept_loop() {
  if (closed_) {
    return;
  }
  ring_.submit(dojio::accept(fd_),
               [self = shared_from_this()](dojio::RingEngine&, dojio::Result<dojio::AcceptResult> result) {
                 if (self->closed_) {
                   return;
                 }
                 if (!result) {
                   if (self->on_error_) {
                     self->on_error_(from_dojio(result.error(), "accept"));
                   }
                   return;
                 }
                 auto connection = std::make_shared<AsyncConnection>(
                     self->ring_, result->fd, [](std::shared_ptr<AsyncConnection>, DerpFrame) {},
                     [](std::shared_ptr<AsyncConnection>) {}, self->resource_);
                 auto derp = std::make_shared<DerpConnection>(self->ring_, connection, true, self->key_, NodePublic{},
                                                              self->psk_, self->resource_);
                 derp->start();
                 if (self->handler_) {
                   self->handler_(derp);
                 }
                 self->accept_loop();
               });
}

void DerpServer::close() {
  if (closed_) {
    return;
  }
  closed_ = true;
  if (fd_) {
    ::close(fd_.value());
  }
}

// ---------------------------------------------------------------------------
// DerpClient
// ---------------------------------------------------------------------------

DerpClient::DerpClient(dojio::RingEngine& ring, NodePrivate key, NodePublic server_key, PresharedKey psk,
                       std::pmr::memory_resource* resource)
    : ring_(ring), resource_(resource), key_(key), server_key_(server_key), psk_(psk) {}

DerpClient::~DerpClient() = default;

void DerpClient::connect(dojio::Ipv4Endpoint endpoint, ReadyHandler on_ready, ErrorHandler on_error) {
  const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    on_error(make_error(ErrorOpcode::IoFailure, "socket() failed", errno));
    return;
  }
  const dojio::FileDescriptor descriptor{fd};
  ring_.submit(dojio::connect(descriptor, endpoint),
               [self = shared_from_this(), descriptor, on_ready = std::move(on_ready), on_error = std::move(on_error)](
                   dojio::RingEngine&, dojio::Result<dojio::ConnectResult> result) mutable {
                 if (self->closed_) {
                   ::close(descriptor.value());
                   return;
                 }
                 if (!result) {
                   ::close(descriptor.value());
                   on_error(from_dojio(result.error(), "connect"));
                   return;
                 }
                 auto connection = std::make_shared<AsyncConnection>(
                     self->ring_, descriptor, [](std::shared_ptr<AsyncConnection>, DerpFrame) {},
                     [](std::shared_ptr<AsyncConnection>) {}, self->resource_);
                 auto derp = std::make_shared<DerpConnection>(self->ring_, connection, false, self->key_,
                                                              self->server_key_, self->psk_, self->resource_);
                 self->connection_ = derp;
                 derp->set_ready_handler(
                     [on_ready](std::shared_ptr<DerpConnection> conn, NodePublic) { on_ready(std::move(conn)); });
                 derp->start();
               });
}

void DerpClient::close() {
  closed_ = true;
  if (connection_) {
    connection_->close();
    connection_.reset();
  }
}

} // namespace tailpeer::detail
