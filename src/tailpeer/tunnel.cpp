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
#include "log.hpp"

namespace {
/// First 4 bytes (little-endian) discriminator of a tunnel wire packet: the
/// WireGuard/Noise message types plus one tailpeer control type. There is no
/// plaintext tunnel message type (C-01).
constexpr std::uint32_t k_wg_message_initiation = 1U;
constexpr std::uint32_t k_wg_message_response = 2U;
constexpr std::uint32_t k_wg_message_transport = 4U;
/// Custom control: a responder that wants to send asks the initiator to start.
constexpr std::uint32_t k_tunnel_handshake_request = 0x10U;
/// Hard cap before the 64-bit transport counter could wrap: force a rekey
/// (C-01).
constexpr std::uint64_t k_max_transport_messages = 0xFFFFFFFFFFFF0000ULL;
/// Caps on per-session multiplexed state (H-07): a remote peer must not be able
/// to grow a session's maps or the receive-reassembly map without bound.
constexpr std::size_t k_max_session_streams = 4096U;
constexpr std::size_t k_max_session_flows = 4096U;
constexpr std::size_t k_max_ooo_segments = 1024U;
/// A FIN can legitimately be buffered behind a slow, lossy data transfer, so its
/// retransmit bound is larger than the data-segment bound (still finite) (H-07).
constexpr std::uint32_t k_max_fin_retransmits = 64U;
/// Hard memory bound on reassembly: twice the advertised window covers the
/// in-flight overrun a compliant sender may have under stale ACKs, while still
/// bounding a peer that ignores the window entirely (H-07).
constexpr std::size_t k_max_recv_buffered = 2U * tailpeer::detail::k_stream_recv_window;
} // namespace

namespace tailpeer::detail {
namespace {

/// Maps a failed dojio operation to a TailpeerError, keeping the syscall errno
/// and naming the resource involved ("connect DERP relay to 1.2.3.4:443 failed:
/// Connection refused (errno 111)") so callers never see a bare "Connection
/// refused".
TailpeerError from_dojio(const dojio::ErrorCode& error, std::string_view context, std::string_view target = {}) {
  std::string message(context);
  if (!target.empty()) {
    message += " to ";
    message += target;
  }
  if (const auto* io_error = std::get_if<dojio::IoError>(&error)) {
    message += " failed: ";
    message += dojio::detail::describe(error);
    if (io_error->value < 0) {
      message += fmt::format(" (errno {})", -io_error->value);
      return make_error(ErrorOpcode::IoFailure, std::move(message), -io_error->value);
    }
    return make_error(ErrorOpcode::IoFailure, std::move(message));
  }
  message += " failed: cancelled";
  return make_error(ErrorOpcode::Cancelled, std::move(message));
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

std::uint64_t read_u64(std::span<const std::uint8_t> data, std::size_t offset) {
  std::uint64_t value = 0;
  for (std::size_t i = 0; i < 8U; i += 1U) {
    value = (value << 8U) | static_cast<std::uint64_t>(data[offset + i]);
  }
  return value;
}

void put_u32(PmrVector<std::uint8_t>& out, std::uint32_t value) {
  out.push_back(static_cast<std::uint8_t>((value >> 24U) & 0xFFU));
  out.push_back(static_cast<std::uint8_t>((value >> 16U) & 0xFFU));
  out.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xFFU));
  out.push_back(static_cast<std::uint8_t>(value & 0xFFU));
}

void put_u64(PmrVector<std::uint8_t>& out, std::uint64_t value) {
  for (std::uint32_t shift = 56U;; shift -= 8U) {
    out.push_back(static_cast<std::uint8_t>((value >> shift) & 0xFFU));
    if (shift == 0U) {
      break;
    }
  }
}

std::uint32_t read_u32_le(std::span<const std::uint8_t> data, std::size_t offset) {
  return static_cast<std::uint32_t>(data[offset]) | (static_cast<std::uint32_t>(data[offset + 1U]) << 8U) |
         (static_cast<std::uint32_t>(data[offset + 2U]) << 16U) |
         (static_cast<std::uint32_t>(data[offset + 3U]) << 24U);
}

std::uint64_t read_u64_le(std::span<const std::uint8_t> data, std::size_t offset) {
  std::uint64_t value = 0;
  for (std::uint32_t i = 0; i < 8U; i += 1U) {
    value |= static_cast<std::uint64_t>(data[offset + i]) << (8U * i);
  }
  return value;
}

void put_u32_le(PmrVector<std::uint8_t>& out, std::uint32_t value) {
  out.push_back(static_cast<std::uint8_t>(value & 0xFFU));
  out.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xFFU));
  out.push_back(static_cast<std::uint8_t>((value >> 16U) & 0xFFU));
  out.push_back(static_cast<std::uint8_t>((value >> 24U) & 0xFFU));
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
      parser_(resource), write_queue_(resource), alive_(dojio::SharedValue<bool>::make(resource, true)) {}

AsyncConnection::~AsyncConnection() {
  // Hand out the liveness token and close the owned descriptor: a queued
  // completion that runs after destruction sees *alive_ == false and returns
  // before touching `this` (C-03).
  *alive_ = false;
  if (fd_) {
    ::close(fd_.value());
    fd_ = dojio::FileDescriptor{};
  }
}

void AsyncConnection::start() { read_loop(); }

void AsyncConnection::read_loop() {
  if (closed_) {
    return;
  }
  // std::uint8_t satisfies dojio::BufferLike, so the recv buffer feeds the
  // parser directly without a std::byte conversion.
  auto buffer = PmrVector<std::uint8_t>(64U * 1024U, resource_);
  ring_.submit(dojio::recv(fd_, std::move(buffer)),
               // Hold a strong self-reference for the whole callback: on_frame_ can
               // drop the owner's last reference (C-03 #7), which would otherwise free
               // `this` under the member accesses below.
               [self = shared_from_this(),
                alive = alive_](dojio::RingEngine&, dojio::Result<dojio::RecvResult<PmrVector<std::uint8_t>>> result) {
                 if (!*alive || self->closed_) {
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
               [self = shared_from_this(),
                alive = alive_](dojio::RingEngine&, dojio::Result<dojio::SendResult<PmrVector<std::uint8_t>>> result) {
                 if (!*alive || self->closed_) {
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
  *alive_ = false;
  if (fd_) {
    ::close(fd_.value());
    fd_ = dojio::FileDescriptor{};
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
      local_key_(local_key), expected_remote_(expected_remote), psk_(psk), remote_key_(expected_remote),
      alive_(dojio::SharedValue<bool>::make(resource, true)) {}

DerpConnection::~DerpConnection() {
  // A queued AsyncConnection completion may still hold a copy of the flag: make
  // it observe the destruction and return before touching `this` (C-03 #7).
  *alive_ = false;
}

void DerpConnection::start() {
  connection_->on_frame_ = [this, alive = alive_](std::shared_ptr<AsyncConnection>, DerpFrame frame) {
    if (!*alive) {
      return;
    }
    handle_frame(std::move(frame));
  };
  connection_->on_close_ = [this, alive = alive_](std::shared_ptr<AsyncConnection>) {
    if (!*alive) {
      return;
    }
    if (on_close_) {
      on_close_(shared_from_this());
    }
  };
  log(LogLevel::Debug, "derp: {} connection starting, sending ServerKey handshake",
      is_server_ ? "server side" : "client side");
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
  if (frame.type == DerpFrameType::NotePreferred) {
    // Relay-side only: home-relay announcement from the connecting peer.
    note_preferred_received_ = true;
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
    log(LogLevel::Debug, "derp: ServerKey verified ({})", key->to_string());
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
    log(LogLevel::Debug, "derp: client {} authenticated, relay session ready", remote_key_.to_string());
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
    log(LogLevel::Debug, "derp: relay session ready (server {})", remote_key_.to_string());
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
    if (on_relay_) {
      // Real relay behaviour: forward the packet to its destination key, with
      // this connection's authenticated client as the source.
      on_relay_(remote_key_, packet->first, std::move(packet->second));
      return;
    }
    if (is_meow_packet(packet->second)) {
      const auto meow = parse_meow_ping(packet->second);
      log(LogLevel::Debug, "derp: MeowPing received from client {}",
          meow ? meow->node_public.to_string() : std::string("<malformed>"));
      if (meow && on_meow_) {
        on_meow_(shared_from_this(), *meow);
      }
      send_meowed();
      return;
    }
    if (on_packet_) {
      on_packet_(shared_from_this(), packet->second);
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
      log(LogLevel::Debug, "derp: Meowed acknowledged by server, Meow handshake complete");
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
    send_packet_from(local_key_.public_key(), std::move(payload));
  } else {
    connection_->send_frame(DerpFrameType::SendPacket, encode_derp_packet(expected_remote_, payload, resource_));
  }
}

void DerpConnection::send_packet_from(const NodePublic& source, PmrVector<std::uint8_t> payload) {
  if (!is_server_) {
    return;
  }
  connection_->send_frame(DerpFrameType::RecvPacket, encode_derp_packet(source, payload, resource_));
}

void DerpConnection::send_peer_gone(const NodePublic& peer, std::uint8_t reason) {
  if (!is_server_) {
    return;
  }
  PmrVector<std::uint8_t> payload(resource_);
  const auto raw = peer.raw();
  payload.insert(payload.end(), raw.begin(), raw.end());
  payload.push_back(reason);
  connection_->send_frame(DerpFrameType::PeerGone, std::move(payload));
}

void DerpConnection::send_ping(std::array<std::uint8_t, 8> payload) {
  connection_->send_frame(DerpFrameType::Ping, encode_derp_ping(payload, resource_));
}

void DerpConnection::close() {
  *alive_ = false;
  if (connection_) {
    connection_->close();
  }
}

// ---------------------------------------------------------------------------
// TunnelSession
// ---------------------------------------------------------------------------

TunnelSession::TunnelSession(dojio::RingEngine& ring, std::shared_ptr<DerpConnection> connection,
                             NodePrivate local_private, NodePublic remote_key, PresharedKey psk,
                             std::pmr::memory_resource* resource)
    : TunnelSession(ring, std::make_shared<DerpTransport>(std::move(connection)), local_private, remote_key, psk,
                    resource) {}

TunnelSession::TunnelSession(dojio::RingEngine& ring, std::shared_ptr<PacketTransport> transport,
                             NodePrivate local_private, NodePublic remote_key, PresharedKey psk,
                             std::pmr::memory_resource* resource)
    : ring_(ring), resource_(resource), transport_(std::move(transport)), local_private_(local_private),
      local_key_(local_private.public_key()), remote_key_(remote_key), psk_(psk), pending_frames_(resource),
      streams_(resource), flows_(resource), listeners_(resource),
      alive_(dojio::SharedValue<bool>::make(resource, true)) {
  // Deterministic role split so the two ends never glare: the lexicographically
  // smaller node key initiates, the other answers (and may ask for an
  // initiation via the handshake-request control message).
  is_initiator_ = local_key_ < remote_key_;
  next_id_ = is_initiator_ ? 1U : 2U;
}

TunnelSession::~TunnelSession() {
  // See AsyncConnection: invalidate queued completions before the object dies.
  *alive_ = false;
}

TunnelStream::~TunnelStream() {
  // See AsyncConnection: invalidate queued completions before the object dies.
  *alive_ = false;
}

void TunnelSession::start() { start_handshake(); }

void TunnelSession::set_handlers(TcpHandler on_tcp, UdpHandler on_udp, TcpForwardHandler on_tcp_forward,
                                 UdpForwardHandler on_udp_forward) {
  on_tcp_ = std::move(on_tcp);
  on_udp_ = std::move(on_udp);
  on_tcp_forward_ = std::move(on_tcp_forward);
  on_udp_forward_ = std::move(on_udp_forward);
}

void TunnelSession::register_listener(std::uint16_t port, dojio::SharedValue<TunnelListener> listener) {
  listeners_[port] = std::move(listener);
}

void TunnelSession::unregister_listener(std::uint16_t port) { listeners_.erase(port); }

std::uint32_t TunnelSession::next_id() {
  // Local stream ids keep one parity, the peer's the other, so a peer id can
  // never collide with a locally opened stream (H-07).
  const std::uint32_t id = next_id_;
  next_id_ += 2U;
  if (next_id_ == 0U) {
    next_id_ = is_initiator_ ? 1U : 2U;
  }
  return id;
}

Result<TcpStream> TunnelSession::open_tcp(std::uint16_t port) {
  if (closed_) {
    return tl::unexpected(make_error(ErrorOpcode::Closed, "tunnel session closed"));
  }
  const std::uint32_t id = next_id();
  auto stream = dojio::SharedValue<TunnelStream>::make(resource_, ring_, shared_from_this(), id,
                                                       tc_addr_for_key(local_key_, port),
                                                       tc_addr_for_key(remote_key_, 0), remote_key_);
  streams_[id] = stream;
  TunnelFrame frame(resource_);
  frame.type = TunnelFrameType::OpenTcp;
  frame.id = id;
  put_u16(frame.payload, port);
  log(LogLevel::Debug, "tunnel: opening TCP stream id={} to remote port {}", id, port);
  send_frame(frame);
  auto handle = stream;
  return TcpStream{std::move(handle)};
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
  auto stream = dojio::SharedValue<TunnelStream>::make(resource_, ring_, shared_from_this(), id,
                                                       tc_addr_for_key(local_key_, 0), target, remote_key_);
  streams_[id] = stream;
  TunnelFrame frame(resource_);
  frame.type = TunnelFrameType::OpenTcpForward;
  frame.id = id;
  frame.payload.assign(target.address.begin(), target.address.end());
  put_u16(frame.payload, target.port);
  send_frame(frame);
  auto handle = stream;
  return TcpStream{std::move(handle)};
}

Result<UdpFlow> TunnelSession::open_udp(std::uint16_t port) {
  if (closed_) {
    return tl::unexpected(make_error(ErrorOpcode::Closed, "tunnel session closed"));
  }
  const std::uint32_t id = next_id();
  auto flow = dojio::SharedValue<TunnelUdpFlow>::make(resource_, ring_, shared_from_this(), id,
                                                      tc_addr_for_key(local_key_, port),
                                                      tc_addr_for_key(remote_key_, 0), remote_key_);
  flows_[id] = flow;
  TunnelFrame frame(resource_);
  frame.type = TunnelFrameType::OpenUdp;
  frame.id = id;
  put_u16(frame.payload, port);
  send_frame(frame);
  auto handle = flow;
  return UdpFlow{std::move(handle)};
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
  auto flow = dojio::SharedValue<TunnelUdpFlow>::make(resource_, ring_, shared_from_this(), id,
                                                      tc_addr_for_key(local_key_, 0), target, remote_key_);
  flows_[id] = flow;
  TunnelFrame frame(resource_);
  frame.type = TunnelFrameType::OpenUdpForward;
  frame.id = id;
  frame.payload.assign(target.address.begin(), target.address.end());
  put_u16(frame.payload, target.port);
  send_frame(frame);
  auto handle = flow;
  return UdpFlow{std::move(handle)};
}

void TunnelSession::handle_payload(PmrVector<std::uint8_t> payload) {
  if (closed_ || payload.size() < 4U) {
    return;
  }
  switch (read_u32_le(payload, 0)) {
  case k_wg_message_initiation:
    handle_handshake_initiation(payload);
    return;
  case k_wg_message_response:
    handle_handshake_response(payload);
    return;
  case k_wg_message_transport:
    handle_transport(std::move(payload));
    return;
  case k_tunnel_handshake_request:
    // The peer (re)created its session and is the responder: force a fresh
    // handshake even if the old keys are still valid, otherwise its new keys
    // can never be established.
    if (is_initiator_) {
      established_ = false;
      handshake_.reset();
      handshake_requested_ = false;
      start_handshake();
    }
    return;
  default:
    return; // unknown or unauthenticated: never process it as tunnel data
  }
}

void TunnelSession::process_frame(PmrVector<std::uint8_t> plaintext) {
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
    const auto listener = listeners_.find(port);
    if (listener == listeners_.end() && !on_tcp_) {
      log(LogLevel::Warn, "tunnel: no listener or handler on remote port {}: resetting stream id={}", port, frame->id);
      send_reset(frame->id);
      return;
    }
    // Bound the number of concurrent streams, then replace a same-id stream:
    // local ids all have one parity and peer ids the other, so an id already in
    // streams_ can only be a previous stream from this same peer (a reconnect);
    // a locally opened stream can never be overwritten (H-07).
    if (streams_.size() >= k_max_session_streams) {
      send_reset(frame->id);
      return;
    }
    if (const auto stale = streams_.find(frame->id); stale != streams_.end()) {
      stale->second->on_reset();
      streams_.erase(stale);
    }
    auto stream = dojio::SharedValue<TunnelStream>::make(resource_, ring_, shared_from_this(), frame->id,
                                                         tc_addr_for_key(local_key_, port),
                                                         tc_addr_for_key(remote_key_, 0), remote_key_);
    streams_[frame->id] = stream;
    log(LogLevel::Debug, "tunnel: incoming TCP stream id={} for port {}{}", frame->id, port,
        listener != listeners_.end() ? " (listener)" : " (handler)");
    if (listener != listeners_.end()) {
      auto stream_copy = stream; // SharedValue copy shares the stream
      listener->second->deliver_tcp(std::move(stream_copy));
    } else {
      auto stream_copy = stream;
      on_tcp_(port, TcpStream{std::move(stream_copy)});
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
    if (!on_tcp_forward_ || streams_.size() >= k_max_session_streams) {
      send_reset(frame->id);
      return;
    }
    if (const auto stale = streams_.find(frame->id); stale != streams_.end()) {
      stale->second->on_reset();
      streams_.erase(stale);
    }
    auto stream = dojio::SharedValue<TunnelStream>::make(resource_, ring_, shared_from_this(), frame->id,
                                                         tc_addr_for_key(local_key_, 0), endpoint, remote_key_);
    streams_[frame->id] = stream;
    auto stream_copy = stream;
    on_tcp_forward_(endpoint, TcpStream{std::move(stream_copy)});
    return;
  }
  case TunnelFrameType::OpenUdp: {
    if (frame->payload.size() < 2U) {
      return;
    }
    const std::uint16_t port = read_u16(frame->payload, 0);
    const auto listener = listeners_.find(port);
    if (listener == listeners_.end() && !on_udp_) {
      send_close_udp(frame->id);
      return;
    }
    if (flows_.size() >= k_max_session_flows) {
      send_close_udp(frame->id);
      return;
    }
    if (const auto stale = flows_.find(frame->id); stale != flows_.end()) {
      stale->second->on_reset();
      flows_.erase(stale);
    }
    auto flow = dojio::SharedValue<TunnelUdpFlow>::make(resource_, ring_, shared_from_this(), frame->id,
                                                        tc_addr_for_key(local_key_, port),
                                                        tc_addr_for_key(remote_key_, 0), remote_key_);
    flows_[frame->id] = flow;
    if (listener != listeners_.end()) {
      auto flow_copy = flow; // SharedValue copy shares the flow
      listener->second->deliver_udp(std::move(flow_copy));
    } else {
      auto flow_copy = flow;
      on_udp_(port, UdpFlow{std::move(flow_copy)});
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
    if (!on_udp_forward_ || flows_.size() >= k_max_session_flows) {
      send_close_udp(frame->id);
      return;
    }
    if (const auto stale = flows_.find(frame->id); stale != flows_.end()) {
      stale->second->on_reset();
      flows_.erase(stale);
    }
    auto flow = dojio::SharedValue<TunnelUdpFlow>::make(resource_, ring_, shared_from_this(), frame->id,
                                                        tc_addr_for_key(local_key_, 0), endpoint, remote_key_);
    flows_[frame->id] = flow;
    auto flow_copy = flow;
    on_udp_forward_(endpoint, UdpFlow{std::move(flow_copy)});
    return;
  }
  case TunnelFrameType::Data: {
    const auto it = streams_.find(frame->id);
    if (it != streams_.end()) {
      it->second->on_data(frame->payload);
    }
    return;
  }
  case TunnelFrameType::DataSeq: {
    if (frame->payload.size() < 8U) {
      return;
    }
    const auto it = streams_.find(frame->id);
    if (it != streams_.end()) {
      it->second->on_data_seq(read_u64(frame->payload, 0), std::span<const std::uint8_t>(frame->payload).subspan(8));
    }
    return;
  }
  case TunnelFrameType::Ack: {
    if (frame->payload.size() < 12U) {
      return;
    }
    const auto it = streams_.find(frame->id);
    if (it != streams_.end()) {
      it->second->on_ack(read_u64(frame->payload, 0), read_u32(frame->payload, 8));
    }
    return;
  }
  case TunnelFrameType::FinSeq: {
    if (frame->payload.size() < 8U) {
      return;
    }
    const auto it = streams_.find(frame->id);
    if (it != streams_.end()) {
      it->second->on_fin_seq(read_u64(frame->payload, 0));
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

std::uint32_t TunnelSession::random_handshake_index() {
  std::array<std::uint8_t, 4> bytes{};
  crypto::random_bytes(bytes);
  return static_cast<std::uint32_t>(bytes[0]) | (static_cast<std::uint32_t>(bytes[1]) << 8U) |
         (static_cast<std::uint32_t>(bytes[2]) << 16U) | (static_cast<std::uint32_t>(bytes[3]) << 24U);
}

void TunnelSession::start_handshake() {
  if (closed_ || established_) {
    return;
  }
  if (!is_initiator_) {
    // Only the designated initiator initiates; ask it to start, once, so a lost
    // request is retried by the next outbound frame instead of flooding.
    if (!handshake_requested_) {
      handshake_requested_ = true;
      PmrVector<std::uint8_t> request(resource_);
      put_u32_le(request, k_tunnel_handshake_request);
      transport_->send_control(std::move(request));
    }
    return;
  }
  if (handshake_) {
    return; // an initiation is already in flight
  }
  auto initiator = WireGuardHandshake::create_initiator(local_private_, remote_key_, psk_, random_handshake_index());
  if (!initiator) {
    return;
  }
  auto initiation = initiator->create_initiation(resource_);
  if (!initiation) {
    return;
  }
  handshake_ = std::move(*initiator);
  transport_->send_control(std::move(*initiation));
}

void TunnelSession::handle_handshake_initiation(std::span<const std::uint8_t> message) {
  // Always answer with a fresh responder handshake: any previous attempt is
  // discarded, so a corrupted/unauthenticated message cannot leave lasting
  // state behind (M-02).
  auto responder = WireGuardHandshake::create_responder(local_private_, remote_key_, psk_, random_handshake_index());
  if (!responder) {
    return;
  }
  responder->set_last_timestamp(peer_last_timestamp_);
  if (!responder->consume_initiation(message)) {
    return;
  }
  auto response = responder->create_response(resource_);
  if (!response) {
    return;
  }
  auto keys = responder->transport_keys();
  if (!keys) {
    return;
  }
  peer_last_timestamp_ = responder->last_timestamp();
  apply_transport_keys(*keys);
  transport_->send_control(std::move(*response));
  // Do not send any data yet: the initiator has not necessarily received the
  // response, and a reordered datagram would be dropped with no retransmit. Its
  // post-handshake keepalive (or first data frame) releases the queue below.
}

void TunnelSession::handle_handshake_response(std::span<const std::uint8_t> message) {
  if (!is_initiator_ || established_ || !handshake_) {
    return;
  }
  if (!handshake_->consume_response(message)) {
    handshake_.reset();
    return;
  }
  auto keys = handshake_->transport_keys();
  if (!keys) {
    handshake_.reset();
    return;
  }
  apply_transport_keys(*keys);
  flush_pending_frames();
  // Tell the responder we hold the keys, so it can release its queued frames
  // even when we had nothing to send ourselves.
  send_keepalive();
}

void TunnelSession::apply_transport_keys(const WireGuardTransportKeys& keys) {
  send_key_ = keys.sending;
  recv_key_ = keys.receiving;
  local_wg_index_ = keys.local_index;
  remote_wg_index_ = keys.remote_index;
  transport_send_counter_ = 0;
  transport_recv_highest_ = 0;
  transport_recv_bitmap_ = 0;
  transport_recv_valid_ = false;
  established_ = true;
  responder_flushed_ = false;
  handshake_.reset();
  handshake_requested_ = false;
  // The peer has now proven knowledge of the static keys (+PSK): safe to let
  // the owner register it and advertise endpoints (H-04).
  if (on_established_) {
    on_established_();
  }
}

void TunnelSession::send_keepalive() {
  if (!established_ || transport_send_counter_ >= k_max_transport_messages) {
    return;
  }
  const std::uint64_t counter = transport_send_counter_;
  transport_send_counter_ += 1U;
  auto packet = wireguard_encrypt(send_key_, remote_wg_index_, counter, {}, resource_);
  if (packet) {
    // The keepalive only signals readiness; it may travel as control so the
    // responder releases its queue before a direct path exists.
    transport_->send_control(std::move(*packet));
  }
}

void TunnelSession::flush_pending_frames() {
  while (!pending_frames_.empty()) {
    auto frame = std::move(pending_frames_.front());
    pending_frames_.pop_front();
    send_wire(std::move(frame));
  }
}

void TunnelSession::handle_transport(PmrVector<std::uint8_t> packet) {
  if (!established_ || packet.size() < k_wg_transport_header_size + k_wg_tag_size) {
    return;
  }
  // The receiver index selects this session's transport key and rejects frames
  // reflected from our own send direction (C-01).
  if (read_u32_le(packet, 4) != local_wg_index_) {
    return;
  }
  const std::uint64_t counter = read_u64_le(packet, 8);
  if (transport_recv_valid_) {
    if (counter <= transport_recv_highest_ && transport_recv_highest_ - counter >= 64U) {
      return; // outside the replay window
    }
    if (counter <= transport_recv_highest_ &&
        ((transport_recv_bitmap_ >> (transport_recv_highest_ - counter)) & 1U) != 0U) {
      return; // duplicate
    }
  }
  auto decrypted = wireguard_decrypt(recv_key_, counter, packet, resource_);
  if (!decrypted) {
    return;
  }
  // Advance the replay window only after authentication succeeds.
  if (!transport_recv_valid_) {
    transport_recv_valid_ = true;
    transport_recv_highest_ = counter;
    transport_recv_bitmap_ = 1U;
  } else if (counter > transport_recv_highest_) {
    const auto shift = counter - transport_recv_highest_;
    transport_recv_bitmap_ = shift >= 64U ? 0U : (transport_recv_bitmap_ << shift);
    transport_recv_bitmap_ |= 1U;
    transport_recv_highest_ = counter;
  } else {
    transport_recv_bitmap_ |= std::uint64_t{1} << (transport_recv_highest_ - counter);
  }
  if (!is_initiator_ && !responder_flushed_) {
    // First authenticated frame from the initiator: it now holds the keys, so
    // the responder's queued frames can be sent (they cannot overtake the
    // handshake response, which was the only packet in flight before this).
    responder_flushed_ = true;
    flush_pending_frames();
  }
  process_frame(std::move(*decrypted));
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
  if (!established_) {
    // Never emit plaintext: queue the frame until the Noise handshake derived a
    // fresh, directional transport key (C-01).
    pending_frames_.push_back(std::move(bytes));
    start_handshake();
    return;
  }
  if (transport_send_counter_ >= k_max_transport_messages) {
    // Rekey before the counter can wrap (C-01): drop the old keys, restart a
    // handshake and queue this frame for the new session.
    established_ = false;
    handshake_.reset();
    handshake_requested_ = false;
    transport_send_counter_ = 0;
    pending_frames_.push_back(std::move(bytes));
    start_handshake();
    return;
  }
  const std::uint64_t counter = transport_send_counter_;
  transport_send_counter_ += 1U;
  auto packet = wireguard_encrypt(send_key_, remote_wg_index_, counter, bytes, resource_);
  if (!packet) {
    return;
  }
  // The path-selection rule lives in the transport: magicsock sends direct over
  // UDP when the hole-punched path is active and falls back to DERP otherwise.
  transport_->send_packet(std::move(*packet));
}

void TunnelSession::send_data(std::uint32_t id, std::span<const std::uint8_t> bytes) {
  // A stream write is not a datagram: split it so that every encrypted Data
  // frame fits in one UDP datagram. The direct path sends one frame per
  // datagram, and a 64 KiB datagram is dropped by every firewall/NAT (it would
  // need IP fragmentation and exceeds the 65507-byte UDP limit once encrypted).
  if (bytes.empty()) {
    send_wire(encode_tunnel_frame(TunnelFrameType::Data, id, bytes, resource_));
    return;
  }
  std::size_t offset = 0;
  while (offset < bytes.size()) {
    const std::size_t count = std::min(k_max_tunnel_data, bytes.size() - offset);
    send_wire(encode_tunnel_frame(TunnelFrameType::Data, id, bytes.subspan(offset, count), resource_));
    offset += count;
  }
}

void TunnelSession::send_data_seq(std::uint32_t id, std::uint64_t seq, std::span<const std::uint8_t> bytes) {
  TunnelFrame frame(resource_);
  frame.type = TunnelFrameType::DataSeq;
  frame.id = id;
  frame.payload.reserve(8U + bytes.size());
  put_u64(frame.payload, seq);
  frame.payload.insert(frame.payload.end(), bytes.begin(), bytes.end());
  send_frame(frame);
}

void TunnelSession::send_ack(std::uint32_t id, std::uint64_t next_seq, std::uint32_t window) {
  TunnelFrame frame(resource_);
  frame.type = TunnelFrameType::Ack;
  frame.id = id;
  put_u64(frame.payload, next_seq);
  put_u32(frame.payload, window);
  send_frame(frame);
}

void TunnelSession::send_fin_seq(std::uint32_t id, std::uint64_t final_seq) {
  TunnelFrame frame(resource_);
  frame.type = TunnelFrameType::FinSeq;
  frame.id = id;
  put_u64(frame.payload, final_seq);
  send_frame(frame);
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
  *alive_ = false;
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
      read_queue_(resource), pending_buffer_(resource), send_segments_(resource), recv_out_of_order_(resource),
      alive_(dojio::SharedValue<bool>::make(resource, true)) {}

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
    recv_buffered_ -= count;
    buffer.resize(count);
    // Consuming data reopens the receive window: tell the peer (TCP window
    // update) so a sender throttled on flow control resumes.
    transmit_ack();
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
  if (write_pending_) {
    callback(ring_, tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "write already pending")));
    return dojio::k_invalid_operation_id;
  }
  const std::uint64_t count = bytes.size();
  enqueue(std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(bytes.data()),
                                        static_cast<std::size_t>(count)));
  // Backpressure: the reliable transport buffers unacknowledged data, so make the
  // producer wait while the send queue is above the high water mark. This is what
  // TCP's send buffer does upstream; without it a file server would hand its
  // whole file to the transport in one burst.
  if (buffered_bytes() > k_stream_send_high_water) {
    write_pending_ = true;
    pending_write_callback_ = std::move(callback);
    pending_write_count_ = count;
    return dojio::OperationId{1};
  }
  callback(ring_, count);
  return dojio::k_invalid_operation_id;
}

void TunnelStream::close_write(CloseWriteCallback callback) {
  const auto session = session_.lock();
  if (session && !closed_ && !fin_queued_) {
    fin_queued_ = true;
    fin_seq_ = send_next_seq_;
    // The FIN consumes one sequence number and is retransmitted until acked,
    // exactly like the final segment of a TCP stream.
    session->send_fin_seq(id_, fin_seq_);
    fin_in_flight_ = true;
    fin_sent_at_ = std::chrono::steady_clock::now();
    arm_retransmit_timer();
  }
  callback(ring_, Result<void>{});
}

void TunnelStream::close() {
  if (closed_) {
    return;
  }
  const auto session = session_.lock();
  closed_ = true;
  *alive_ = false;
  cancel_retransmit_timer();
  if (session) {
    session->send_reset(id_);
    session->streams_.erase(id_);
  }
  send_segments_.clear();
  fail_pending(ErrorOpcode::Closed);
}

void TunnelStream::on_data(std::span<const std::uint8_t> bytes) {
  // Legacy in-order Data frame: it is implicitly sequenced at the next offset.
  on_data_seq(recv_next_seq_, bytes);
}

void TunnelStream::on_data_seq(std::uint64_t seq, std::span<const std::uint8_t> bytes) {
  if (closed_ || bytes.empty()) {
    return;
  }
  bool out_of_order = false;
  if (seq == recv_next_seq_) {
    // In-order data is always deliverable; the advertised window is a sequence
    // space (a peer that respects it stays inside the span). A peer that ignores
    // window = 0 entirely is caught by the hard memory cap, which resets the
    // stream instead of growing read_queue_ without bound (H-07).
    if (recv_buffered_ + bytes.size() > k_max_recv_buffered) {
      detail::log(LogLevel::Warn, "tunnel: stream id={} peer ignored the receive window, resetting", id_);
      if (const auto session = session_.lock()) {
        session->send_reset(id_);
      }
      closed_ = true;
      eof_ = true;
      fail_pending(ErrorOpcode::Timeout);
      return;
    }
    read_queue_.push_back(PmrVector<std::uint8_t>(bytes.begin(), bytes.end(), resource_));
    recv_buffered_ += bytes.size();
    recv_next_seq_ += bytes.size();
    reclaim_out_of_order();
    deliver_in_order();
  } else if (seq > recv_next_seq_ && bytes.size() <= k_stream_recv_window &&
             seq - recv_next_seq_ <= k_stream_recv_window - bytes.size() &&
             recv_buffered_ + bytes.size() <= k_max_recv_buffered && recv_out_of_order_.size() < k_max_ooo_segments &&
             recv_out_of_order_.find(seq) == recv_out_of_order_.end()) {
    // Out of order but inside the sequence window: buffer it for reassembly. The
    // subtraction form avoids uint64 overflow near UINT64_MAX, and the memory cap
    // (not the segment count) bounds overlapping segments (H-07).
    recv_buffered_ += bytes.size();
    recv_out_of_order_.emplace(seq, PmrVector<std::uint8_t>(bytes.begin(), bytes.end(), resource_));
    out_of_order = true;
  }
  // Duplicates (seq < recv_next_seq_) are dropped. ACK in batches (TCP delayed
  // ACK) to keep the ACK traffic low, but immediately on a gap or when the
  // receive window is half consumed so a stalled sender resumes without waiting
  // for its RTO.
  recv_since_ack_ += 1U;
  if (out_of_order || recv_since_ack_ >= 4U || receive_window() < k_stream_recv_window / 2U) {
    recv_since_ack_ = 0;
    transmit_ack();
  }
}

void TunnelStream::on_ack(std::uint64_t next_seq, std::uint32_t window) {
  if (closed_) {
    return;
  }
  peer_window_ = window;
  const std::uint64_t max_sent = send_next_seq_ + (fin_queued_ ? 1U : 0U);
  const std::uint64_t ack = std::min(next_seq, max_sent);
  std::size_t acked_bytes = 0;
  while (!send_segments_.empty()) {
    const auto& front = send_segments_.front();
    if (front.seq + front.bytes.size() > ack) {
      break;
    }
    if (front.in_flight) {
      inflight_bytes_ -= front.bytes.size();
    }
    acked_bytes += front.bytes.size();
    send_segments_.pop_front();
  }
  if (ack > send_acked_seq_) {
    send_acked_seq_ = ack;
  }
  acks_received_ += 1U;
  if (acked_bytes == 0U) {
    acks_stale_ += 1U;
  }
  if (fin_in_flight_ && ack > fin_seq_) {
    fin_in_flight_ = false;
  }
  if (acked_bytes > 0U) {
    duplicate_acks_ = 0;
    if (cwnd_ < ssthresh_) {
      cwnd_ = std::min(cwnd_ + acked_bytes, k_stream_max_cwnd);
    } else {
      const auto growth = (k_stream_mss * acked_bytes) / std::max<std::size_t>(cwnd_, 1U);
      cwnd_ = std::min(cwnd_ + std::max<std::size_t>(growth, 1U), k_stream_max_cwnd);
    }
    rto_ = std::max(std::chrono::nanoseconds{k_stream_initial_rto}, rto_ / 2);
  } else {
    duplicate_acks_ += 1U;
    // Fast retransmit (TCP): three duplicate ACKs mean the segment at the
    // cumulative ACK is lost, so resend it immediately instead of waiting for the
    // RTO to expire. Upstream gets this from TCP's stack; here it keeps recovery
    // to one RTT on a lossy direct path.
    if (duplicate_acks_ == 3U) {
      duplicate_acks_ = 0;
      ssthresh_ = std::max(cwnd_ / 2U, k_stream_mss);
      cwnd_ = ssthresh_;
      for (auto& segment : send_segments_) {
        if (!segment.in_flight || segment.seq < send_acked_seq_) {
          continue;
        }
        segment.retransmits += 1U;
        if (segment.retransmits > k_stream_max_retransmits) {
          detail::log(LogLevel::Warn, "tunnel: stream id={} unacked after {} retransmits, resetting", id_,
                      segment.retransmits);
          if (const auto session = session_.lock()) {
            session->send_reset(id_);
          }
          closed_ = true;
          eof_ = true;
          send_segments_.clear();
          fail_pending(ErrorOpcode::Timeout);
          return;
        }
        inflight_bytes_ -= segment.bytes.size();
        segment.in_flight = false;
        detail::log(LogLevel::Debug, "tunnel: stream id={} fast retransmit at seq {} (rto {} ms)", id_, segment.seq,
                    std::chrono::duration_cast<std::chrono::milliseconds>(rto_).count());
        break; // the cumulative-ACK hole is the first unacked segment
      }
    }
  }
  flush_pending_write();
  pump();
}

void TunnelStream::on_fin() {
  eof_ = true;
  satisfy_read();
}

void TunnelStream::on_fin_seq(std::uint64_t final_seq) {
  if (closed_) {
    return;
  }
  if (final_seq <= recv_next_seq_) {
    if (final_seq == recv_next_seq_) {
      recv_next_seq_ += 1;
    }
    eof_ = true;
    peer_fin_seq_.reset();
  } else {
    peer_fin_seq_ = final_seq;
  }
  deliver_in_order();
  recv_since_ack_ = 0;
  transmit_ack();
}

void TunnelStream::on_reset() {
  if (closed_) {
    return;
  }
  closed_ = true;
  eof_ = true;
  cancel_retransmit_timer();
  send_segments_.clear();
  fail_pending(ErrorOpcode::ConnectionReset);
}

void TunnelStream::enqueue(std::span<const std::uint8_t> bytes) {
  std::size_t offset = 0;
  while (offset < bytes.size()) {
    const std::size_t count = std::min(k_stream_mss, bytes.size() - offset);
    SendSegment segment(send_next_seq_, count, resource_);
    std::memcpy(segment.bytes.data(), bytes.data() + offset, count);
    send_next_seq_ += count;
    send_segments_.push_back(std::move(segment));
    offset += count;
  }
  pump();
}

void TunnelStream::pump() {
  if (closed_) {
    return;
  }
  const auto session = session_.lock();
  if (!session) {
    return;
  }
  const std::size_t window = std::min(cwnd_, peer_window_);
  for (auto& segment : send_segments_) {
    if (segment.in_flight) {
      continue;
    }
    const std::uint64_t end_offset = segment.seq + segment.bytes.size() - send_acked_seq_;
    if (end_offset > window) {
      break; // ordered by sequence: nothing further fits either
    }
    session->send_data_seq(id_, segment.seq, segment.bytes);
    segments_sent_ += 1U;
    segment.in_flight = true;
    segment.sent_at = std::chrono::steady_clock::now();
    inflight_bytes_ += segment.bytes.size();
  }
  arm_retransmit_timer();
}

void TunnelStream::transmit_ack() {
  const auto session = session_.lock();
  if (!session || closed_) {
    return;
  }
  session->send_ack(id_, recv_next_seq_, receive_window());
}

void TunnelStream::arm_retransmit_timer() {
  // Keep an already armed timer: re-arming it on every ACK (an ACK storm from
  // out-of-order reassembly) would push the deadline out forever and the lost
  // segment would never be retransmitted.
  if (closed_ || retransmit_timer_ != dojio::k_invalid_operation_id) {
    return;
  }
  // Arm the timer for the oldest in-flight segment (per-segment deadlines, like
  // TCP): retransmitting everything on a single stream-wide timer would resend
  // segments that were just sent and stall bulk transfers.
  const auto now = std::chrono::steady_clock::now();
  bool have_deadline = false;
  std::chrono::steady_clock::time_point earliest{};
  for (const auto& segment : send_segments_) {
    if (!segment.in_flight) {
      continue;
    }
    const auto deadline = segment.sent_at + rto_;
    if (!have_deadline || deadline < earliest) {
      earliest = deadline;
      have_deadline = true;
    }
  }
  if (fin_in_flight_) {
    const auto deadline = fin_sent_at_ + rto_;
    if (!have_deadline || deadline < earliest) {
      earliest = deadline;
      have_deadline = true;
    }
  }
  if (!have_deadline) {
    return;
  }
  auto delay = std::chrono::duration_cast<std::chrono::nanoseconds>(earliest - now);
  if (delay < std::chrono::milliseconds{1}) {
    delay = std::chrono::milliseconds{1};
  }
  const std::uint64_t generation = retransmit_generation_;
  retransmit_timer_ =
      ring_.submit(dojio::Timer{delay},
                   [this, alive = alive_, generation](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult> result) {
                     // A cancelled timer completes with an error, and a re-armed timer bumps
                     // the generation: only a still-current expiry may retransmit.
                     if (!result || !*alive || retransmit_generation_ != generation) {
                       return;
                     }
                     retransmit_timer_ = dojio::k_invalid_operation_id;
                     on_retransmit_timeout();
                   });
}

void TunnelStream::cancel_retransmit_timer() {
  retransmit_generation_ += 1U;
  if (retransmit_timer_ != dojio::k_invalid_operation_id) {
    ring_.cancel(retransmit_timer_);
    retransmit_timer_ = dojio::k_invalid_operation_id;
  }
}

void TunnelStream::reclaim_out_of_order() {
  for (auto it = recv_out_of_order_.begin(); it != recv_out_of_order_.end();) {
    if (it->first < recv_next_seq_) {
      // Fully or partially below recv_next_seq_: it can never be delivered, and
      // leaving it would wedge receive_window() forever. Drop it and release the
      // accounted bytes; the sender retransmits the unacked remainder.
      recv_buffered_ -= it->second.size();
      it = recv_out_of_order_.erase(it);
    } else {
      ++it;
    }
  }
}

void TunnelStream::on_retransmit_timeout() {
  if (closed_) {
    return;
  }
  const auto session = session_.lock();
  if (!session) {
    return;
  }
  // `expired` is the deadline that just fired; only segments older than it are
  // resent. The RTO doubles only when something is actually retransmitted, like
  // TCP's backoff on a real timeout (a spurious expiry must not inflate it).
  const auto expired = rto_;
  const auto now = std::chrono::steady_clock::now();
  std::size_t retransmitted = 0;
  for (auto& segment : send_segments_) {
    if (!segment.in_flight || now - segment.sent_at < expired) {
      continue;
    }
    segment.retransmits += 1;
    if (segment.retransmits > k_stream_max_retransmits) {
      detail::log(LogLevel::Warn, "tunnel: stream id={} unacked after {} retransmits, resetting", id_,
                  segment.retransmits);
      session->send_reset(id_);
      closed_ = true;
      eof_ = true;
      send_segments_.clear();
      fail_pending(ErrorOpcode::Timeout);
      return;
    }
    // The receiver reassembles out of order, so resending only the segments
    // whose deadline expired (typically the hole blocking the cumulative ACK) is
    // enough; pump() retransmits them in order.
    inflight_bytes_ -= segment.bytes.size();
    segment.in_flight = false;
    retransmitted += 1;
  }
  if (fin_in_flight_ && now - fin_sent_at_ >= expired) {
    fin_retransmits_ += 1;
    if (fin_retransmits_ > k_max_fin_retransmits) {
      // The peer never acknowledged our FIN: give up instead of keeping the
      // stream and its timer alive forever (H-07).
      detail::log(LogLevel::Warn, "tunnel: stream id={} FIN unacked after {} retransmits, resetting", id_,
                  fin_retransmits_);
      session->send_reset(id_);
      closed_ = true;
      eof_ = true;
      send_segments_.clear();
      fail_pending(ErrorOpcode::Timeout);
      return;
    }
    fin_in_flight_ = false;
    session->send_fin_seq(id_, fin_seq_);
    fin_in_flight_ = true;
    fin_sent_at_ = now;
  }
  if (retransmitted > 0U || fin_in_flight_) {
    rto_ = std::min(std::chrono::nanoseconds{k_stream_max_rto}, rto_ * 2);
    detail::log(LogLevel::Debug,
                "tunnel: stream id={} retransmitting {} segment(s), rto {} ms (sent {}, acked seq {}, acks {}, "
                "stale {}, peer window {})",
                id_, retransmitted, std::chrono::duration_cast<std::chrono::milliseconds>(rto_).count(), segments_sent_,
                send_acked_seq_, acks_received_, acks_stale_, peer_window_);
  }
  pump();
}

void TunnelStream::flush_pending_write() {
  if (!write_pending_) {
    return;
  }
  if (buffered_bytes() > k_stream_send_low_water) {
    return;
  }
  write_pending_ = false;
  auto callback = std::move(pending_write_callback_);
  pending_write_callback_ = nullptr;
  const std::uint64_t count = pending_write_count_;
  callback(ring_, count);
}

std::size_t TunnelStream::buffered_bytes() const noexcept {
  return send_acked_seq_ >= send_next_seq_ ? 0U : static_cast<std::size_t>(send_next_seq_ - send_acked_seq_);
}

std::uint32_t TunnelStream::receive_window() const noexcept {
  if (recv_buffered_ >= k_stream_recv_window) {
    return 0U;
  }
  return static_cast<std::uint32_t>(k_stream_recv_window - recv_buffered_);
}

void TunnelStream::deliver_in_order() {
  for (;;) {
    if (peer_fin_seq_.has_value() && recv_next_seq_ == *peer_fin_seq_) {
      recv_next_seq_ += 1; // the FIN consumes one sequence number
      eof_ = true;
      peer_fin_seq_.reset();
      // Acknowledge the FIN: without this the sender keeps retransmitting it
      // until it gives up, because the ACK that consumed it is never sent (H-07).
      transmit_ack();
      continue;
    }
    const auto it = recv_out_of_order_.find(recv_next_seq_);
    if (it == recv_out_of_order_.end()) {
      break;
    }
    auto chunk = std::move(it->second);
    recv_out_of_order_.erase(it);
    recv_next_seq_ += chunk.size();
    read_queue_.push_back(std::move(chunk));
  }
  satisfy_read();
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
  recv_buffered_ -= count;
  buffer.resize(count);
  transmit_ack();
  callback(ring_, std::move(buffer));
}

void TunnelStream::fail_pending(ErrorOpcode opcode) {
  if (read_pending_) {
    read_pending_ = false;
    auto callback = std::move(pending_callback_);
    callback(ring_, tl::unexpected(make_error(opcode, "stream closed")));
  }
  if (write_pending_) {
    write_pending_ = false;
    auto callback = std::move(pending_write_callback_);
    pending_write_callback_ = nullptr;
    callback(ring_, tl::unexpected(make_error(opcode, "stream closed")));
  }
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
  if (count > k_max_tunnel_datagram) {
    // Never emit a datagram that would exceed the direct-path MTU.
    callback(ring_, tl::unexpected(make_error(ErrorOpcode::InvalidArgument,
                                              fmt::format("datagram size {} exceeds the tunnel MTU", count))));
    return dojio::k_invalid_operation_id;
  }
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

void TunnelListener::deliver_tcp(dojio::SharedValue<detail::StreamState> stream) {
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

void TunnelListener::deliver_udp(dojio::SharedValue<detail::UdpFlowState> flow) {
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
    : ring_(ring), resource_(resource), key_(key), psk_(psk), clients_(resource),
      alive_(dojio::SharedValue<bool>::make(resource, true)) {}

DerpServer::~DerpServer() { close(); }

Result<void> DerpServer::start(std::uint32_t bind_address, std::uint16_t port, ConnectionHandler handler,
                               ErrorHandler on_error) {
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
  address.sin_addr.s_addr = htonl(bind_address);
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
  ring_.submit(dojio::accept(fd_), [this, alive = alive_](dojio::RingEngine&,
                                                          dojio::Result<dojio::AcceptResult> result) {
    // Check the lifetime token before `this`: a queued accept completion may
    // run after the server has been destroyed.
    if (!*alive || closed_) {
      return;
    }
    if (!result) {
      if (on_error_) {
        on_error_(from_dojio(result.error(), "accept"));
      }
      return;
    }
    auto connection = std::make_shared<AsyncConnection>(
        ring_, result->fd, [](std::shared_ptr<AsyncConnection>, DerpFrame) {}, [](std::shared_ptr<AsyncConnection>) {},
        resource_);
    auto derp = std::make_shared<DerpConnection>(ring_, connection, true, key_, NodePublic{}, psk_, resource_);
    derp->set_relay_handler([this, alive](NodePublic source, NodePublic dest, PmrVector<std::uint8_t> packet) {
      if (*alive) {
        route(source, dest, std::move(packet));
      }
    });
    derp->set_ready_handler([this, alive](std::shared_ptr<DerpConnection> conn, NodePublic client) {
      if (!*alive) {
        return;
      }
      log(LogLevel::Debug, "derp: test relay client {} registered", client.to_string());
      clients_[client] = std::move(conn);
    });
    derp->set_close_handler([this, alive, weak = std::weak_ptr<DerpConnection>(derp)](std::shared_ptr<DerpConnection>) {
      if (*alive) {
        if (auto locked = weak.lock()) {
          remove(locked->remote_key());
        }
      }
    });
    derp->start();
    if (handler_) {
      handler_(derp);
    }
    accept_loop();
  });
}

void DerpServer::close() {
  if (closed_) {
    return;
  }
  closed_ = true;
  *alive_ = false;
  if (fd_) {
    ::close(fd_.value());
  }
  auto clients = std::move(clients_);
  clients_.clear();
  for (auto& [client, connection] : clients) {
    (void)client;
    if (connection) {
      connection->close();
    }
  }
}

void DerpServer::route(NodePublic source, NodePublic dest, PmrVector<std::uint8_t> packet) {
  const auto it = clients_.find(dest);
  if (it == clients_.end() || !it->second) {
    log(LogLevel::Debug, "derp: test relay has no client for {} (source {})", dest.to_string(), source.to_string());
    return;
  }
  it->second->send_packet_from(source, std::move(packet));
}

void DerpServer::remove(NodePublic client) {
  clients_.erase(client);
  for (auto& [key, connection] : clients_) {
    (void)key;
    if (connection) {
      connection->send_peer_gone(client);
    }
  }
}

// ---------------------------------------------------------------------------
// DerpClient
// ---------------------------------------------------------------------------

DerpClient::DerpClient(dojio::RingEngine& ring, NodePrivate key, NodePublic server_key, PresharedKey psk,
                       std::pmr::memory_resource* resource)
    : ring_(ring), resource_(resource), key_(key), server_key_(server_key), psk_(psk),
      alive_(dojio::SharedValue<bool>::make(resource, true)) {}

DerpClient::~DerpClient() {
  // See AsyncConnection: invalidate queued completions before the object dies.
  *alive_ = false;
}

void DerpClient::connect(dojio::Ipv4Endpoint endpoint, ReadyHandler on_ready, ErrorHandler on_error) {
  log(LogLevel::Debug, "derp: connecting control channel to relay {}", endpoint_to_string(endpoint));
  const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    on_error(make_error(ErrorOpcode::IoFailure, "socket() failed", errno));
    return;
  }
  const dojio::FileDescriptor descriptor{fd};
  ring_.submit(
      dojio::connect(descriptor, endpoint),
      [this, alive = alive_, descriptor, endpoint, on_ready = std::move(on_ready),
       on_error = std::move(on_error)](dojio::RingEngine&, dojio::Result<dojio::ConnectResult> result) mutable {
        // Check the lifetime token first: `this` may already be gone when a
        // queued completion runs after the session has been destroyed.
        if (!*alive || closed_) {
          ::close(descriptor.value());
          return;
        }
        if (!result) {
          ::close(descriptor.value());
          on_error(from_dojio(result.error(), "connect DERP relay", endpoint_to_string(endpoint)));
          return;
        }
        log(LogLevel::Debug, "derp: TCP connection to relay {} established", endpoint_to_string(endpoint));
        auto connection = std::make_shared<AsyncConnection>(
            ring_, descriptor, [](std::shared_ptr<AsyncConnection>, DerpFrame) {},
            [](std::shared_ptr<AsyncConnection>) {}, resource_);
        auto derp = std::make_shared<DerpConnection>(ring_, connection, false, key_, server_key_, psk_, resource_);
        connection_ = derp;
        derp->set_ready_handler(
            [on_ready](std::shared_ptr<DerpConnection> conn, NodePublic) { on_ready(std::move(conn)); });
        derp->start();
      });
}

void DerpClient::close() {
  closed_ = true;
  *alive_ = false;
  if (connection_) {
    connection_->close();
    connection_.reset();
  }
}

} // namespace tailpeer::detail
