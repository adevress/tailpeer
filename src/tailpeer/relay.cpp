#include "relay.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <utility>
#include <vector>

#include <sys/socket.h>
#include <unistd.h>

#include <dojio/result.hpp>
#include <fmt/format.h>

#include "host_resolve.hpp"
#include "log.hpp"

namespace tailpeer::detail {
namespace {

constexpr std::size_t k_relay_read_buffer = 16U * 1024U;
constexpr std::size_t k_max_http_header = 16U * 1024U;
// Cap on outbound DERP bytes awaiting the socket. Tailscale's derp client drops
// packets when its write queue is full instead of growing without bound; we do
// the same for data packets while always queueing control/handshake frames.
constexpr std::size_t k_max_outbound_queue_bytes = 4U * 1024U * 1024U;

/// True when a DERP host / TLS name is a plain DNS name, IPv4 literal or
/// bracketed IPv6 literal with only RFC 1123/3986 characters. Rejects CR, LF,
/// spaces, NUL and every control byte, so an untrusted tc... address or DERP map
/// cannot inject HTTP headers via the upgrade request (H-02).
bool is_valid_relay_host(std::string_view host) noexcept {
  if (host.empty() || host.size() > 255U) {
    return false;
  }
  for (const char c : host) {
    const auto u = static_cast<unsigned char>(c);
    const bool alnum = (u >= '0' && u <= '9') || (u >= 'A' && u <= 'Z') || (u >= 'a' && u <= 'z');
    if (alnum || c == '-' || c == '.' || c == '_' || c == ':' || c == '[' || c == ']') {
      continue;
    }
    return false;
  }
  return true;
}

std::string describe_dojio_error(const dojio::ErrorCode& error) {
  if (const auto* io_error = std::get_if<dojio::IoError>(&error)) {
    std::string message = dojio::detail::describe(error);
    if (io_error->value < 0) {
      message += fmt::format(" (errno {})", -io_error->value);
    }
    return message;
  }
  return "cancelled";
}

TailpeerError relay_failure(std::string_view what, const dojio::ErrorCode& error, std::string_view target) {
  return make_error(ErrorOpcode::IoFailure, fmt::format("{} {} failed: {}", what, target, describe_dojio_error(error)));
}

PmrVector<std::uint8_t> bytes_from_string(std::string_view text, std::pmr::memory_resource* resource) {
  PmrVector<std::uint8_t> out(resource);
  out.reserve(text.size());
  for (const char c : text) {
    out.push_back(static_cast<std::uint8_t>(c));
  }
  return out;
}

} // namespace

DerpRelayClient::DerpRelayClient(dojio::RingEngine& ring, NodePrivate local_key, RelayNode node,
                                 std::pmr::memory_resource* resource)
    : ring_(ring), resource_(resource), local_key_(local_key), node_(std::move(node)), parser_(resource),
      plain_queue_(resource), raw_queue_(resource), recv_buffer_(resource),
      alive_(dojio::SharedValue<bool>::make(resource, true)) {}

DerpRelayClient::~DerpRelayClient() {
  *alive_ = false;
  if (fd_) {
    ::close(fd_.value());
    fd_ = dojio::FileDescriptor{};
  }
}

void DerpRelayClient::connect(ReadyHandler on_ready, ErrorHandler on_error) {
  if (phase_ != Phase::Idle) {
    return;
  }
  on_ready_ = std::move(on_ready);
  on_error_ = std::move(on_error);
  phase_ = Phase::Resolving;
  log(LogLevel::Debug, "derp: resolving relay {}:{}{}", node_.host, node_.port,
      node_.insecure_for_tests ? " (plaintext test relay)" : " (TLS)");
  resolve_ipv4(
      ring_, node_.host, node_.port,
      [this, alive = alive_](Result<dojio::Ipv4Endpoint> endpoint) {
        // Pin the relay for the whole handler: on_resolved can fail and drive
        // on_error_, which lets the owner drop its last reference (C-03 #5).
        auto self = shared_from_this();
        if (!*alive) {
          return;
        }
        self->on_resolved(std::move(endpoint));
      },
      resource_);
}

void DerpRelayClient::on_resolved(Result<dojio::Ipv4Endpoint> endpoint) {
  if (phase_ == Phase::Closed) {
    return;
  }
  if (!endpoint) {
    fail(std::move(endpoint.error()));
    return;
  }
  // Defense in depth (H-01): even when the local test option enabled plaintext,
  // only a loopback relay may be dialled without TLS.
  if (node_.insecure_for_tests && (endpoint->address >> 24U) != 127U) {
    fail(make_error(ErrorOpcode::IoFailure,
                    fmt::format("plaintext DERP relay {} is not a loopback address", node_.host)));
    return;
  }
  phase_ = Phase::Connecting;
  const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    fail(make_error(ErrorOpcode::IoFailure, "DERP relay socket() failed", errno));
    return;
  }
  // Keep an idle relay connection from looking alive to the kernel for ~15 min
  // after the path died; the 30s Ping/Pong watchdog complements this.
  const int keepalive = 1;
  ::setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &keepalive, sizeof(keepalive));
  const std::string target = endpoint_to_string(std::move(*endpoint));
  connect_op_ =
      ring_.submit(dojio::connect(dojio::FileDescriptor{fd}, *endpoint),
                   [this, alive = alive_, fd, target](dojio::RingEngine&, dojio::Result<dojio::ConnectResult> result) {
                     // `self` keeps the relay alive across the callbacks below
                     // (C-03 #5).
                     auto self = shared_from_this();
                     if (!*alive) {
                       ::close(fd);
                       return;
                     }
                     self->connect_op_ = dojio::k_invalid_operation_id;
                     if (self->phase_ == Phase::Closed) {
                       ::close(fd);
                       return;
                     }
                     if (!result) {
                       ::close(fd);
                       fail(relay_failure("connect DERP relay", result.error(), target));
                       return;
                     }
                     fd_ = dojio::FileDescriptor{fd};
                     log(LogLevel::Debug, "derp: TCP connected to relay {}", target);
                     if (node_.insecure_for_tests) {
                       start_plaintext();
                     } else {
                       start_tls();
                     }
                   });
}

void DerpRelayClient::start_tls() {
  if (phase_ == Phase::Closed) {
    return;
  }
  tls_context_ = kiwaii::tls::Context::create();
  if (!tls_context_.get()) {
    fail(make_error(ErrorOpcode::IoFailure, "DERP relay TLS setup failed: cannot load TLS context"));
    return;
  }
  const std::string server_name = node_.tls_name.empty() ? node_.host : node_.tls_name;
  auto session = kiwaii::tls::Session::create(*tls_context_.get(), server_name);
  if (!session) {
    fail(make_error(ErrorOpcode::IoFailure,
                    fmt::format("DERP relay TLS setup for {} failed: {}", server_name, session.error())));
    return;
  }
  tls_ = std::move(*session);
  phase_ = Phase::TlsHandshake;
  run_tls_handshake();
}

void DerpRelayClient::start_plaintext() {
  if (phase_ == Phase::Closed) {
    return;
  }
  log(LogLevel::Debug, "derp: plaintext test relay session, waiting for ServerKey");
  phase_ = Phase::DerpHandshake;
  start_read();
}

void DerpRelayClient::queue_http_upgrade() {
  const std::string& tls_name = node_.tls_name.empty() ? node_.host : node_.tls_name;
  if (!is_valid_relay_host(tls_name)) {
    fail(make_error(ErrorOpcode::DerpProtocol, fmt::format("invalid DERP relay host name '{}'", tls_name)));
    return;
  }
  std::string host = tls_name;
  if (node_.port != 443U) {
    host += fmt::format(":{}", node_.port);
  }
  const std::string request = fmt::format("GET /derp HTTP/1.1\r\nHost: {}\r\nUpgrade: DERP\r\nConnection: "
                                          "Upgrade\r\nUser-Agent: tailpeer\r\n\r\n",
                                          host);
  log(LogLevel::Debug, "derp: HTTP Upgrade: DERP -> {}", host);
  queue_plain(bytes_from_string(request, resource_));
}

void DerpRelayClient::start_read() {
  if (closed() || reading_ || !fd_) {
    return;
  }
  reading_ = true;
  recv_buffer_.resize(k_relay_read_buffer);
  recv_op_ = ring_.submit(
      dojio::recv(fd_, std::move(recv_buffer_)),
      [this, alive = alive_](dojio::RingEngine&, dojio::Result<dojio::RecvResult<PmrVector<std::uint8_t>>> result) {
        // Pin the relay across on_raw_read: a relay error drives fail() ->
        // on_close_/on_error_, which frees the last owner reference while this
        // callback is still on the stack (C-03 #5).
        auto self = shared_from_this();
        if (!*alive) {
          return;
        }
        self->recv_op_ = dojio::k_invalid_operation_id;
        self->on_raw_read(std::move(result));
      });
}

void DerpRelayClient::on_raw_read(dojio::Result<dojio::RecvResult<PmrVector<std::uint8_t>>> result) {
  reading_ = false;
  if (closed()) {
    return;
  }
  if (!result) {
    fail(relay_failure("read DERP relay", result.error(), node_.host));
    return;
  }
  recv_buffer_ = std::move(result->buffer);
  const auto count = static_cast<std::size_t>(result->size);
  if (count == 0U) {
    fail(make_error(ErrorOpcode::ConnectionReset, "DERP relay closed the connection"));
    return;
  }
  const auto bytes = std::span<const std::uint8_t>(recv_buffer_.data(), count);
  if (tls_) {
    feed_tls(bytes);
    if (phase_ == Phase::TlsHandshake) {
      run_tls_handshake();
    }
    if (phase_ != Phase::TlsHandshake && phase_ != Phase::Closed) {
      read_tls_plaintext();
    }
  } else {
    process_plaintext(bytes);
  }
  if (!closed()) {
    start_read();
  }
}

void DerpRelayClient::feed_tls(std::span<const std::uint8_t> bytes) {
  if (!tls_) {
    return;
  }
  tls_->feed(std::span<const std::byte>(reinterpret_cast<const std::byte*>(bytes.data()), bytes.size()));
}

void DerpRelayClient::run_tls_handshake() {
  if (!tls_ || closed() || phase_ != Phase::TlsHandshake || handshake_running_) {
    return;
  }
  handshake_running_ = true;
  for (;;) {
    const auto status = tls_->handshake();
    if (status == kiwaii::tls::Session::Status::Ok) {
      handshake_running_ = false;
      log(LogLevel::Debug, "derp: TLS handshake complete with relay {}", node_.tls_name);
      phase_ = Phase::HttpUpgrade;
      queue_http_upgrade();
      return;
    }
    if (status == kiwaii::tls::Session::Status::WantWrite) {
      handshake_running_ = false;
      flush_tls_output();
      return;
    }
    if (status == kiwaii::tls::Session::Status::WantRead) {
      handshake_running_ = false;
      flush_tls_output();
      start_read();
      return;
    }
    handshake_running_ = false;
    fail(make_error(ErrorOpcode::IoFailure,
                    fmt::format("DERP relay TLS handshake with {} failed: {}", node_.tls_name, tls_->last_error())));
    return;
  }
}

void DerpRelayClient::read_tls_plaintext() {
  if (!tls_ || closed()) {
    return;
  }
  for (;;) {
    std::array<std::byte, k_relay_read_buffer> buffer{};
    std::uint64_t count = 0;
    const auto status = tls_->read(std::span<std::byte>(buffer.data(), buffer.size()), count);
    if (count > 0U) {
      const auto bytes = std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(buffer.data()),
                                                       static_cast<std::size_t>(count));
      process_plaintext(bytes);
      if (closed()) {
        return;
      }
    }
    if (status == kiwaii::tls::Session::Status::Ok && count > 0U) {
      continue;
    }
    if (status == kiwaii::tls::Session::Status::WantWrite) {
      flush_tls_output();
      return;
    }
    if (status == kiwaii::tls::Session::Status::Closed) {
      fail(make_error(ErrorOpcode::ConnectionReset, "DERP relay TLS stream closed"));
      return;
    }
    if (status == kiwaii::tls::Session::Status::Error) {
      fail(make_error(ErrorOpcode::IoFailure, fmt::format("DERP relay TLS read failed: {}", tls_->last_error())));
      return;
    }
    // No more plaintext available: make sure anything produced while handling it
    // (Pong replies, handshake frames) is on the wire before parking on read.
    flush_tls_output();
    return;
  }
}

void DerpRelayClient::process_plaintext(std::span<const std::uint8_t> bytes) {
  if (phase_ == Phase::HttpUpgrade) {
    process_http_upgrade(bytes);
    return;
  }
  if (phase_ == Phase::DerpHandshake || phase_ == Phase::Ready) {
    process_frames(bytes);
  }
}

void DerpRelayClient::process_http_upgrade(std::span<const std::uint8_t> bytes) {
  http_buffer_.append(reinterpret_cast<const char*>(bytes.data()), bytes.size());
  if (http_buffer_.size() > k_max_http_header) {
    fail(make_error(ErrorOpcode::DerpProtocol, "DERP relay HTTP upgrade response header too large"));
    return;
  }
  const auto end = http_buffer_.find("\r\n\r\n");
  if (end == std::string::npos) {
    return;
  }
  const std::string header = http_buffer_.substr(0, end);
  const auto line_end = header.find("\r\n");
  const std::string status_line = line_end == std::string::npos ? header : header.substr(0, line_end);
  if (status_line.find(" 101 ") == std::string::npos) {
    fail(make_error(ErrorOpcode::DerpProtocol, fmt::format("DERP relay refused the HTTP upgrade: {}", status_line)));
    return;
  }
  http_buffer_.erase(0, end + 4U);
  phase_ = Phase::DerpHandshake;
  log(LogLevel::Debug, "derp: HTTP Upgrade accepted, starting DERP handshake");
  if (!http_buffer_.empty()) {
    // Take the trailing bytes out first: process_frames can drive fail() and a
    // re-entrant close that clears http_buffer_, leaving the span below
    // dangling (C-03 #5).
    std::string remainder = std::move(http_buffer_);
    http_buffer_.clear();
    process_frames(
        std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(remainder.data()), remainder.size()));
  }
}

void DerpRelayClient::process_frames(std::span<const std::uint8_t> bytes) {
  auto frames = parser_.feed(bytes, resource_);
  if (!frames) {
    fail(std::move(frames.error()));
    return;
  }
  for (auto& frame : *frames) {
    if (closed()) {
      return;
    }
    on_frame(std::move(frame));
  }
}

void DerpRelayClient::on_frame(DerpFrame frame) {
  switch (frame.type) {
  case DerpFrameType::KeepAlive:
  case DerpFrameType::Pong:
    // Any reply proves the TCP connection is alive; a Pong is the expected
    // answer to our 30s Ping (we advertise canAckPings).
    awaiting_pong_ = false;
    return;
  case DerpFrameType::NotePreferred:
    return;
  case DerpFrameType::PeerGone: {
    // Wire format: 32-byte peer key, then an optional reason byte (older
    // relays send only the key). Like Go's parseFramePeerGone we drop frames
    // shorter than the key and ignore any bytes past the reason byte.
    if (frame.payload.size() >= 32U && on_peer_gone_) {
      KeyBytes raw{};
      std::copy(frame.payload.begin(), frame.payload.begin() + 32, raw.begin());
      const PeerGoneReason reason =
          frame.payload.size() > 32U ? static_cast<PeerGoneReason>(frame.payload[32]) : PeerGoneReason::Disconnected;
      on_peer_gone_(NodePublic{raw}, reason);
    }
    return;
  }
  case DerpFrameType::Ping:
    // A DERP Ping carries exactly 8 opaque bytes; echo only that, so a peer
    // cannot make us queue an arbitrarily large Pong (H-07).
    if (frame.payload.size() == 8U) {
      queue_plain(encode_derp_frame(DerpFrameType::Pong, frame.payload, resource_));
    }
    return;
  case DerpFrameType::ServerKey: {
    if (phase_ != Phase::DerpHandshake) {
      return;
    }
    auto relay = parse_derp_server_key(frame.payload);
    if (!relay) {
      fail(std::move(relay.error()));
      return;
    }
    relay_key_ = *relay;
    auto info = encode_derp_client_info(local_key_, relay_key_, R"({"version":2,"canAckPings":true})", resource_);
    if (!info) {
      fail(std::move(info.error()));
      return;
    }
    log(LogLevel::Debug, "derp: relay ServerKey {}, sending ClientInfo", relay_key_.to_string());
    queue_plain(encode_derp_frame(DerpFrameType::ClientInfo, *info, resource_));
    return;
  }
  case DerpFrameType::ServerInfo: {
    if (phase_ == Phase::DerpHandshake) {
      auto info = decode_derp_server_info(local_key_, relay_key_, frame.payload, resource_);
      if (!info) {
        fail(std::move(info.error()));
        return;
      }
      phase_ = Phase::Ready;
      ready_notified_ = true;
      // Announce ourselves as this node's home relay connection so the DERP
      // mesh forwards traffic to us instead of evicting us (derphttp sends
      // NotePreferred with {} right after the handshake).
      queue_plain(encode_derp_frame(DerpFrameType::NotePreferred, std::array<std::uint8_t, 1>{1U}, resource_));
      start_ping_timer();
      log(LogLevel::Debug, "derp: relay session ready (relay {})", relay_key_.to_string());
      if (on_ready_) {
        auto callback = std::move(on_ready_);
        on_ready_ = nullptr;
        callback(shared_from_this());
      }
    }
    return;
  }
  case DerpFrameType::RecvPacket: {
    auto packet = decode_derp_packet(frame.payload, resource_);
    if (!packet) {
      fail(std::move(packet.error()));
      return;
    }
    if (on_packet_) {
      on_packet_(packet->first, std::move(packet->second));
    }
    return;
  }
  case DerpFrameType::SendPacket:
  case DerpFrameType::ClientInfo:
    return;
  }
}

void DerpRelayClient::send_packet(const NodePublic& dest, PmrVector<std::uint8_t> payload) {
  if (phase_ != Phase::Ready) {
    log(LogLevel::Debug, "derp: dropping packet to {} (relay not ready)", dest.to_string());
    return;
  }
  if (queued_bytes() >= k_max_outbound_queue_bytes) {
    // Mirrors derphttp: sustained backpressure drops data rather than buffering
    // unboundedly. Callers fall back to the direct path or retry later.
    log(LogLevel::Debug, "derp: dropping packet to {} (outbound queue full, {} bytes)", dest.to_string(),
        queued_bytes());
    return;
  }
  queue_plain(encode_derp_frame(DerpFrameType::SendPacket, encode_derp_packet(dest, payload, resource_), resource_));
}

void DerpRelayClient::queue_plain(PmrVector<std::uint8_t> bytes) {
  if (closed()) {
    return;
  }
  // Bound the outbound queue for control/handshake frames too: a peer flooding
  // Pings (or any frame that triggers a reply) must not grow it without bound
  // (H-07).
  if (queued_bytes() + bytes.size() > k_max_outbound_queue_bytes) {
    return;
  }
  if (tls_) {
    plain_queued_bytes_ += bytes.size();
    plain_queue_.push_back(std::move(bytes));
    flush_plain();
  } else {
    raw_queued_bytes_ += bytes.size();
    raw_queue_.push_back(std::move(bytes));
    flush_raw();
  }
}

void DerpRelayClient::flush_plain() {
  if (!tls_ || closed()) {
    return;
  }
  while (!plain_queue_.empty()) {
    auto& front = plain_queue_.front();
    std::uint64_t written = 0;
    const auto status = tls_->write(
        std::span<const std::byte>(reinterpret_cast<const std::byte*>(front.data()), front.size()), written);
    if (written > 0U) {
      plain_queued_bytes_ -= static_cast<std::size_t>(written);
      front.erase(front.begin(), front.begin() + static_cast<std::ptrdiff_t>(written));
    }
    const bool drained = front.empty();
    if (drained) {
      plain_queue_.pop_front();
    }
    if (status == kiwaii::tls::Session::Status::Closed) {
      fail(make_error(ErrorOpcode::ConnectionReset, "DERP relay TLS stream closed"));
      return;
    }
    if (status == kiwaii::tls::Session::Status::Error) {
      fail(make_error(ErrorOpcode::IoFailure, fmt::format("DERP relay TLS write failed: {}", tls_->last_error())));
      return;
    }
    if (status == kiwaii::tls::Session::Status::WantRead) {
      flush_tls_output();
      start_read();
      return;
    }
    if (status != kiwaii::tls::Session::Status::Ok || (!drained && written == 0U)) {
      break;
    }
  }
  flush_tls_output();
}

void DerpRelayClient::flush_tls_output() {
  if (!tls_ || closed()) {
    return;
  }
  const std::uint64_t pending = tls_->pending_output();
  if (pending > 0U) {
    PmrVector<std::uint8_t> encrypted(resource_);
    encrypted.resize(static_cast<std::size_t>(pending));
    const auto count =
        tls_->drain_output(std::span<std::byte>(reinterpret_cast<std::byte*>(encrypted.data()), encrypted.size()));
    encrypted.resize(static_cast<std::size_t>(count));
    if (!encrypted.empty()) {
      raw_queued_bytes_ += encrypted.size();
      raw_queue_.push_back(std::move(encrypted));
    }
  }
  flush_raw();
}

void DerpRelayClient::flush_raw() {
  if (closed()) {
    return;
  }
  if (writing_raw_ || raw_queue_.empty()) {
    return;
  }
  writing_raw_ = true;
  auto bytes = std::move(raw_queue_.front());
  raw_queue_.pop_front();
  raw_queued_bytes_ -= bytes.size();
  send_op_ = ring_.submit(
      dojio::send(fd_, std::move(bytes)),
      [this, alive = alive_](dojio::RingEngine&, dojio::Result<dojio::SendResult<PmrVector<std::uint8_t>>> result) {
        // Pin the relay across the whole handler (C-03 #5).
        auto self = shared_from_this();
        if (!*alive) {
          return;
        }
        self->send_op_ = dojio::k_invalid_operation_id;
        if (self->closed()) {
          return;
        }
        if (!result) {
          self->fail(relay_failure("write DERP relay", result.error(), self->node_.host));
          return;
        }
        const auto sent = static_cast<std::size_t>(result->size);
        if (sent == 0U && !result->buffer.empty()) {
          // A zero-length write with data pending would spin the
          // ring forever; treat it as a dead connection.
          self->writing_raw_ = false;
          self->fail(make_error(ErrorOpcode::IoFailure, "DERP relay write made no progress"));
          return;
        }
        if (sent < result->buffer.size()) {
          auto remainder = std::move(result->buffer);
          remainder.erase(remainder.begin(), remainder.begin() + static_cast<std::ptrdiff_t>(sent));
          self->raw_queued_bytes_ += remainder.size();
          self->raw_queue_.push_front(std::move(remainder));
        }
        self->writing_raw_ = false;
        if (!self->raw_queue_.empty()) {
          self->flush_raw();
          return;
        }
        self->on_raw_drained();
      });
}

void DerpRelayClient::on_raw_drained() {
  if (closed()) {
    return;
  }
  if (tls_ && phase_ == Phase::TlsHandshake) {
    run_tls_handshake();
    return;
  }
  if (tls_ && !plain_queue_.empty()) {
    flush_plain();
  }
}

void DerpRelayClient::fail(TailpeerError error) {
  if (closed()) {
    return;
  }
  const bool was_ready = ready_notified_;
  auto callback = std::move(on_error_);
  on_error_ = nullptr;
  // Tear the connection down before notifying: the callback may immediately
  // start another relay attempt, which must not race operations still in flight.
  close_impl(!was_ready ? false : true);
  if (!was_ready && callback) {
    callback(std::move(error));
  } else {
    log(LogLevel::Warn, "derp: relay session error: {}", error.message);
  }
}

void DerpRelayClient::start_ping_timer() {
  if (closed()) {
    return;
  }
  ping_timer_ = ring_.submit(dojio::Timer{std::chrono::seconds{30}},
                             [this, alive = alive_](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult> result) {
                               auto self = shared_from_this();
                               if (!result) {
                                 return; // cancelled by close()
                               }
                               if (!*alive) {
                                 return;
                               }
                               self->ping_timer_ = dojio::k_invalid_operation_id;
                               self->ping_tick();
                             });
}

void DerpRelayClient::ping_tick() {
  if (closed() || phase_ != Phase::Ready) {
    return;
  }
  if (awaiting_pong_) {
    // The previous Ping was never acknowledged: the peer (or a NAT on the path)
    // silently dropped the connection. Tear it down so the caller reconnects.
    fail(make_error(ErrorOpcode::Timeout, "DERP relay did not answer our Ping"));
    return;
  }
  awaiting_pong_ = true;
  std::array<std::uint8_t, 8> payload{};
  for (std::size_t i = 0; i < payload.size(); i += 1U) {
    payload[i] = static_cast<std::uint8_t>((ping_counter_ >> (8U * i)) & 0xFFU);
  }
  ping_counter_ += 1U;
  queue_plain(encode_derp_frame(DerpFrameType::Ping, payload, resource_));
  start_ping_timer();
}

void DerpRelayClient::close_impl(bool notify) {
  if (phase_ == Phase::Closed) {
    return;
  }
  phase_ = Phase::Closed;
  *alive_ = false;
  if (ping_timer_ != dojio::k_invalid_operation_id) {
    ring_.cancel(ping_timer_);
    ping_timer_ = dojio::k_invalid_operation_id;
  }
  // Closing the descriptor does not cancel in-flight io_uring operations (the
  // kernel pins the file until they complete), so cancel them explicitly to
  // avoid holding this object alive after teardown.
  if (connect_op_ != dojio::k_invalid_operation_id) {
    ring_.cancel(connect_op_);
    connect_op_ = dojio::k_invalid_operation_id;
  }
  if (recv_op_ != dojio::k_invalid_operation_id) {
    ring_.cancel(recv_op_);
    recv_op_ = dojio::k_invalid_operation_id;
  }
  if (send_op_ != dojio::k_invalid_operation_id) {
    ring_.cancel(send_op_);
    send_op_ = dojio::k_invalid_operation_id;
  }
  reading_ = false;
  writing_raw_ = false;
  plain_queue_.clear();
  raw_queue_.clear();
  plain_queued_bytes_ = 0;
  raw_queued_bytes_ = 0;
  http_buffer_.clear();
  tls_.reset();
  tls_context_.reset();
  if (fd_) {
    ::close(fd_.value());
    fd_ = dojio::FileDescriptor{};
  }
  if (notify) {
    if (on_close_) {
      auto callback = std::move(on_close_);
      on_close_ = nullptr;
      callback(shared_from_this());
    }
  }
}

void DerpRelayClient::close() { close_impl(true); }

} // namespace tailpeer::detail
