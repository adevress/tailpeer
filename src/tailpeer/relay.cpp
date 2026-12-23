#include "relay.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include <sys/socket.h>
#include <unistd.h>

#include <dojio/dojio_memory.hpp>
#include <dojio/fiber.hpp>
#include <dojio/result.hpp>
#include <fmt/format.h>

#include <kiwaii/tls/tls.hpp>

#include "host_resolve.hpp"
#include "log.hpp"
#include "net_util.hpp"

namespace tailpeer::detail {
namespace {

bool valid_header_host(std::string_view value) noexcept {
  for (const char c : value) {
    const auto byte = static_cast<unsigned char>(c);
    if (byte <= 0x20U || byte == 0x7FU || c == '\r' || c == '\n') {
      return false;
    }
  }
  return true;
}

constexpr std::uint64_t k_relay_read_buffer = 16U * 1024U;
constexpr std::uint64_t k_max_http_header = 16U * 1024U;
// Cap on outbound DERP bytes awaiting the socket. derphttp drops packets when its
// write queue is full instead of growing without bound; we do the same for data
// packets while always queueing control frames.
constexpr std::uint64_t k_max_outbound_queue_bytes = 4U * 1024U * 1024U;
constexpr std::size_t k_max_relay_events = 1024U;
constexpr std::size_t k_max_ping_echo_bytes = 64U;
constexpr auto k_relay_connect_timeout = std::chrono::seconds{15};
constexpr auto k_ping_interval = std::chrono::seconds{30};
constexpr std::string_view k_derp_client_info_json = R"({"version":2,"canAckPings":true})";

/// One race outcome of the relay I/O loop. Both racers record their payload in
/// the Impl (incoming plaintext / pending frame) so a loser's result is never
/// lost when dojio cancels it.
struct IoStep {
  enum class Kind : std::uint8_t { Woken, ReadFinished, Failed };
  Kind kind = Kind::Failed;
  TailpeerError error{};
};

} // namespace

struct DerpRelayClient::Impl {
  Impl(NodePrivate key, RelayNode relay_node, std::pmr::memory_resource* res)
      : local_key(key), node(std::move(relay_node)), resource(res), parser(res), outbound(res),
        events(res, k_max_relay_events), read_buffer(res), incoming(res) {}

  ~Impl() {
    close(TailpeerError{});
    close_fd();
  }

  Impl(const Impl&) = delete;
  Impl& operator=(const Impl&) = delete;

  NodePrivate local_key;
  RelayNode node;
  std::pmr::memory_resource* resource;
  dojio::FileDescriptor fd{};
  dojio::SharedValue<kiwaii::tls::Context> tls_context{};
  std::unique_ptr<kiwaii::tls::Session> tls{};
  DerpFrameParser parser;
  /// Encoded DERP frames waiting for the I/O fiber.
  FiberChannel<PmrVector<std::uint8_t>> outbound;
  /// Relay events handed to next_event().
  FiberChannel<RelayEvent> events{resource, 1024U};
  /// Encrypted-byte scratch of the socket reader.
  PmrVector<std::uint8_t> read_buffer{};
  /// Plaintext read by the last read step (see IoStep).
  PmrVector<std::uint8_t> incoming{};
  /// Frame dequeued by a write step that lost its race; the loop writes it next.
  std::optional<PmrVector<std::uint8_t>> pending_write{};
  NodePublic relay_key{};
  std::uint64_t outbound_bytes = 0;
  std::uint64_t ping_counter = 0;
  bool has_incoming = false;
  bool tls_write_aborted = false;
  bool ready = false;
  bool closed = false;
  bool awaiting_pong = false;

  // --- lifecycle
  void close(const TailpeerError& error);
  void close_fd();
  void fail(const TailpeerError& error);

  // --- transport primitives, all suspending the calling fiber
  Result<void> read_plaintext();
  Result<void> write_plain(std::span<const std::uint8_t> bytes);
  Result<void> flush_tls_output();
  Result<void> tls_handshake();

  // --- connection setup
  Result<void> start_tls();
  Result<void> send_http_upgrade();
  Result<void> read_http_upgrade_response(std::string& leftovers);
  Result<void> derp_handshake(std::string_view leftovers);

  // --- steady state
  void io_loop(dojio::SharedValue<Impl> self);
  void ping_loop();
  IoStep read_step();
  IoStep outbound_step();
  IoStep race_steps(dojio::SharedValue<Impl> self);
  Result<void> drain_outbound();
  Result<void> consume_incoming();
  Result<void> handle_frames(std::span<const DerpFrame> frames);
  void queue_encoded(PmrVector<std::uint8_t> frame);
};

namespace {} // namespace

// ---------------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------------

void DerpRelayClient::Impl::close(const TailpeerError& error) {
  if (closed) {
    return;
  }
  closed = true;
  ready = false;
  RelayEvent event(resource);
  event.type = RelayEvent::Type::Closed;
  event.error = error;
  events.push(std::move(event));
  events.close();
  outbound.close();
  if (fd) {
    // shutdown() wakes the I/O fiber parked in recv(). The descriptor itself is
    // closed in the destructor, once no io_uring operation can be in flight on it
    // any more: closing it here could hand the number to an unrelated socket while
    // a recv is still pending.
    static_cast<void>(::shutdown(fd.value(), SHUT_RDWR));
  }
}

void DerpRelayClient::Impl::close_fd() {
  if (!fd) {
    return;
  }
  static_cast<void>(::close(fd.value()));
  fd = dojio::FileDescriptor{};
}

void DerpRelayClient::Impl::fail(const TailpeerError& error) {
  if (closed) {
    return;
  }
  log(LogLevel::Warn, "derp: relay session error: {}", error.message);
  close(error);
}

// ---------------------------------------------------------------------------
// Transport primitives
// ---------------------------------------------------------------------------

Result<void> DerpRelayClient::Impl::read_plaintext() {
  incoming.resize(static_cast<std::size_t>(k_relay_read_buffer));
  if (!tls) {
    auto received = read_some(fd, std::span<std::uint8_t>(incoming.data(), incoming.size()));
    if (!received) {
      return tl::unexpected(received.error());
    }
    if (*received == 0U) {
      return tl::unexpected(make_error(ErrorOpcode::ConnectionReset, "DERP relay closed the connection"));
    }
    incoming.resize(static_cast<std::size_t>(*received));
    return {};
  }

  for (;;) {
    // Always drain the TLS plaintext already decrypted before reading the socket:
    // a single encrypted record can carry several frames.
    std::uint64_t count = 0;
    const auto status =
        tls->read(std::span<std::byte>(reinterpret_cast<std::byte*>(incoming.data()), incoming.size()), count);
    if (count > 0U) {
      incoming.resize(static_cast<std::size_t>(count));
      return {};
    }
    if (status == kiwaii::tls::Session::Status::Closed) {
      return tl::unexpected(make_error(ErrorOpcode::ConnectionReset, "DERP relay TLS stream closed"));
    }
    if (status == kiwaii::tls::Session::Status::Error) {
      return tl::unexpected(
          make_error(ErrorOpcode::TlsFailure, fmt::format("DERP relay TLS read failed: {}", tls->last_error())));
    }
    if (status == kiwaii::tls::Session::Status::WantWrite) {
      if (auto flushed = flush_tls_output(); !flushed) {
        // Drained TLS records could not be flushed cleanly; the TLS byte stream
        // is no longer synchronized even if a racing write step won the race.
        tls_write_aborted = true;
        return tl::unexpected(flushed.error());
      }
      continue;
    }
    read_buffer.resize(static_cast<std::size_t>(k_relay_read_buffer));
    auto received = read_some(fd, std::span<std::uint8_t>(read_buffer.data(), read_buffer.size()));
    if (!received) {
      return tl::unexpected(received.error());
    }
    if (*received == 0U) {
      return tl::unexpected(make_error(ErrorOpcode::ConnectionReset, "DERP relay closed the connection"));
    }
    tls->feed(std::span<const std::byte>(reinterpret_cast<const std::byte*>(read_buffer.data()),
                                         static_cast<std::size_t>(*received)));
  }
}

Result<void> DerpRelayClient::Impl::flush_tls_output() {
  if (!tls) {
    return {};
  }
  while (tls->pending_output() > 0U) {
    PmrVector<std::uint8_t> encrypted(resource);
    encrypted.resize(static_cast<std::size_t>(tls->pending_output()));
    const auto drained =
        tls->drain_output(std::span<std::byte>(reinterpret_cast<std::byte*>(encrypted.data()), encrypted.size()));
    encrypted.resize(static_cast<std::size_t>(drained));
    if (encrypted.empty()) {
      break;
    }
    if (auto written = write_all(fd, std::span<const std::uint8_t>(encrypted.data(), encrypted.size())); !written) {
      return tl::unexpected(written.error());
    }
  }
  return {};
}

Result<void> DerpRelayClient::Impl::write_plain(std::span<const std::uint8_t> bytes) {
  if (!tls) {
    return write_all(fd, bytes);
  }
  const auto total = static_cast<std::uint64_t>(bytes.size());
  std::uint64_t offset = 0;
  while (offset < total) {
    std::uint64_t written = 0;
    const auto status = tls->write(std::span<const std::byte>(reinterpret_cast<const std::byte*>(bytes.data()) +
                                                                  static_cast<std::ptrdiff_t>(offset),
                                                              static_cast<std::size_t>(total - offset)),
                                   written);
    offset += written;
    if (status == kiwaii::tls::Session::Status::Closed) {
      return tl::unexpected(make_error(ErrorOpcode::ConnectionReset, "DERP relay TLS stream closed"));
    }
    if (status == kiwaii::tls::Session::Status::Error) {
      return tl::unexpected(
          make_error(ErrorOpcode::TlsFailure, fmt::format("DERP relay TLS write failed: {}", tls->last_error())));
    }
    // Push the records OpenSSL just produced before possibly parking on the socket.
    if (auto flushed = flush_tls_output(); !flushed) {
      return tl::unexpected(flushed.error());
    }
    if (status == kiwaii::tls::Session::Status::WantRead) {
      // A post-handshake record is needed (key update); the plaintext the read
      // yields stays buffered inside the session for the next read step.
      read_buffer.resize(static_cast<std::size_t>(k_relay_read_buffer));
      auto received = read_some(fd, std::span<std::uint8_t>(read_buffer.data(), read_buffer.size()));
      if (!received) {
        return tl::unexpected(received.error());
      }
      if (*received == 0U) {
        return tl::unexpected(make_error(ErrorOpcode::ConnectionReset, "DERP relay closed the connection"));
      }
      tls->feed(std::span<const std::byte>(reinterpret_cast<const std::byte*>(read_buffer.data()),
                                           static_cast<std::size_t>(*received)));
      continue;
    }
    if (written == 0U && offset < total) {
      return tl::unexpected(make_error(ErrorOpcode::IoFailure, "DERP relay TLS write made no progress"));
    }
  }
  return flush_tls_output();
}

Result<void> DerpRelayClient::Impl::tls_handshake() {
  for (;;) {
    const auto status = tls->handshake();
    if (status == kiwaii::tls::Session::Status::Ok) {
      return {};
    }
    if (status == kiwaii::tls::Session::Status::Closed) {
      return tl::unexpected(make_error(ErrorOpcode::ConnectionReset, "DERP relay closed during the TLS handshake"));
    }
    if (status == kiwaii::tls::Session::Status::Error) {
      return tl::unexpected(
          make_error(ErrorOpcode::TlsFailure, fmt::format("DERP relay TLS handshake failed: {}", tls->last_error())));
    }
    if (auto flushed = flush_tls_output(); !flushed) {
      return tl::unexpected(flushed.error());
    }
    if (status == kiwaii::tls::Session::Status::WantWrite && tls->pending_output() == 0U) {
      return tl::unexpected(make_error(ErrorOpcode::TlsFailure, "DERP relay TLS handshake made no progress"));
    }
    if (status == kiwaii::tls::Session::Status::WantRead) {
      read_buffer.resize(static_cast<std::size_t>(k_relay_read_buffer));
      auto received = read_some(fd, std::span<std::uint8_t>(read_buffer.data(), read_buffer.size()));
      if (!received) {
        return tl::unexpected(received.error());
      }
      if (*received == 0U) {
        return tl::unexpected(make_error(ErrorOpcode::ConnectionReset, "DERP relay closed during the TLS handshake"));
      }
      tls->feed(std::span<const std::byte>(reinterpret_cast<const std::byte*>(read_buffer.data()),
                                           static_cast<std::size_t>(*received)));
    }
  }
}

// ---------------------------------------------------------------------------
// Connection setup
// ---------------------------------------------------------------------------

Result<void> DerpRelayClient::Impl::start_tls() {
  auto created_context = kiwaii::tls::Context::create();
  if (!created_context) {
    return tl::unexpected(
        make_error(ErrorOpcode::TlsFailure, fmt::format("DERP relay TLS setup failed: {}", created_context.error())));
  }
  tls_context = std::move(*created_context);
  const std::string server_name = node.tls_name.empty() ? node.host : node.tls_name;
  auto session = kiwaii::tls::Session::create(*tls_context, server_name);
  if (!session) {
    return tl::unexpected(make_error(
        ErrorOpcode::TlsFailure, fmt::format("DERP relay TLS setup for {} failed: {}", server_name, session.error())));
  }
  tls = std::move(*session);
  log(LogLevel::Debug, "derp: TLS handshake with relay {}", server_name);
  return tls_handshake();
}

Result<void> DerpRelayClient::Impl::send_http_upgrade() {
  std::string host = node.tls_name.empty() ? node.host : node.tls_name;
  if (node.port != 443U) {
    host += fmt::format(":{}", node.port);
  }
  const std::string request = fmt::format("GET /derp HTTP/1.1\r\nHost: {}\r\nUpgrade: DERP\r\nConnection: "
                                          "Upgrade\r\nUser-Agent: tailpeer\r\n\r\n",
                                          host);
  log(LogLevel::Debug, "derp: HTTP Upgrade: DERP -> {}", host);
  const PmrVector<std::uint8_t> encoded = bytes_from_string(request, resource);
  return write_plain(encoded);
}

Result<void> DerpRelayClient::Impl::read_http_upgrade_response(std::string& leftovers) {
  std::string buffer;
  for (;;) {
    incoming.resize(0U);
    auto read = read_plaintext();
    if (!read) {
      return tl::unexpected(read.error());
    }
    buffer.append(reinterpret_cast<const char*>(incoming.data()), incoming.size());
    if (static_cast<std::uint64_t>(buffer.size()) > k_max_http_header) {
      return tl::unexpected(make_error(ErrorOpcode::DerpProtocol, "DERP relay HTTP upgrade response header too large"));
    }
    const auto end = buffer.find("\r\n\r\n");
    if (end == std::string::npos) {
      continue;
    }
    const std::string header = buffer.substr(0U, end);
    const auto line_end = header.find("\r\n");
    const std::string status_line = line_end == std::string::npos ? header : header.substr(0U, line_end);
    if (!status_line.starts_with("HTTP/1.1 101 ") && !status_line.starts_with("HTTP/1.0 101 ")) {
      return tl::unexpected(
          make_error(ErrorOpcode::DerpProtocol, fmt::format("DERP relay refused the HTTP upgrade: {}", status_line)));
    }
    leftovers = buffer.substr(end + 4U);
    return {};
  }
}

Result<void> DerpRelayClient::Impl::derp_handshake(std::string_view leftovers) {
  bool has_leftovers = !leftovers.empty();
  for (;;) {
    std::span<const std::uint8_t> chunk;
    if (has_leftovers) {
      chunk = std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(leftovers.data()), leftovers.size());
      has_leftovers = false;
    } else {
      incoming.resize(0U);
      auto read = read_plaintext();
      if (!read) {
        return tl::unexpected(read.error());
      }
      chunk = std::span<const std::uint8_t>(incoming.data(), incoming.size());
    }
    auto frames = parser.feed(chunk, resource);
    if (!frames) {
      return tl::unexpected(frames.error());
    }
    for (auto& frame : *frames) {
      switch (frame.type) {
      case DerpFrameType::ServerKey: {
        auto relay = parse_derp_server_key(frame.payload);
        if (!relay) {
          return tl::unexpected(relay.error());
        }
        relay_key = *relay;
        auto info = encode_derp_client_info(local_key, relay_key, k_derp_client_info_json, resource);
        if (!info) {
          return tl::unexpected(info.error());
        }
        log(LogLevel::Debug, "derp: relay ServerKey {}, sending ClientInfo", relay_key.to_string());
        const PmrVector<std::uint8_t> encoded = encode_derp_frame(DerpFrameType::ClientInfo, *info, resource);
        if (auto sent = write_plain(encoded); !sent) {
          return tl::unexpected(sent.error());
        }
        break;
      }
      case DerpFrameType::ServerInfo: {
        if (relay_key.is_zero()) {
          return tl::unexpected(make_error(ErrorOpcode::DerpProtocol, "DERP ServerInfo arrived before ServerKey"));
        }
        auto info = decode_derp_server_info(local_key, relay_key, frame.payload, resource);
        if (!info) {
          return tl::unexpected(info.error());
        }
        return {};
      }
      case DerpFrameType::Ping: {
        if (frame.payload.size() > k_max_ping_echo_bytes) {
          return tl::unexpected(make_error(ErrorOpcode::DerpProtocol, "DERP Ping payload too large"));
        }
        const PmrVector<std::uint8_t> encoded = encode_derp_frame(DerpFrameType::Pong, frame.payload, resource);
        if (auto sent = write_plain(encoded); !sent) {
          return tl::unexpected(sent.error());
        }
        break;
      }
      case DerpFrameType::KeepAlive:
      case DerpFrameType::Pong:
        awaiting_pong = false;
        break;
      case DerpFrameType::NotePreferred:
      case DerpFrameType::ClientInfo:
      case DerpFrameType::SendPacket:
      case DerpFrameType::RecvPacket:
      case DerpFrameType::PeerGone:
        break;
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Steady state
// ---------------------------------------------------------------------------

void DerpRelayClient::Impl::queue_encoded(PmrVector<std::uint8_t> frame) {
  if (closed) {
    return;
  }
  const auto size = static_cast<std::uint64_t>(frame.size());
  if (outbound_bytes + size > k_max_outbound_queue_bytes) {
    log(LogLevel::Debug, "derp: dropping frame (outbound queue full, {} bytes)", outbound_bytes);
    return;
  }
  outbound_bytes += size;
  if (!outbound.push(std::move(frame))) {
    outbound_bytes -= size;
  }
}

Result<void> DerpRelayClient::Impl::drain_outbound() {
  if (pending_write) {
    auto frame = std::move(*pending_write);
    pending_write.reset();
    if (auto written = write_plain(frame); !written) {
      return tl::unexpected(written.error());
    }
  }
  for (auto frame = outbound.try_pop(); frame; frame = outbound.try_pop()) {
    const auto size = static_cast<std::uint64_t>(frame->size());
    outbound_bytes = outbound_bytes >= size ? outbound_bytes - size : 0U;
    if (auto written = write_plain(*frame); !written) {
      return tl::unexpected(written.error());
    }
  }
  return {};
}

IoStep DerpRelayClient::Impl::read_step() {
  incoming.resize(0U);
  if (auto read = read_plaintext(); !read) {
    return IoStep{IoStep::Kind::Failed, read.error()};
  }
  has_incoming = true;
  return IoStep{IoStep::Kind::ReadFinished, TailpeerError{}};
}

IoStep DerpRelayClient::Impl::outbound_step() {
  auto frame = outbound.pop();
  if (!frame) {
    return IoStep{IoStep::Kind::Failed, frame.error()};
  }
  const auto size = static_cast<std::uint64_t>(frame->size());
  outbound_bytes = outbound_bytes >= size ? outbound_bytes - size : 0U;
  // Record the frame on the Impl: the loop writes it even when this step loses the
  // race and gets cancelled, so no frame is dropped.
  pending_write = std::move(*frame);
  return IoStep{IoStep::Kind::Woken, TailpeerError{}};
}

IoStep DerpRelayClient::Impl::race_steps(dojio::SharedValue<Impl> self) {
  // Racing the two blocking steps needs a nested scope. dojio::effio::first would
  // do the same, but it asserts that the race was resolved, which a cancelling
  // parent Switch violates when the relay fibers are torn down.
  auto promise = dojio::SharedValue<dojio::effio::Promise<IoStep>>::make_with_allocator(resource);
  auto outcome = dojio::SharedValue<std::optional<IoStep>>::make_with_allocator(resource, std::nullopt);
  dojio::effio::Switch::run([self, promise, outcome](dojio::effio::Switch& sw) {
    sw.fork([self, promise] { promise->resolve(self->read_step()); });
    sw.fork([self, promise] { promise->resolve(self->outbound_step()); });
    auto awaited = promise->await();
    if (awaited) {
      *outcome = std::move(*awaited);
    }
    sw.cancel();
  });
  if (!outcome->has_value()) {
    return IoStep{IoStep::Kind::Failed, make_error(ErrorOpcode::Cancelled, "DERP relay I/O loop cancelled")};
  }
  return std::move(**outcome);
}

Result<void> DerpRelayClient::Impl::consume_incoming() {
  has_incoming = false;
  PmrVector<std::uint8_t> chunk = std::move(incoming);
  incoming = PmrVector<std::uint8_t>(resource);
  auto frames = parser.feed(chunk, resource);
  if (!frames) {
    return tl::unexpected(frames.error());
  }
  return handle_frames(*frames);
}

Result<void> DerpRelayClient::Impl::handle_frames(std::span<const DerpFrame> frames) {
  for (const auto& frame : frames) {
    if (closed) {
      return {};
    }
    switch (frame.type) {
    case DerpFrameType::KeepAlive:
    case DerpFrameType::Pong:
      // Any reply proves the connection is alive; a Pong is the expected answer to
      // our 30s Ping (we advertise canAckPings).
      awaiting_pong = false;
      break;
    case DerpFrameType::Ping: {
      if (frame.payload.size() <= k_max_ping_echo_bytes) {
        queue_encoded(encode_derp_frame(DerpFrameType::Pong, frame.payload, resource));
      }
      break;
    }
    case DerpFrameType::RecvPacket: {
      auto packet = decode_derp_packet(frame.payload, resource);
      if (!packet) {
        return tl::unexpected(packet.error());
      }
      RelayEvent event(resource);
      event.type = RelayEvent::Type::Packet;
      event.source = packet->first;
      event.payload = std::move(packet->second);
      events.push(std::move(event));
      break;
    }
    case DerpFrameType::PeerGone: {
      // Wire format: 32-byte peer key then an optional reason byte (older relays
      // send only the key). Like Go's parseFramePeerGone we drop short frames and
      // ignore bytes past the reason byte.
      if (static_cast<std::uint64_t>(frame.payload.size()) < k_key_size) {
        break;
      }
      KeyBytes raw{};
      std::copy_n(frame.payload.begin(), static_cast<std::ptrdiff_t>(k_key_size), raw.begin());
      RelayEvent event(resource);
      event.type = RelayEvent::Type::PeerGone;
      event.peer = NodePublic{raw};
      event.reason = static_cast<std::uint64_t>(frame.payload.size()) > k_key_size
                         ? static_cast<PeerGoneReason>(frame.payload[static_cast<std::size_t>(k_key_size)])
                         : PeerGoneReason::Disconnected;
      events.push(std::move(event));
      break;
    }
    case DerpFrameType::ServerKey:
    case DerpFrameType::ClientInfo:
    case DerpFrameType::ServerInfo:
    case DerpFrameType::NotePreferred:
    case DerpFrameType::SendPacket:
      break;
    }
  }
  return {};
}

void DerpRelayClient::Impl::io_loop(dojio::SharedValue<Impl> self) {
  for (;;) {
    if (closed) {
      return;
    }
    if (auto drained = drain_outbound(); !drained) {
      fail(drained.error());
      return;
    }
    if (has_incoming) {
      if (auto consumed = consume_incoming(); !consumed) {
        fail(consumed.error());
        return;
      }
      continue;
    }
    const IoStep step = race_steps(self);
    if (closed) {
      return;
    }
    if (tls_write_aborted) {
      fail(make_error(ErrorOpcode::TlsFailure, "DERP relay TLS output interrupted"));
      return;
    }
    if (step.kind == IoStep::Kind::Failed) {
      if (step.error.opcode == ErrorOpcode::Cancelled) {
        return;
      }
      fail(step.error);
      return;
    }
  }
}

void DerpRelayClient::Impl::ping_loop() {
  for (;;) {
    auto slept = dojio::effio::sleep(k_ping_interval);
    if (!slept || closed) {
      return;
    }
    if (awaiting_pong) {
      // The previous Ping was never acknowledged: the path (or a NAT on it)
      // silently dropped the connection. Tear it down so the caller reconnects.
      fail(make_error(ErrorOpcode::Timeout, "DERP relay did not answer our Ping"));
      return;
    }
    awaiting_pong = true;
    std::array<std::uint8_t, 8> payload{};
    for (std::uint64_t i = 0; i < static_cast<std::uint64_t>(payload.size()); i += 1U) {
      payload[static_cast<std::size_t>(i)] = static_cast<std::uint8_t>((ping_counter >> (8U * i)) & 0xFFU);
    }
    ping_counter += 1U;
    queue_encoded(encode_derp_frame(DerpFrameType::Ping, payload, resource));
  }
}

// ---------------------------------------------------------------------------
// Public interface
// ---------------------------------------------------------------------------

DerpRelayClient::DerpRelayClient(NodePrivate local_key, RelayNode node, std::pmr::memory_resource* resource)
    : impl_(dojio::SharedValue<Impl>::make_with_allocator(resource, std::move(local_key), std::move(node), resource)) {}

DerpRelayClient::DerpRelayClient(DerpRelayClient&&) noexcept = default;
DerpRelayClient& DerpRelayClient::operator=(DerpRelayClient&&) noexcept = default;

DerpRelayClient::~DerpRelayClient() {
  if (impl_) {
    impl_->close(TailpeerError{});
  }
}

bool DerpRelayClient::ready() const noexcept { return impl_ && impl_->ready; }

bool DerpRelayClient::closed() const noexcept { return !impl_ || impl_->closed; }

NodePublic DerpRelayClient::relay_key() const noexcept { return impl_ ? impl_->relay_key : NodePublic{}; }

const RelayNode& DerpRelayClient::node() const noexcept {
  static const RelayNode k_empty{};
  return impl_ ? impl_->node : k_empty;
}

Result<void> DerpRelayClient::connect(dojio::effio::Switch& sw) {
  if (!impl_) {
    return tl::unexpected(make_error(ErrorOpcode::Closed, "DERP relay client is closed"));
  }
  Impl& outer_state = *impl_;
  if (outer_state.closed) {
    return tl::unexpected(make_error(ErrorOpcode::Closed, "DERP relay client is closed"));
  }
  if (outer_state.ready) {
    return {};
  }

  const dojio::SharedValue<Impl> setup_self = impl_;
  auto setup = [setup_self]() -> Result<void> {
    Impl& state = *setup_self;
    if (!valid_header_host(state.node.host) ||
        (!state.node.ipv6_host.empty() && !valid_header_host(state.node.ipv6_host)) ||
        (!state.node.tls_name.empty() && !valid_header_host(state.node.tls_name))) {
      return tl::unexpected(
          make_error(ErrorOpcode::InvalidAddress, "DERP relay node host contains invalid characters"));
    }
    log(LogLevel::Debug, "derp: resolving relay {}:{}{}", state.node.host, state.node.port,
        state.node.insecure_for_tests ? " (plaintext test relay)" : " (TLS)");
    std::vector<IpEndpoint> targets;
    TailpeerError resolve_error = make_error(ErrorOpcode::DnsFailure, "cannot resolve DERP relay host");
    if (auto resolved = resolve_endpoints(state.node.host, state.node.port, state.resource); resolved) {
      targets = std::move(*resolved);
    } else {
      resolve_error = resolved.error();
    }
    if (!state.node.ipv6_host.empty()) {
      if (auto v6 = resolve_ipv6(state.node.ipv6_host, state.node.port, state.resource); v6) {
        const IpEndpoint ep{*v6};
        if (std::find(targets.begin(), targets.end(), ep) == targets.end()) {
          targets.push_back(ep);
        }
      }
    }
    if (targets.empty()) {
      return tl::unexpected(resolve_error);
    }
    TailpeerError connect_error = make_error(ErrorOpcode::IoFailure, "cannot connect to DERP relay");
    bool tcp_connected = false;
    std::string connected_target;
    for (const auto& endpoint : targets) {
      const auto family = std::holds_alternative<dojio::Ipv4Endpoint>(endpoint) ? dojio::AddressFamily::Inet
                                                                                : dojio::AddressFamily::Inet6;
      auto socket = make_socket(family, dojio::SocketType::Stream, dojio::SocketProtocol::Tcp);
      if (!socket) {
        connect_error = socket.error();
        continue;
      }
      const std::int32_t keepalive = 1;
      static_cast<void>(::setsockopt(socket->value(), SOL_SOCKET, SO_KEEPALIVE, &keepalive,
                                     static_cast<socklen_t>(sizeof(keepalive))));
      const std::string target = endpoint_to_string(endpoint);
      auto connected = std::visit([&](const auto& ep) { return dojio::effio::connect(*socket, ep); }, endpoint);
      if (!connected) {
        connect_error = from_dojio_error(connected.error(), fmt::format("connect DERP relay {}", target));
        static_cast<void>(::close(socket->value()));
        continue;
      }
      state.fd = *socket;
      connected_target = target;
      tcp_connected = true;
      break;
    }
    if (!tcp_connected) {
      return tl::unexpected(connect_error);
    }
    log(LogLevel::Debug, "derp: TCP connected to relay {}", connected_target);
    if (state.node.insecure_for_tests) {
      log(LogLevel::Debug, "derp: plaintext test relay session, waiting for ServerKey");
      return state.derp_handshake(std::string_view{});
    }
    if (auto secured = state.start_tls(); !secured) {
      return tl::unexpected(secured.error());
    }
    if (auto sent = state.send_http_upgrade(); !sent) {
      return tl::unexpected(sent.error());
    }
    std::string leftovers;
    if (auto upgraded = state.read_http_upgrade_response(leftovers); !upgraded) {
      return tl::unexpected(upgraded.error());
    }
    log(LogLevel::Debug, "derp: HTTP Upgrade accepted, starting DERP handshake");
    return state.derp_handshake(leftovers);
  };

  auto timed_setup = dojio::effio::with_timeout(k_relay_connect_timeout, setup);
  Result<void> setup_result = [&]() -> Result<void> {
    if (!timed_setup) {
      if (dojio::effio::check_cancelled()) {
        return tl::unexpected(make_error(ErrorOpcode::Cancelled, "DERP relay connect cancelled"));
      }
      return tl::unexpected(make_error(ErrorOpcode::Timeout, "DERP relay connect timed out"));
    }
    return std::move(*timed_setup);
  }();
  if (!setup_result) {
    outer_state.close(setup_result.error());
    outer_state.close_fd();
    return tl::unexpected(setup_result.error());
  }

  outer_state.ready = true;
  outer_state.awaiting_pong = false;
  // Announce ourselves as this node's home relay connection so the DERP mesh
  // forwards traffic to us instead of evicting us (derphttp sends NotePreferred
  // right after the handshake).
  outer_state.queue_encoded(
      encode_derp_frame(DerpFrameType::NotePreferred, std::array<std::uint8_t, 1>{1U}, outer_state.resource));
  log(LogLevel::Debug, "derp: relay session ready (relay {})", outer_state.relay_key.to_string());

  const dojio::SharedValue<Impl> self = impl_;
  sw.fork([self] { self->io_loop(self); });
  sw.fork([self] { self->ping_loop(); });
  return {};
}

void DerpRelayClient::send_packet(const NodePublic& dest, PmrVector<std::uint8_t> payload) {
  if (!impl_) {
    return;
  }
  Impl& state = *impl_;
  if (!state.ready) {
    log(LogLevel::Debug, "derp: dropping packet to {} (relay not ready)", dest.to_string());
    return;
  }
  if (state.outbound_bytes >= k_max_outbound_queue_bytes) {
    // Mirrors derphttp: sustained backpressure drops data rather than buffering
    // without bound. Callers fall back to the direct path or retry later.
    log(LogLevel::Debug, "derp: dropping packet to {} (outbound queue full, {} bytes)", dest.to_string(),
        state.outbound_bytes);
    return;
  }
  state.queue_encoded(
      encode_derp_frame(DerpFrameType::SendPacket, encode_derp_packet(dest, payload, state.resource), state.resource));
}

void DerpRelayClient::send_frame(DerpFrameType type, PmrVector<std::uint8_t> payload) {
  if (!impl_) {
    return;
  }
  Impl& state = *impl_;
  if (state.closed) {
    return;
  }
  state.queue_encoded(encode_derp_frame(type, payload, state.resource));
}

Result<RelayEvent> DerpRelayClient::next_event() {
  if (!impl_) {
    return tl::unexpected(make_error(ErrorOpcode::Closed, "DERP relay closed"));
  }
  auto event = impl_->events.pop();
  if (!event) {
    return tl::unexpected(make_error(ErrorOpcode::Closed, "DERP relay closed"));
  }
  return std::move(*event);
}

void DerpRelayClient::close() {
  if (impl_) {
    impl_->close(TailpeerError{});
  }
}

} // namespace tailpeer::detail
