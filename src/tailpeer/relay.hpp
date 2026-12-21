#pragma once

/// Direct-style outbound DERP relay client. Connection setup (DNS/TCP/TLS/HTTP
/// upgrade/DERP handshake) is a direct function; after connect() the relay runs
/// one I/O fiber (owning the TLS session) plus a keepalive ping fiber, both
/// forked into the caller's Switch, and exposes received events through a
/// blocking next_event().

#include <cstdint>
#include <memory_resource>
#include <string>
#include <string_view>

#include <dojio/dojio_memory.hpp>
#include <dojio/fd.hpp>
#include <dojio/fiber.hpp>

#include <tailpeer/detail/fiber_sync.hpp>

#include <tailpeer/derp_frame.hpp>
#include <tailpeer/error.hpp>
#include <tailpeer/key.hpp>
#include <tailpeer/pmr.hpp>

namespace tailpeer::detail {

struct RelayNode {
  std::string host;
  std::uint16_t port = 443;
  std::string tls_name;
  /// PEM CA bundle used to verify the relay; empty probes the well-known system
  /// locations (see locate_ca_bundle()).
  std::string ca_file;
  bool insecure_for_tests = false;
};

enum class PeerGoneReason : std::uint8_t {
  Disconnected = 0x00,
  NotHere = 0x01,
  MeshConnBroke = 0xF0,
};

struct RelayEvent {
  enum class Type : std::uint8_t { Packet, PeerGone, Closed };
  Type type = Type::Closed;
  NodePublic source{};
  NodePublic peer{};
  PeerGoneReason reason = PeerGoneReason::Disconnected;
  PmrVector<std::uint8_t> payload{};
  TailpeerError error{};

  RelayEvent() = default;
  explicit RelayEvent(std::pmr::memory_resource* resource) : payload(resource) {}
};

/// Outbound DERP relay client, used by both tunnel peers.
class DerpRelayClient {
public:
  DerpRelayClient() noexcept = default;
  DerpRelayClient(NodePrivate local_key, RelayNode node, std::pmr::memory_resource* resource = default_resource());
  ~DerpRelayClient();

  DerpRelayClient(DerpRelayClient&&) noexcept;
  DerpRelayClient& operator=(DerpRelayClient&&) noexcept;
  DerpRelayClient(const DerpRelayClient&) = delete;
  DerpRelayClient& operator=(const DerpRelayClient&) = delete;

  [[nodiscard]] explicit operator bool() const noexcept { return static_cast<bool>(impl_); }

  /// Resolves the node, connects TCP, performs TLS + HTTP upgrade (unless the
  /// node is a plaintext test relay) and the DERP client handshake. On success
  /// forks the relay I/O and keepalive fibers into sw.
  [[nodiscard]] Result<void> connect(dojio::effio::Switch& sw);

  /// Queues an application packet to dest through the relay (non-blocking).
  void send_packet(const NodePublic& dest, PmrVector<std::uint8_t> payload);

  /// Queues a raw DERP frame (used by ping fiber / Pong replies).
  void send_frame(DerpFrameType type, PmrVector<std::uint8_t> payload);

  /// Blocks the calling fiber until the next relay event (packet, peer-gone
  /// or closed) is available.
  [[nodiscard]] Result<RelayEvent> next_event();

  /// Tears the connection down and wakes a parked next_event() with a Closed
  /// event (idempotent).
  void close();

  /// True once the DERP handshake completed and the relay accepted packets.
  [[nodiscard]] bool ready() const noexcept;
  /// True once connect() failed or close() was called.
  [[nodiscard]] bool closed() const noexcept;
  /// Public key advertised by the relay in FrameServerKey (zero before it arrives).
  [[nodiscard]] NodePublic relay_key() const noexcept;
  /// Connection parameters this client was built with.
  [[nodiscard]] const RelayNode& node() const noexcept;

private:
  struct Impl;
  dojio::SharedValue<Impl> impl_;
};

} // namespace tailpeer::detail
