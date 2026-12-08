#pragma once

#include <array>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <memory_resource>
#include <optional>
#include <string>
#include <string_view>

#include <dojio/dojio_memory.hpp>
#include <dojio/fd.hpp>
#include <dojio/operations.hpp>
#include <dojio/ring_engine.hpp>
#include <dojio/socket.hpp>

#include <kiwaii/tls/tls.hpp>

#include <tailpeer/derp_frame.hpp>
#include <tailpeer/error.hpp>
#include <tailpeer/key.hpp>
#include <tailpeer/pmr.hpp>

namespace tailpeer::detail {

/// One reachable DERP relay node, as resolved from a DERP map.
struct RelayNode {
  std::string host;         ///< IPv4 literal or DNS name
  std::uint16_t port = 443; ///< 443 is the Tailscale DERP default when DERPPort is 0
  std::string tls_name;     ///< SNI / certificate host name (HostName or CertName)
  /// Skips TLS *and* the HTTP upgrade and speaks raw DERP frames. This is a
  /// hermetic loopback-fixture shortcut only: real derpers (including
  /// plaintext `derper -dev` nodes) still expect `GET /derp` + `Upgrade: DERP`.
  bool insecure_for_tests = false;
};

/// DERP `FramePeerGone` reason byte (`derp.PeerGoneReasonType` in tailscale).
/// `Disconnected` (0x00) is only sent when a peer actually left the region;
/// `NotHere` (0x01) means the relay has no forward path to the requested
/// destination (a transient condition that must not tear a session down).
/// A reason-less PeerGone frame from an older relay means `Disconnected`.
enum class PeerGoneReason : std::uint8_t {
  Disconnected = 0x00,
  NotHere = 0x01,
  MeshConnBroke = 0xF0,
};

/// Outbound DERP relay client, used by BOTH tunnel peers.
///
/// The Tailscale public DERP relays are not relays that accept inbound TCP
/// connections from peers: every node (server and client alike) dials the relay
/// outbound, performs TLS + the HTTP "Upgrade: DERP" exchange, then speaks the
/// framed DERP protocol as a client. Packets carry an explicit destination /
/// source node key, so one connection serves all peers in the region.
///
/// This is the only DERP transport used by Server and Client. DerpServer stays
/// available as an explicit local test fixture, never as part of a server
/// operation.
class DerpRelayClient : public std::enable_shared_from_this<DerpRelayClient> {
public:
  using ReadyHandler = std::function<void(std::shared_ptr<DerpRelayClient>)>;
  using PacketHandler = std::function<void(const NodePublic& source, PmrVector<std::uint8_t> payload)>;
  using ErrorHandler = std::function<void(TailpeerError)>;
  using CloseHandler = std::function<void(std::shared_ptr<DerpRelayClient>)>;
  using PeerGoneHandler = std::function<void(const NodePublic& peer, PeerGoneReason reason)>;

  DerpRelayClient(dojio::RingEngine& ring, NodePrivate local_key, RelayNode node,
                  std::pmr::memory_resource* resource = default_resource());
  ~DerpRelayClient();

  DerpRelayClient(const DerpRelayClient&) = delete;
  DerpRelayClient& operator=(const DerpRelayClient&) = delete;

  /// Resolves the node host, connects, performs TLS + HTTP upgrade (unless the
  /// node is a test relay) and the DERP client handshake. on_ready fires once
  /// the relay session is authenticated; on_error fires on any setup failure.
  void connect(ReadyHandler on_ready, ErrorHandler on_error);
  void set_packet_handler(PacketHandler handler) { on_packet_ = std::move(handler); }
  void set_close_handler(CloseHandler handler) { on_close_ = std::move(handler); }
  void set_peer_gone_handler(PeerGoneHandler handler) { on_peer_gone_ = std::move(handler); }

  /// Sends an application packet to dest through the relay.
  void send_packet(const NodePublic& dest, PmrVector<std::uint8_t> payload);
  void close();

  /// Shared liveness flag captured (by value, via SharedValue — never a
  /// std::shared_ptr) by the dojio completion callbacks, per
  /// misc/DOJIO_USAGE_GUIDELINE.md rule #2. Cleared by close()/the destructor;
  /// a callback that fires after teardown reads the flag and never touches
  /// `this`.
  [[nodiscard]] dojio::SharedValue<bool> alive_flag() const noexcept { return alive_; }

  [[nodiscard]] bool ready() const noexcept { return phase_ == Phase::Ready; }
  [[nodiscard]] bool closed() const noexcept { return phase_ == Phase::Closed; }
  [[nodiscard]] NodePublic relay_key() const noexcept { return relay_key_; }
  [[nodiscard]] const RelayNode& node() const noexcept { return node_; }

private:
  enum class Phase : std::uint8_t {
    Idle = 0,
    Resolving,
    Connecting,
    TlsHandshake,
    HttpUpgrade,
    DerpHandshake,
    Ready,
    Closed,
  };

  void on_resolved(Result<dojio::Ipv4Endpoint> endpoint);
  void on_connected(dojio::Result<dojio::ConnectResult> result);
  void start_tls();
  void start_plaintext();
  void queue_http_upgrade();

  void start_read();
  void on_raw_read(dojio::Result<dojio::RecvResult<PmrVector<std::uint8_t>>> result);
  void feed_tls(std::span<const std::uint8_t> bytes);
  void run_tls_handshake();
  void read_tls_plaintext();
  void process_plaintext(std::span<const std::uint8_t> bytes);
  void process_http_upgrade(std::span<const std::uint8_t> bytes);
  void process_frames(std::span<const std::uint8_t> bytes);
  void on_frame(DerpFrame frame);

  void queue_plain(PmrVector<std::uint8_t> bytes);
  [[nodiscard]] std::size_t queued_bytes() const { return plain_queued_bytes_ + raw_queued_bytes_; }
  void flush_plain();
  void flush_tls_output();
  void flush_raw();
  void on_raw_drained();

  void fail(TailpeerError error);
  void close_impl(bool notify);
  void start_ping_timer();
  void ping_tick();

  dojio::RingEngine& ring_;
  std::pmr::memory_resource* resource_;
  NodePrivate local_key_;
  RelayNode node_;
  dojio::FileDescriptor fd_;
  dojio::SharedValue<kiwaii::tls::Context> tls_context_;
  std::unique_ptr<kiwaii::tls::Session> tls_;
  std::string http_buffer_;
  DerpFrameParser parser_;

  PmrDeque<PmrVector<std::uint8_t>> plain_queue_;
  PmrDeque<PmrVector<std::uint8_t>> raw_queue_;
  std::size_t plain_queued_bytes_ = 0;
  std::size_t raw_queued_bytes_ = 0;
  PmrVector<std::uint8_t> recv_buffer_;

  ReadyHandler on_ready_;
  PacketHandler on_packet_;
  ErrorHandler on_error_;
  CloseHandler on_close_;
  PeerGoneHandler on_peer_gone_;

  NodePublic relay_key_{};
  Phase phase_ = Phase::Idle;
  bool ready_notified_ = false;
  bool reading_ = false;
  bool writing_raw_ = false;
  bool handshake_running_ = false;
  dojio::OperationId connect_op_{};
  dojio::OperationId recv_op_{};
  dojio::OperationId send_op_{};
  dojio::OperationId ping_timer_{};
  std::uint64_t ping_counter_ = 0;
  dojio::SharedValue<bool> alive_;
  /// Set when a Ping is outstanding; cleared by the relay's Pong/KeepAlive. A
  /// second 30s tick with no reply means the TCP connection is half-open (a
  /// NATed idle connection can stay "connected" for ~15 min otherwise).
  bool awaiting_pong_ = false;
};

} // namespace tailpeer::detail
