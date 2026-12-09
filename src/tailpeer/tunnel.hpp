#pragma once

#include <array>
#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <memory_resource>
#include <optional>
#include <span>
#include <string>

#include <dojio/dojio_memory.hpp>
#include <dojio/fd.hpp>
#include <dojio/ring_engine.hpp>

#include <tailpeer/addr.hpp>
#include <tailpeer/derp_frame.hpp>
#include <tailpeer/disco.hpp>
#include <tailpeer/error.hpp>
#include <tailpeer/key.hpp>
#include <tailpeer/magicsock.hpp>
#include <tailpeer/meow.hpp>
#include <tailpeer/netstack.hpp>
#include <tailpeer/pmr.hpp>
#include <tailpeer/stream.hpp>
#include <tailpeer/wireguard.hpp>

namespace tailpeer::detail {

/// Largest encrypted tunnel packet sent in one UDP datagram: upstream tailcat's
/// MaxUDPPayload (tailcat.go), i.e. the tunnel MTU (1280) minus the IPv6 and UDP
/// headers. Sending more would require IP fragmentation, which firewalls, NATs
/// and CGNATs commonly drop.
inline constexpr std::size_t k_max_udp_datagram = k_max_udp_payload;
/// Wire overhead per encrypted stream packet, counting every field added on the
/// way to a UDP datagram:
///   8-byte session epoch (in the clear)
/// + 8-byte AEAD counter (in the clear)
/// + 9-byte tunnel frame header (type, stream id, length)
/// + 8-byte DataSeq sequence number
/// + 16-byte AEAD authentication tag
/// A full-MTU segment must fit `k_max_udp_datagram` exactly; missing any field
/// here makes the datagram exceed tailcat's 1232-byte MaxUDPPayload, which the
/// kernel rejects or firewalls drop. The "tunnel frames fit the tunnel MTU" test
/// locks this in (it caught the missing sequence field).
inline constexpr std::size_t k_tunnel_frame_overhead = 16U + 9U + 8U + 16U;
/// Largest application chunk carried by one Data frame.
inline constexpr std::size_t k_max_tunnel_data = k_max_udp_datagram - k_tunnel_frame_overhead;

/// Largest UDP-flow datagram payload that fits one tunnel datagram: a Datagram
/// frame carries no DataSeq field, so only the 16-byte AEAD header, the 9-byte
/// frame header and the 16-byte AEAD tag are added. Anything larger would be
/// fragmented or dropped on the direct path.
inline constexpr std::size_t k_max_tunnel_datagram = k_max_udp_datagram - (16U + 9U + 16U);

// ---------------------------------------------------------------------------
// Reliable stream transport parameters.
//
// Upstream tailcat runs SSH/SFTP over TCP provided by its userspace netstack
// (tailscale.com/wgengine/netstack: gVisor TCP) on top of WireGuard packets that
// magicsock carries over direct UDP or DERP. This build has no gVisor: the tunnel
// stream layer is the netstack equivalent (see netstack.hpp), so it must provide
// the sequencing, retransmission and flow control that TCP provides upstream.
// The values below follow the usual TCP starting points (10*MSS initial window,
// 64 KiB slow-start threshold, 256 KiB window) and upstream's 1280-byte MTU.
// ---------------------------------------------------------------------------
/// Maximum stream payload per DataSeq frame (one UDP datagram).
inline constexpr std::size_t k_stream_mss = k_max_tunnel_data;
/// Advertised receive window (flow control): bounds in-flight data so the peer
/// never overruns our UDP socket buffers, as TCP's window does upstream.
inline constexpr std::size_t k_stream_recv_window = 256U * 1024U;
/// Producer backpressure: the pending write callback is deferred above the high
/// water mark and released below the low water mark.
inline constexpr std::size_t k_stream_send_high_water = 256U * 1024U;
inline constexpr std::size_t k_stream_send_low_water = 64U * 1024U;
/// Initial congestion window / slow-start threshold (TCP Reno).
inline constexpr std::size_t k_stream_initial_cwnd = 10U * k_stream_mss;
inline constexpr std::size_t k_stream_ssthresh = 64U * 1024U;
inline constexpr std::size_t k_stream_max_cwnd = 1024U * 1024U;
/// Retransmission timer: base RTO, exponential backoff ceiling, retry limit
/// (after which the stream is reset, like a TCP that gave up).
inline constexpr auto k_stream_initial_rto = std::chrono::milliseconds{200};
inline constexpr auto k_stream_max_rto = std::chrono::seconds{5};
inline constexpr std::uint32_t k_stream_max_retransmits = 12;

enum class TunnelFrameType : std::uint8_t {
  OpenTcp = 1,
  OpenTcpForward = 2,
  OpenUdp = 3,
  OpenUdpForward = 4,
  Data = 5,
  Fin = 6,
  Reset = 7,
  Datagram = 8,
  CloseUdp = 9,
  /// Sequence-numbered stream data: u64 seq (BE) followed by the bytes.
  /// Sequences are byte offsets, exactly like TCP, so a stream survives loss,
  /// reordering and a mid-stream switch between the direct UDP and DERP paths.
  DataSeq = 10,
  /// Cumulative ACK for a stream: u64 next expected seq (BE) + u32 receive
  /// window in bytes (BE).
  Ack = 11,
  /// End of stream at u64 final seq (BE); consumes one sequence number.
  FinSeq = 12,
};

struct TunnelFrame {
  TunnelFrame() = default;
  explicit TunnelFrame(std::pmr::memory_resource* resource) : payload(resource) {}

  TunnelFrameType type = TunnelFrameType::Data;
  std::uint32_t id = 0;
  PmrVector<std::uint8_t> payload;
};

[[nodiscard]] PmrVector<std::uint8_t> encode_tunnel_frame(TunnelFrameType type, std::uint32_t id,
                                                          std::span<const std::uint8_t> payload,
                                                          std::pmr::memory_resource* resource = default_resource());
[[nodiscard]] inline PmrVector<std::uint8_t>
encode_tunnel_frame(const TunnelFrame& frame, std::pmr::memory_resource* resource = default_resource()) {
  return encode_tunnel_frame(frame.type, frame.id, frame.payload, resource);
}
[[nodiscard]] Result<TunnelFrame> decode_tunnel_frame(std::span<const std::uint8_t> bytes,
                                                      std::pmr::memory_resource* resource = default_resource());

class AsyncConnection;
class DerpConnection;
class TunnelSession;
class TunnelStream;
class TunnelUdpFlow;
class TunnelListener;

/// A raw framed TCP connection driven by dojio.
class AsyncConnection : public std::enable_shared_from_this<AsyncConnection> {
public:
  using FrameHandler = std::function<void(std::shared_ptr<AsyncConnection>, DerpFrame)>;
  using CloseHandler = std::function<void(std::shared_ptr<AsyncConnection>)>;

  AsyncConnection(dojio::RingEngine& ring, dojio::FileDescriptor fd, FrameHandler on_frame, CloseHandler on_close,
                  std::pmr::memory_resource* resource = default_resource());
  ~AsyncConnection();

  void start();
  void send_frame(DerpFrameType type, PmrVector<std::uint8_t> payload);
  void close();
  [[nodiscard]] bool closed() const noexcept { return closed_; }
  /// Shared liveness flag captured by value (via SharedValue, never a
  /// std::shared_ptr) by the dojio completion callbacks (DOJIO_USAGE_GUIDELINE.md
  /// rule #2); cleared by close().
  [[nodiscard]] dojio::SharedValue<bool> alive_flag() const noexcept { return alive_; }

private:
  friend class DerpConnection;

  void read_loop();
  void write_loop();
  void fail();

  dojio::RingEngine& ring_;
  dojio::FileDescriptor fd_;
  std::pmr::memory_resource* resource_;
  FrameHandler on_frame_;
  CloseHandler on_close_;
  DerpFrameParser parser_;
  PmrDeque<PmrVector<std::uint8_t>> write_queue_;
  bool closed_ = false;
  bool writing_ = false;
  dojio::SharedValue<bool> alive_;
};

/// DERP handshake + packet framing on top of AsyncConnection.
class DerpConnection : public std::enable_shared_from_this<DerpConnection> {
public:
  using ReadyHandler = std::function<void(std::shared_ptr<DerpConnection>, NodePublic)>;
  using PacketHandler = std::function<void(std::shared_ptr<DerpConnection>, PmrVector<std::uint8_t>)>;
  using MeowedHandler = std::function<void(std::shared_ptr<DerpConnection>)>;
  using MeowHandler = std::function<void(std::shared_ptr<DerpConnection>, MeowPing)>;
  using CloseHandler = std::function<void(std::shared_ptr<DerpConnection>)>;
  /// Relay routing: (source key, destination key, packet). Set on the relay
  /// side of a DerpServer so that packets are forwarded between client
  /// connections instead of being delivered to one endpoint.
  using RelayHandler = std::function<void(NodePublic source, NodePublic dest, PmrVector<std::uint8_t> packet)>;

  DerpConnection(dojio::RingEngine& ring, std::shared_ptr<AsyncConnection> connection, bool is_server,
                 NodePrivate local_key, NodePublic expected_remote, PresharedKey psk,
                 std::pmr::memory_resource* resource = default_resource());
  ~DerpConnection();

  void start();
  void send_packet(PmrVector<std::uint8_t> payload);
  /// Relay side only: sends a RecvPacket whose source key is `source`.
  void send_packet_from(const NodePublic& source, PmrVector<std::uint8_t> payload);
  /// Relay side only: notifies this peer that `peer` disconnected.
  /// Relay-side: tell this client that `peer` left the relay. `reason` is the
  /// DERP PeerGone reason byte (0 Disconnected, 1 NotHere).
  void send_peer_gone(const NodePublic& peer, std::uint8_t reason = 0U);
  void send_ping(std::array<std::uint8_t, 8> payload);
  void close();

  void set_ready_handler(ReadyHandler handler) { on_ready_ = std::move(handler); }
  void set_relay_handler(RelayHandler handler) { on_relay_ = std::move(handler); }
  void set_packet_handler(PacketHandler handler) { on_packet_ = std::move(handler); }
  void set_meowed_handler(MeowedHandler handler) { on_meowed_ = std::move(handler); }
  void set_meow_handler(MeowHandler handler) { on_meow_ = std::move(handler); }
  void set_close_handler(CloseHandler handler) { on_close_ = std::move(handler); }

  [[nodiscard]] bool ready() const noexcept { return ready_; }
  /// Shared liveness flag captured by value (via SharedValue, never a
  /// std::shared_ptr) by the dojio completion callbacks (DOJIO_USAGE_GUIDELINE.md
  /// rule #2); cleared by close().
  [[nodiscard]] dojio::SharedValue<bool> alive_flag() const noexcept { return alive_; }
  /// True when the peer announced itself as this relay's home connection
  /// (FrameNotePreferred 0x07). Used by tests to pin the wire behaviour.
  [[nodiscard]] bool note_preferred_received() const noexcept { return note_preferred_received_; }
  [[nodiscard]] NodePublic remote_key() const noexcept { return remote_key_; }
  [[nodiscard]] NodePublic local_key() const noexcept { return local_key_.public_key(); }
  [[nodiscard]] bool is_server() const noexcept { return is_server_; }

private:
  void handle_frame(DerpFrame frame);
  void send_meowed();

  dojio::RingEngine& ring_;
  std::pmr::memory_resource* resource_;
  std::shared_ptr<AsyncConnection> connection_;
  bool is_server_ = false;
  NodePrivate local_key_;
  NodePublic expected_remote_;
  PresharedKey psk_;
  NodePublic remote_key_;
  bool ready_ = false;
  bool note_preferred_received_ = false;
  ReadyHandler on_ready_;
  PacketHandler on_packet_;
  MeowedHandler on_meowed_;
  MeowHandler on_meow_;
  RelayHandler on_relay_;
  CloseHandler on_close_;
  dojio::SharedValue<bool> alive_;
};

/// Abstract packet transport for a tunnel session: the same AEAD-framed tunnel
/// packets are carried either by the DERP control channel or by magicsock's
/// direct UDP path (instructions/udp-hole-punching.md §F.1), so path promotion is
/// seamless.
class PacketTransport {
public:
  virtual ~PacketTransport() = default;
  virtual void send_packet(PmrVector<std::uint8_t> payload) = 0;
  /// Control-plane variant used for handshake/rekey frames. Transports that can
  /// always reach the peer over a control channel (magicsock -> DERP) override
  /// it so the handshake bootstraps the direct path even when the data-plane
  /// DERP fallback is disabled (H-04).
  virtual void send_control(PmrVector<std::uint8_t> payload) { send_packet(std::move(payload)); }
  virtual void close() {}
};

/// PacketTransport over the DERP relay connection (control channel + fallback).
class DerpTransport : public PacketTransport {
public:
  explicit DerpTransport(std::shared_ptr<DerpConnection> connection) : connection_(std::move(connection)) {}
  void send_packet(PmrVector<std::uint8_t> payload) override {
    if (connection_) {
      connection_->send_packet(std::move(payload));
    }
  }
  void close() override {
    if (connection_) {
      connection_->close();
    }
  }
  [[nodiscard]] std::shared_ptr<DerpConnection> connection() const noexcept { return connection_; }

private:
  std::shared_ptr<DerpConnection> connection_;
};

/// PacketTransport over magicsock: direct UDP when the path is active, DERP
/// fallback otherwise (the path-selection rule lives in Magicsock::send_packet).
class MagicsockTransport : public PacketTransport {
public:
  MagicsockTransport(MagicsockPtr magicsock, NodePublic peer) : magicsock_(std::move(magicsock)), peer_(peer) {}
  void send_packet(PmrVector<std::uint8_t> payload) override {
    if (auto ms = magicsock_) {
      ms->send_packet(peer_, std::move(payload));
    }
  }
  void send_control(PmrVector<std::uint8_t> payload) override {
    if (auto ms = magicsock_) {
      ms->send_control(peer_, std::move(payload));
    }
  }
  void close() override {}
  [[nodiscard]] MagicsockPtr magicsock() const noexcept { return magicsock_; }
  [[nodiscard]] NodePublic peer() const noexcept { return peer_; }

private:
  MagicsockPtr magicsock_;
  NodePublic peer_;
};

/// A tunnel session multiplexes streams and datagrams over a PacketTransport.
class TunnelSession : public std::enable_shared_from_this<TunnelSession> {
public:
  using TcpHandler = std::function<void(std::uint16_t, class TcpStream)>;
  using UdpHandler = std::function<void(std::uint16_t, class UdpFlow)>;
  using TcpForwardHandler = std::function<void(IpEndpoint, class TcpStream)>;
  using UdpForwardHandler = std::function<void(IpEndpoint, class UdpFlow)>;

  TunnelSession(dojio::RingEngine& ring, std::shared_ptr<DerpConnection> connection, NodePrivate local_private,
                NodePublic remote_key, PresharedKey psk, std::pmr::memory_resource* resource = default_resource());
  TunnelSession(dojio::RingEngine& ring, std::shared_ptr<PacketTransport> transport, NodePrivate local_private,
                NodePublic remote_key, PresharedKey psk, std::pmr::memory_resource* resource = default_resource());
  ~TunnelSession();

  void set_handlers(TcpHandler on_tcp, UdpHandler on_udp, TcpForwardHandler on_tcp_forward,
                    UdpForwardHandler on_udp_forward);
  /// Starts the Noise handshake proactively (over the control channel), so a
  /// session authenticates before its first data frame and before the owner
  /// registers the peer / advertises endpoints (H-04).
  void start();
  /// Invoked once the Noise handshake completes and the peer is authenticated.
  /// Used to defer peer registration / endpoint advertisement until a peer has
  /// proven knowledge of the static keys (and PSK) (H-04).
  void set_on_established(std::function<void()> handler) { on_established_ = std::move(handler); }
  void register_listener(std::uint16_t port, dojio::SharedValue<TunnelListener> listener);
  void unregister_listener(std::uint16_t port);

  Result<class TcpStream> open_tcp(std::uint16_t port);
  Result<class TcpStream> open_tcp_forward(IpEndpoint endpoint);
  Result<class UdpFlow> open_udp(std::uint16_t port);
  Result<class UdpFlow> open_udp_forward(IpEndpoint endpoint);

  void handle_payload(PmrVector<std::uint8_t> payload);
  void send_frame(const TunnelFrame& frame);
  void close();

  [[nodiscard]] dojio::RingEngine& ring() noexcept { return ring_; }
  [[nodiscard]] NodePublic local_key() const noexcept { return local_key_; }
  [[nodiscard]] NodePublic remote_key() const noexcept { return remote_key_; }
  [[nodiscard]] dojio::Ipv6Endpoint local_ula() const noexcept { return tc_addr_for_key(local_key_); }
  [[nodiscard]] dojio::Ipv6Endpoint remote_ula() const noexcept { return tc_addr_for_key(remote_key_); }
  [[nodiscard]] bool closed() const noexcept { return closed_; }
  [[nodiscard]] std::size_t active_streams() const noexcept { return streams_.size(); }
  [[nodiscard]] std::size_t active_flows() const noexcept { return flows_.size(); }
  [[nodiscard]] std::shared_ptr<PacketTransport> transport() const noexcept { return transport_; }
  /// Shared liveness flag captured by value (via SharedValue, never a
  /// std::shared_ptr) by the dojio completion callbacks (DOJIO_USAGE_GUIDELINE.md
  /// rule #2); cleared by close().
  [[nodiscard]] dojio::SharedValue<bool> alive_flag() const noexcept { return alive_; }

private:
  friend class TunnelStream;
  friend class TunnelUdpFlow;
  friend class TunnelListener;

  void send_data(std::uint32_t id, std::span<const std::uint8_t> bytes);
  void send_data_seq(std::uint32_t id, std::uint64_t seq, std::span<const std::uint8_t> bytes);
  void send_ack(std::uint32_t id, std::uint64_t next_seq, std::uint32_t window);
  void send_fin(std::uint32_t id);
  void send_fin_seq(std::uint32_t id, std::uint64_t final_seq);
  void send_reset(std::uint32_t id);
  void send_datagram(std::uint32_t id, std::span<const std::uint8_t> bytes);
  void send_close_udp(std::uint32_t id);
  void send_wire(PmrVector<std::uint8_t> bytes);
  std::uint32_t next_id();

  // Noise_IKpsk2 (WireGuard) handshake driving the tunnel keys.
  void start_handshake();
  void handle_handshake_initiation(std::span<const std::uint8_t> message);
  void handle_handshake_response(std::span<const std::uint8_t> message);
  void handle_transport(PmrVector<std::uint8_t> packet);
  void process_frame(PmrVector<std::uint8_t> plaintext);
  void apply_transport_keys(const WireGuardTransportKeys& keys);
  void flush_pending_frames();
  void send_keepalive();
  [[nodiscard]] std::uint32_t random_handshake_index();

  dojio::RingEngine& ring_;
  std::pmr::memory_resource* resource_;
  std::shared_ptr<PacketTransport> transport_;
  NodePrivate local_private_;
  NodePublic local_key_;
  NodePublic remote_key_;
  PresharedKey psk_;
  bool closed_ = false;
  std::uint32_t next_id_ = 1;

  // Noise_IKpsk2 handshake and transport state. Frames are never sent or
  // accepted in the clear: until the handshake completes they are queued, and
  // the directional transport keys are bound to both static keys plus a fresh
  // ephemeral X25519 exchange (C-01).
  bool is_initiator_ = false;
  bool handshake_requested_ = false;
  bool established_ = false;
  bool responder_flushed_ = false;
  bool transport_recv_valid_ = false;
  std::optional<WireGuardHandshake> handshake_;
  WgKey send_key_{};
  WgKey recv_key_{};
  std::uint32_t local_wg_index_ = 0;
  std::uint32_t remote_wg_index_ = 0;
  std::uint64_t transport_send_counter_ = 0;
  /// Replay window over the WireGuard transport counter: the direct UDP path
  /// may lose or reorder packets, so the receiver must not rely on an implicit
  /// counter. The window is never reset by a clear header field.
  std::uint64_t transport_recv_highest_ = 0;
  std::uint64_t transport_recv_bitmap_ = 0;
  /// Last initiator timestamp accepted from this peer, persisted across
  /// handshakes so an initiation replay cannot restart a session (M-02).
  std::array<std::uint8_t, 12> peer_last_timestamp_{};
  /// Frames emitted before the handshake completed, flushed in order.
  PmrDeque<PmrVector<std::uint8_t>> pending_frames_;
  PmrMap<std::uint32_t, dojio::SharedValue<TunnelStream>> streams_;
  PmrMap<std::uint32_t, dojio::SharedValue<TunnelUdpFlow>> flows_;
  PmrMap<std::uint16_t, dojio::SharedValue<TunnelListener>> listeners_;
  TcpHandler on_tcp_;
  UdpHandler on_udp_;
  TcpForwardHandler on_tcp_forward_;
  UdpForwardHandler on_udp_forward_;
  std::function<void()> on_established_;
  dojio::SharedValue<bool> alive_;
};

class TunnelStream : public detail::StreamState, public std::enable_shared_from_this<TunnelStream> {
public:
  TunnelStream(dojio::RingEngine& ring, std::shared_ptr<TunnelSession> session, std::uint32_t id,
               dojio::Ipv6Endpoint local, dojio::Ipv6Endpoint remote, NodePublic peer,
               std::pmr::memory_resource* resource = default_resource());
  ~TunnelStream() override;

  dojio::OperationId read_bytes(PmrVector<std::byte> buffer, ReadCallback callback) override;
  dojio::OperationId write_bytes(PmrVector<std::byte> bytes, WriteCallback callback) override;
  void close_write(CloseWriteCallback callback) override;
  void close() override;
  [[nodiscard]] dojio::Ipv6Endpoint local_endpoint() const noexcept override { return local_; }
  [[nodiscard]] dojio::Ipv6Endpoint remote_endpoint() const noexcept override { return remote_; }
  [[nodiscard]] NodePublic peer_key() const noexcept override { return peer_; }

  void on_data(std::span<const std::uint8_t> bytes);
  void on_data_seq(std::uint64_t seq, std::span<const std::uint8_t> bytes);
  void on_ack(std::uint64_t next_seq, std::uint32_t window);
  void on_fin();
  void on_fin_seq(std::uint64_t final_seq);
  void on_reset();
  [[nodiscard]] std::uint32_t id() const noexcept { return id_; }
  /// Shared liveness flag captured by value (via SharedValue, never a
  /// std::shared_ptr) by the dojio completion callbacks (DOJIO_USAGE_GUIDELINE.md
  /// rule #2); cleared by close().
  [[nodiscard]] dojio::SharedValue<bool> alive_flag() const noexcept { return alive_; }

private:
  /// One queued outbound segment, retained until it is acknowledged so it can
  /// be retransmitted.
  struct SendSegment {
    SendSegment() = default;
    SendSegment(std::uint64_t sequence, std::size_t size, std::pmr::memory_resource* resource)
        : seq(sequence), bytes(size, resource) {}

    std::uint64_t seq = 0;
    PmrVector<std::uint8_t> bytes;
    bool in_flight = false;
    std::uint32_t retransmits = 0;
    std::chrono::steady_clock::time_point sent_at{};
  };

  void satisfy_read();
  void fail_pending(ErrorOpcode opcode);
  void enqueue(std::span<const std::uint8_t> bytes);
  void pump();
  void send_segment(SendSegment& segment);
  void transmit_ack();
  void arm_retransmit_timer();
  void cancel_retransmit_timer();
  void on_retransmit_timeout();
  void flush_pending_write();
  void deliver_in_order();
  /// Drops out-of-order segments that are now fully or partially below
  /// recv_next_seq_, releasing their window accounting (H-07).
  void reclaim_out_of_order();
  [[nodiscard]] std::size_t buffered_bytes() const noexcept;
  [[nodiscard]] std::uint32_t receive_window() const noexcept;

  dojio::RingEngine& ring_;
  std::pmr::memory_resource* resource_;
  std::weak_ptr<TunnelSession> session_;
  std::uint32_t id_ = 0;
  dojio::Ipv6Endpoint local_{};
  dojio::Ipv6Endpoint remote_{};
  NodePublic peer_{};
  PmrDeque<PmrVector<std::uint8_t>> read_queue_;
  bool eof_ = false;
  bool closed_ = false;
  bool read_pending_ = false;
  PmrVector<std::byte> pending_buffer_;
  ReadCallback pending_callback_;

  // Sender state.
  std::uint64_t send_next_seq_ = 0;  ///< next byte offset to assign to new data
  std::uint64_t send_acked_seq_ = 0; ///< first byte not yet acknowledged
  std::size_t inflight_bytes_ = 0;
  std::size_t peer_window_ = k_stream_recv_window;
  std::size_t cwnd_ = k_stream_initial_cwnd;
  std::size_t ssthresh_ = k_stream_ssthresh;
  std::chrono::nanoseconds rto_ = k_stream_initial_rto;
  PmrDeque<SendSegment> send_segments_;
  bool fin_queued_ = false;
  bool fin_in_flight_ = false;
  std::uint64_t fin_seq_ = 0;
  std::uint32_t fin_retransmits_ = 0;
  std::chrono::steady_clock::time_point fin_sent_at_{};
  dojio::OperationId retransmit_timer_{};
  std::uint64_t retransmit_generation_ = 0;
  std::uint32_t duplicate_acks_ = 0;
  std::uint64_t acks_received_ = 0;
  std::uint64_t acks_stale_ = 0;
  std::uint64_t segments_sent_ = 0;
  bool write_pending_ = false;
  WriteCallback pending_write_callback_;
  std::uint64_t pending_write_count_ = 0;

  // Receiver state.
  std::uint64_t recv_next_seq_ = 0; ///< next in-order byte offset expected
  PmrMap<std::uint64_t, PmrVector<std::uint8_t>> recv_out_of_order_;
  std::size_t recv_buffered_ = 0; ///< received but not yet read by the application
  std::uint32_t recv_since_ack_ = 0;
  std::optional<std::uint64_t> peer_fin_seq_{};
  dojio::SharedValue<bool> alive_;
};

class TunnelUdpFlow : public detail::UdpFlowState {
public:
  TunnelUdpFlow(dojio::RingEngine& ring, std::shared_ptr<TunnelSession> session, std::uint32_t id,
                dojio::Ipv6Endpoint local, dojio::Ipv6Endpoint remote, NodePublic peer,
                std::pmr::memory_resource* resource = default_resource());
  ~TunnelUdpFlow() override = default;

  dojio::OperationId recv_datagram(PmrVector<std::byte> buffer, ReadCallback callback) override;
  dojio::OperationId send_datagram(PmrVector<std::byte> bytes, WriteCallback callback) override;
  void close() override;
  [[nodiscard]] dojio::Ipv6Endpoint local_endpoint() const noexcept override { return local_; }
  [[nodiscard]] dojio::Ipv6Endpoint remote_endpoint() const noexcept override { return remote_; }
  [[nodiscard]] NodePublic peer_key() const noexcept override { return peer_; }

  void on_datagram(std::span<const std::uint8_t> bytes);
  void on_reset();

private:
  void satisfy_read();

  dojio::RingEngine& ring_;
  std::pmr::memory_resource* resource_;
  std::weak_ptr<TunnelSession> session_;
  std::uint32_t id_ = 0;
  dojio::Ipv6Endpoint local_{};
  dojio::Ipv6Endpoint remote_{};
  NodePublic peer_{};
  PmrDeque<PmrVector<std::uint8_t>> datagrams_;
  bool closed_ = false;
  bool read_pending_ = false;
  PmrVector<std::byte> pending_buffer_;
  ReadCallback pending_callback_;
};

class TunnelListener : public detail::ListenerState {
public:
  TunnelListener(dojio::RingEngine& ring, std::uint16_t port, std::pmr::memory_resource* resource = default_resource());
  ~TunnelListener() override = default;

  dojio::OperationId accept_tcp(TcpAcceptCallback callback) override;
  dojio::OperationId accept_udp(UdpAcceptCallback callback) override;
  [[nodiscard]] std::uint16_t port() const noexcept override { return port_; }
  void close() override;

  void deliver_tcp(dojio::SharedValue<detail::StreamState> stream);
  void deliver_udp(dojio::SharedValue<detail::UdpFlowState> flow);
  void set_close_handler(std::function<void()> handler) { on_close_ = std::move(handler); }

private:
  dojio::RingEngine& ring_;
  std::pmr::memory_resource* resource_;
  std::uint16_t port_ = 0;
  bool closed_ = false;
  TcpAcceptCallback tcp_callback_;
  UdpAcceptCallback udp_callback_;
  PmrDeque<dojio::SharedValue<detail::StreamState>> tcp_queue_;
  PmrDeque<dojio::SharedValue<detail::UdpFlowState>> udp_queue_;
  std::function<void()> on_close_;
};

/// A direct DERP server listening on 127.0.0.1:<port>.
class DerpServer : public std::enable_shared_from_this<DerpServer> {
public:
  using ConnectionHandler = std::function<void(std::shared_ptr<DerpConnection>)>;
  using ErrorHandler = std::function<void(TailpeerError)>;

  DerpServer(dojio::RingEngine& ring, NodePrivate key, PresharedKey psk,
             std::pmr::memory_resource* resource = default_resource());
  ~DerpServer();

  /// Binds the relay listener on `bind_address` (host byte order; 0 = all
  /// interfaces) and starts accepting on the ring. The local relay forwards
  /// SendPacket frames between connected clients by destination node key, so
  /// it behaves like a real DERP relay for loopback tests.
  Result<void> start(std::uint32_t bind_address, std::uint16_t port, ConnectionHandler handler, ErrorHandler on_error);
  void close();
  [[nodiscard]] std::uint16_t port() const noexcept { return port_; }
  /// Shared liveness flag captured by value (via SharedValue, never a
  /// std::shared_ptr) by the dojio completion callbacks (DOJIO_USAGE_GUIDELINE.md
  /// rule #2); cleared by close().
  [[nodiscard]] dojio::SharedValue<bool> alive_flag() const noexcept { return alive_; }

private:
  void accept_loop();
  void route(NodePublic source, NodePublic dest, PmrVector<std::uint8_t> packet);
  void remove(NodePublic client);

  dojio::RingEngine& ring_;
  std::pmr::memory_resource* resource_;
  NodePrivate key_;
  PresharedKey psk_;
  dojio::FileDescriptor fd_;
  std::uint16_t port_ = 0;
  bool closed_ = false;
  ConnectionHandler handler_;
  ErrorHandler on_error_;
  PmrMap<NodePublic, std::shared_ptr<DerpConnection>> clients_;
  dojio::SharedValue<bool> alive_;
};

/// A client-side direct DERP connection.
class DerpClient : public std::enable_shared_from_this<DerpClient> {
public:
  using ReadyHandler = std::function<void(std::shared_ptr<DerpConnection>)>;
  using ErrorHandler = std::function<void(TailpeerError)>;

  DerpClient(dojio::RingEngine& ring, NodePrivate key, NodePublic server_key, PresharedKey psk,
             std::pmr::memory_resource* resource = default_resource());
  ~DerpClient();

  void connect(dojio::Ipv4Endpoint endpoint, ReadyHandler on_ready, ErrorHandler on_error);
  void close();
  /// Shared liveness flag captured by value (via SharedValue, never a
  /// std::shared_ptr) by the dojio completion callbacks (DOJIO_USAGE_GUIDELINE.md
  /// rule #2); cleared by close().
  [[nodiscard]] dojio::SharedValue<bool> alive_flag() const noexcept { return alive_; }

private:
  dojio::RingEngine& ring_;
  std::pmr::memory_resource* resource_;
  NodePrivate key_;
  NodePublic server_key_;
  PresharedKey psk_;
  bool closed_ = false;
  std::shared_ptr<DerpConnection> connection_;
  dojio::SharedValue<bool> alive_;
};

} // namespace tailpeer::detail

namespace tailpeer::detail {

/// Number of currently active streams in a tunnel session (used by drain_tcp).
inline std::size_t active_stream_count(const TunnelSession& session) { return session.active_streams(); }

} // namespace tailpeer::detail
