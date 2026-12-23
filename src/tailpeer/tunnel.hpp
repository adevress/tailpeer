#pragma once

/// Direct-style reliable tunnel session multiplexing TCP streams and UDP flows
/// over an encrypted packet transport. No callbacks: every operation on
/// TcpStream/UdpFlow/Listener parks the calling fiber until it can complete.

#include <array>
#include <chrono>
#include <cstdint>
#include <memory_resource>
#include <optional>
#include <span>
#include <string>

#include <dojio/dojio_memory.hpp>
#include <dojio/fiber.hpp>
#include <dojio/socket.hpp>

#include <tailpeer/addr.hpp>
#include <tailpeer/detail/fiber_sync.hpp>
#include <tailpeer/error.hpp>
#include <tailpeer/key.hpp>
#include <tailpeer/netstack.hpp>
#include <tailpeer/pmr.hpp>
#include <tailpeer/stream.hpp>
#include <tailpeer/wireguard.hpp>

namespace tailpeer::detail {

inline constexpr std::uint64_t k_max_udp_datagram = k_max_udp_payload;
inline constexpr std::uint64_t k_tunnel_frame_overhead = 16U + 9U + 8U + 16U;
inline constexpr std::uint64_t k_max_tunnel_data = k_max_udp_datagram - k_tunnel_frame_overhead;
inline constexpr std::uint64_t k_max_tunnel_datagram = k_max_udp_datagram - (16U + 9U + 16U);

inline constexpr std::uint64_t k_stream_mss = k_max_tunnel_data;
inline constexpr std::uint64_t k_stream_recv_window = 256U * 1024U;
inline constexpr std::uint64_t k_stream_send_low_water = 64U * 1024U;
inline constexpr std::uint64_t k_stream_initial_cwnd = 10U * k_stream_mss;
inline constexpr std::uint64_t k_stream_ssthresh = 64U * 1024U;
inline constexpr std::uint64_t k_stream_max_cwnd = 1024U * 1024U;
inline constexpr auto k_stream_initial_rto = std::chrono::milliseconds{200};
inline constexpr auto k_stream_max_rto = std::chrono::seconds{5};
inline constexpr std::uint32_t k_stream_max_retransmits = 12;
inline constexpr std::uint64_t k_max_streams_per_session = 1024;
inline constexpr std::uint64_t k_max_flows_per_session = 1024;
inline constexpr std::uint64_t k_max_out_of_order_segments = 512;
inline constexpr std::uint64_t k_max_udp_flow_queue = 256;
inline constexpr std::uint64_t k_max_listener_backlog = 256;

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
  DataSeq = 10,
  Ack = 11,
  FinSeq = 12,
  SessionHello = 13,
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

/// Abstract packet sink: delivers one encrypted tunnel datagram. Implemented by
/// magicsock (direct UDP + DERP fallback) and by test links.
class PacketTransport {
public:
  virtual ~PacketTransport() = default;
  [[nodiscard]] virtual Result<void> send_packet(PmrVector<std::uint8_t> payload) = 0;
  virtual void close() {}
};

class TunnelSession;
class TunnelStream;
class TunnelUdpFlow;
class TunnelListener;

/// Reliable multiplexed tunnel session (single-owner, non-copyable) using
/// WireGuard Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s for per-session forward
/// secrecy and authenticated transport encryption.
class TunnelSession {
public:
  TunnelSession(PacketTransport& transport, NodePrivate local_key, NodePublic remote_key, PresharedKey psk,
                std::pmr::memory_resource* resource = default_resource());
  ~TunnelSession();

  TunnelSession(const TunnelSession&) = delete;
  TunnelSession& operator=(const TunnelSession&) = delete;

  void register_tcp_listener(std::uint16_t port, dojio::SharedValue<TunnelListener> listener);
  void unregister_tcp_listener(std::uint16_t port);
  void register_udp_listener(std::uint16_t port, dojio::SharedValue<TunnelListener> listener);
  void unregister_udp_listener(std::uint16_t port);
  void register_listener(std::uint16_t port, dojio::SharedValue<TunnelListener> listener) {
    register_tcp_listener(port, std::move(listener));
  }
  void unregister_listener(std::uint16_t port) { unregister_tcp_listener(port); }

  [[nodiscard]] Result<TcpStream> open_tcp(std::uint16_t port);
  [[nodiscard]] Result<TcpStream> open_tcp_forward(IpEndpoint endpoint);
  [[nodiscard]] Result<UdpFlow> open_udp(std::uint16_t port);
  [[nodiscard]] Result<UdpFlow> open_udp_forward(IpEndpoint endpoint);

  /// Starts a WireGuard Noise_IKpsk2 handshake (or initiates a rekey if a
  /// session is already established).
  void start_handshake();
  void rekey() { start_handshake(); }

  void handle_payload(PmrVector<std::uint8_t> payload);
  void send_frame(const TunnelFrame& frame);
  void close();

  /// Drives handshake / rekey / retransmission / FIN timers; called
  /// periodically by the owner's timer fiber (or explicitly by tests).
  void tick();

  [[nodiscard]] NodePublic local_key() const noexcept { return local_key_; }
  [[nodiscard]] NodePublic remote_key() const noexcept { return remote_key_; }
  [[nodiscard]] dojio::Ipv6Endpoint local_ula() const noexcept { return tc_addr_for_key(local_key_); }
  [[nodiscard]] dojio::Ipv6Endpoint remote_ula() const noexcept { return tc_addr_for_key(remote_key_); }
  [[nodiscard]] bool closed() const noexcept { return closed_; }
  /// True once a WireGuard Noise_IKpsk2 handshake has succeeded with the peer.
  [[nodiscard]] bool authenticated() const noexcept { return authenticated_; }
  [[nodiscard]] bool handshake_complete() const noexcept { return current_slot_.valid; }
  [[nodiscard]] std::uint64_t handshake_count() const noexcept { return handshake_count_; }
  [[nodiscard]] std::uint32_t local_receiver_index() const noexcept { return current_slot_.keys.local_index; }
  [[nodiscard]] std::uint64_t active_streams() const noexcept;
  [[nodiscard]] std::uint64_t active_flows() const noexcept;
  [[nodiscard]] std::uint64_t send_epoch() const noexcept { return send_epoch_; }
  [[nodiscard]] bool is_retired_epoch(std::uint64_t epoch) const noexcept;
  void retire_epoch(std::uint64_t epoch) noexcept;

private:
  friend class TunnelStream;
  friend class TunnelUdpFlow;
  friend class TunnelListener;

  struct SessionKeySlot {
    bool valid = false;
    WireGuardTransportKeys keys{};
    std::uint64_t send_counter = 0;
    std::uint64_t recv_highest_counter = 0;
    std::uint64_t recv_counter_bitmap = 0;
    bool recv_seen = false;
    std::chrono::steady_clock::time_point established_at{};

    void zeroize() noexcept;
  };

  struct PendingOpen {
    PendingOpen() = default;
    explicit PendingOpen(std::pmr::memory_resource* resource) : frame(resource) {}

    TunnelFrame frame;
    std::chrono::steady_clock::time_point sent_at{};
    std::uint32_t retries = 0;
  };

  void handle_wg_initiation(std::span<const std::uint8_t> packet);
  void handle_wg_response(std::span<const std::uint8_t> packet);
  void handle_wg_transport(std::span<const std::uint8_t> packet);
  void install_transport_keys(const WireGuardTransportKeys& keys);
  void flush_pending_tx();
  void send_encrypted_frame(std::span<const std::uint8_t> bytes);
  void send_data_seq(std::uint32_t id, std::uint64_t seq, std::span<const std::uint8_t> bytes);
  void send_ack(std::uint32_t id, std::uint64_t next_seq, std::uint32_t window);
  void send_fin_seq(std::uint32_t id, std::uint64_t final_seq);
  void send_reset(std::uint32_t id);
  void send_datagram(std::uint32_t id, std::span<const std::uint8_t> bytes);
  void send_close_udp(std::uint32_t id);
  void send_wire(PmrVector<std::uint8_t> bytes);
  void track_pending_open(const TunnelFrame& frame);
  void ack_pending_open(std::uint32_t id);
  std::uint32_t next_id();

  PacketTransport* transport_;
  std::pmr::memory_resource* resource_;
  NodePrivate local_private_;
  NodePublic local_key_;
  NodePublic remote_key_;
  PresharedKey psk_;
  bool closed_ = false;
  std::uint32_t next_id_ = 1;
  std::uint64_t send_epoch_ = 1;
  std::uint32_t id_direction_bit_ = 0;
  std::array<std::uint64_t, 64> retired_epochs_{};
  std::uint32_t retired_epoch_count_ = 0;
  std::uint32_t retired_epoch_next_ = 0;
  std::uint64_t recv_epoch_ = 0;
  bool recv_epoch_valid_ = false;
  bool authenticated_ = false;
  bool session_hello_sent_ = false;
  std::uint64_t handshake_count_ = 0;
  SessionKeySlot current_slot_{};
  SessionKeySlot prev_slot_{};
  std::optional<WireGuardHandshake> pending_initiation_{};
  std::optional<WireGuardHandshake> prev_pending_initiation_{};
  std::chrono::steady_clock::time_point initiation_sent_at_{};
  std::uint32_t initiation_retries_ = 0;
  std::array<std::uint8_t, 12> last_peer_timestamp_{};
  bool has_last_peer_timestamp_ = false;
  PmrDeque<PmrVector<std::uint8_t>> pending_tx_;
  PmrMap<std::uint32_t, dojio::SharedValue<TunnelStream>> streams_;
  PmrMap<std::uint32_t, dojio::SharedValue<TunnelUdpFlow>> flows_;
  PmrMap<std::uint32_t, PendingOpen> pending_opens_;
  PmrMap<std::uint16_t, dojio::SharedValue<TunnelListener>> tcp_listeners_;
  PmrMap<std::uint16_t, dojio::SharedValue<TunnelListener>> udp_listeners_;
};

/// Incoming/outgoing TCP stream implementation (reliable ordered byte stream).
class TunnelStream : public StreamState {
public:
  TunnelStream(TunnelSession* session, std::uint32_t id, dojio::Ipv6Endpoint local, dojio::Ipv6Endpoint remote,
               NodePublic peer, std::pmr::memory_resource* resource = default_resource());
  ~TunnelStream() override = default;

  [[nodiscard]] Result<std::uint64_t> read(std::span<std::byte> buffer) override;
  [[nodiscard]] Result<void> write(std::span<const std::byte> bytes) override;
  [[nodiscard]] Result<void> close_write() override;
  void close() override;
  [[nodiscard]] dojio::Ipv6Endpoint local_endpoint() const noexcept override { return local_; }
  [[nodiscard]] dojio::Ipv6Endpoint remote_endpoint() const noexcept override { return remote_; }
  [[nodiscard]] NodePublic peer_key() const noexcept override { return peer_; }

  void on_data_seq(std::uint64_t seq, std::span<const std::uint8_t> bytes);
  void on_ack(std::uint64_t next_seq, std::uint32_t window);
  void on_fin_seq(std::uint64_t final_seq);
  void on_reset();
  void detach_session();
  void on_tick(std::chrono::steady_clock::time_point now);
  [[nodiscard]] std::uint32_t id() const noexcept { return id_; }
  [[nodiscard]] bool is_closed() const noexcept { return closed_; }

private:
  struct SendSegment {
    SendSegment() = default;
    SendSegment(std::uint64_t sequence, std::uint64_t size, std::pmr::memory_resource* resource)
        : seq(sequence), bytes(static_cast<std::size_t>(size), resource) {}

    std::uint64_t seq = 0;
    PmrVector<std::uint8_t> bytes;
    bool in_flight = false;
    std::uint32_t retransmits = 0;
    std::chrono::steady_clock::time_point sent_at{};
  };

  void enqueue(std::span<const std::uint8_t> bytes);
  void pump();
  void transmit_ack();
  void deliver_in_order();
  void fail_waiters(ErrorOpcode opcode, std::string_view message);
  [[nodiscard]] std::uint64_t buffered_bytes() const noexcept;
  [[nodiscard]] std::uint32_t receive_window() const noexcept;

  std::pmr::memory_resource* resource_;
  TunnelSession* session_ = nullptr;
  std::uint32_t id_ = 0;
  dojio::Ipv6Endpoint local_{};
  dojio::Ipv6Endpoint remote_{};
  NodePublic peer_{};
  PmrDeque<PmrVector<std::uint8_t>> read_queue_;
  bool eof_ = false;
  bool closed_ = false;
  ErrorOpcode error_opcode_ = ErrorOpcode::Closed;
  std::string error_message_{};
  FiberEvent read_event_{};
  FiberEvent write_event_{};

  std::uint64_t send_next_seq_ = 0;
  std::uint64_t send_acked_seq_ = 0;
  std::uint64_t peer_window_ = k_stream_recv_window;
  std::uint64_t cwnd_ = k_stream_initial_cwnd;
  std::uint64_t ssthresh_ = k_stream_ssthresh;
  std::chrono::nanoseconds rto_ = k_stream_initial_rto;
  PmrDeque<SendSegment> send_segments_;
  bool pumping_ = false;
  bool fin_queued_ = false;
  bool fin_in_flight_ = false;
  bool fin_acked_ = false;
  std::uint64_t fin_seq_ = 0;
  std::uint32_t fin_retransmits_ = 0;
  std::chrono::steady_clock::time_point fin_sent_at_{};
  std::uint32_t duplicate_acks_ = 0;
  std::optional<std::uint64_t> fast_recovery_seq_{};

  std::uint64_t recv_next_seq_ = 0;
  PmrMap<std::uint64_t, PmrVector<std::uint8_t>> recv_out_of_order_;
  std::uint64_t recv_buffered_ = 0;
  std::uint32_t recv_since_ack_ = 0;
  std::optional<std::uint64_t> peer_fin_seq_{};
};

/// Userspace UDP flow over the tunnel.
class TunnelUdpFlow : public UdpFlowState {
public:
  TunnelUdpFlow(TunnelSession* session, std::uint32_t id, dojio::Ipv6Endpoint local, dojio::Ipv6Endpoint remote,
                NodePublic peer, std::pmr::memory_resource* resource = default_resource());
  ~TunnelUdpFlow() override = default;

  [[nodiscard]] Result<std::uint64_t> receive(std::span<std::byte> buffer) override;
  [[nodiscard]] Result<void> send(std::span<const std::byte> bytes) override;
  void close() override;
  [[nodiscard]] dojio::Ipv6Endpoint local_endpoint() const noexcept override { return local_; }
  [[nodiscard]] dojio::Ipv6Endpoint remote_endpoint() const noexcept override { return remote_; }
  [[nodiscard]] NodePublic peer_key() const noexcept override { return peer_; }

  void on_datagram(std::span<const std::uint8_t> bytes);
  void on_reset();
  void detach_session();

private:
  std::pmr::memory_resource* resource_;
  TunnelSession* session_ = nullptr;
  std::uint32_t id_ = 0;
  dojio::Ipv6Endpoint local_{};
  dojio::Ipv6Endpoint remote_{};
  NodePublic peer_{};
  PmrDeque<PmrVector<std::uint8_t>> datagrams_;
  bool closed_ = false;
  FiberEvent event_{};
};

/// Tunnel listener queueing accepted streams/flows.
class TunnelListener : public ListenerState {
public:
  explicit TunnelListener(std::uint16_t port, std::pmr::memory_resource* resource = default_resource())
      : port_(port), tcp_queue_(resource, k_max_listener_backlog), udp_queue_(resource, k_max_listener_backlog) {}
  ~TunnelListener() override = default;

  [[nodiscard]] Result<TcpStream> accept_tcp() override { return tcp_queue_.pop(); }
  [[nodiscard]] Result<UdpFlow> accept_udp() override { return udp_queue_.pop(); }
  [[nodiscard]] std::uint16_t port() const noexcept override { return port_; }
  void close() override {
    closed_ = true;
    tcp_queue_.close();
    udp_queue_.close();
  }

  [[nodiscard]] bool deliver_tcp(TcpStream stream) { return tcp_queue_.push(std::move(stream)); }
  [[nodiscard]] bool deliver_udp(UdpFlow flow) { return udp_queue_.push(std::move(flow)); }
  [[nodiscard]] bool closed() const noexcept { return closed_; }

private:
  std::uint16_t port_ = 0;
  bool closed_ = false;
  FiberChannel<TcpStream> tcp_queue_;
  FiberChannel<UdpFlow> udp_queue_;
};

} // namespace tailpeer::detail
