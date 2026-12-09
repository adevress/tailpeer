#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <memory_resource>
#include <optional>
#include <string_view>
#include <vector>

#include <dojio/dojio_memory.hpp>
#include <dojio/fd.hpp>
#include <dojio/operation_id.hpp>
#include <dojio/ring_engine.hpp>
#include <dojio/socket.hpp>

#include <tailpeer/addr.hpp>
#include <tailpeer/disco.hpp>
#include <tailpeer/error.hpp>
#include <tailpeer/key.hpp>
#include <tailpeer/pmr.hpp>
#include <tailpeer/stun.hpp>

namespace tailpeer {

/// Size of the UDP datagram buffers magicsock receives into (and recycles).
inline constexpr std::uint64_t k_magicsock_udp_buffer_size = 2048;

/// WireGuard persistent-keepalive cadence used for direct-path heartbeats.
inline constexpr auto k_default_heartbeat_interval = std::chrono::seconds{25};
/// A direct path is demoted after this much silence (no Disco Pong).
inline constexpr auto k_default_heartbeat_timeout = std::chrono::seconds{75};
/// Delay between Disco Ping probe rounds while a path is being punched.
inline constexpr auto k_default_probe_interval = std::chrono::milliseconds{250};
/// A single probe expires after this long without a matching Pong.
inline constexpr auto k_default_probe_timeout = std::chrono::seconds{5};
/// Number of probe rounds sent per CallMeMaybe before giving up (until re-advertised).
inline constexpr std::uint32_t k_default_probe_rounds = 8;
/// STUN netcheck cadence while no reflexive address is known.
inline constexpr auto k_default_stun_interval = std::chrono::seconds{5};
/// A single STUN binding request expires after this long.
inline constexpr auto k_default_stun_timeout = std::chrono::seconds{5};
/// Upper bound on candidate endpoints probed per peer.
inline constexpr std::size_t k_max_probe_candidates = 16;
/// Upper bound on recycled outbound packet buffers kept by magicsock.
inline constexpr std::size_t k_max_send_buffers = 16;

/// Per-peer path state machine (instructions/udp-hole-punching.md §1.1).
enum class PeerPathState : std::uint8_t {
  NoPath = 0,       ///< no direct path known; traffic goes via DERP
  Probing = 1,      ///< CallMeMaybe received; Disco Pings in flight
  DirectActive = 2, ///< direct UDP path established and fresh (recent Pong)
  Degraded = 3,     ///< direct path silent beyond the heartbeat timeout
};

/// Short name of a path state ("NoPath", "Probing", "DirectActive", "Degraded").
[[nodiscard]] std::string_view to_string(PeerPathState state) noexcept;

struct MagicsockOptions {
  /// STUN servers (RFC 5389 binding) used to discover reflexive endpoints.
  std::vector<IpEndpoint> stun_servers;
  std::chrono::nanoseconds heartbeat_interval = k_default_heartbeat_interval;
  std::chrono::nanoseconds heartbeat_timeout = k_default_heartbeat_timeout;
  std::chrono::nanoseconds probe_interval = k_default_probe_interval;
  std::chrono::nanoseconds probe_timeout = k_default_probe_timeout;
  std::uint32_t probe_rounds = k_default_probe_rounds;
  std::chrono::nanoseconds stun_interval = k_default_stun_interval;
  std::chrono::nanoseconds stun_timeout = k_default_stun_timeout;
  /// Test hook: never relay data packets via DERP; they are sent direct only
  /// (and dropped while no direct path is active). Control (CallMeMaybe,
  /// meow) still uses DERP.
  bool disable_derp_fallback = false;
};

/// Counters describing magicsock activity; used by tests and diagnostics.
struct MagicsockStats {
  std::uint64_t udp_packets_sent = 0;
  std::uint64_t udp_packets_received = 0;
  std::uint64_t direct_sends = 0;          ///< data packets sent over the direct UDP path
  std::uint64_t derp_fallback_sends = 0;   ///< data packets relayed via DERP
  std::uint64_t derp_fallback_dropped = 0; ///< data packets dropped (disable_derp_fallback)
  std::uint64_t disco_pings_sent = 0;
  std::uint64_t disco_pings_received = 0;
  std::uint64_t disco_pongs_sent = 0;
  std::uint64_t disco_pongs_received = 0;
  std::uint64_t call_me_maybe_sent = 0;
  std::uint64_t call_me_maybe_received = 0;
  std::uint64_t stun_requests_sent = 0;
  std::uint64_t stun_responses = 0;
  std::uint64_t data_packets_received = 0; ///< non-disco UDP datagrams delivered to the handler
  std::uint64_t udp_recv_errors = 0;
  std::uint64_t udp_send_errors = 0; ///< direct-path sends rejected by the kernel (e.g. message too large)
};

class Magicsock;
/// Shared handle to a magicsock instance. It is a dojio::SharedValue (never a
/// std::shared_ptr, per misc/DOJIO_USAGE_GUIDELINE.md rule #2): the io_uring
/// completion callbacks capture a copy of it by value, so a magicsock with
/// operations in flight stays alive until they complete and no callback ever
/// dereferences a dangling `this`.
using MagicsockPtr = dojio::SharedValue<Magicsock>;

/// Magicsock: the path selector. One unconnected UDP socket per address family
/// carries STUN, Disco (TS💬) and data packets; DERP remains the control channel
/// and the fallback relay. UDP hole punching is always the primary data path:
/// once a direct Disco Ping/Pong exchange succeeds, data flows over direct UDP.
///
/// Everything runs on the bound dojio::RingEngine: no blocking calls, all timers
/// are dojio::Timer submissions, and packet buffers move by value through the
/// operations (received buffers are recycled into the next recv_from, sent
/// buffers into a small free list), so the steady-state hot path does no heap
/// allocation.
class Magicsock {
public:
  /// Delivers a data packet received on the direct UDP path (or via DERP fallback).
  using PacketHandler = std::function<void(NodePublic peer, PmrVector<std::uint8_t> payload)>;
  /// Sends a packet via the DERP control channel (fallback relay / CallMeMaybe).
  using DerpSendHandler = std::function<void(NodePublic peer, PmrVector<std::uint8_t> payload)>;

  Magicsock(dojio::RingEngine& ring, NodePrivate node_key, MagicsockOptions options,
            std::pmr::memory_resource* resource = default_resource());

  /// Creates the shared handle.
  [[nodiscard]] static MagicsockPtr create(dojio::RingEngine& ring, const NodePrivate& node_key,
                                           const MagicsockOptions& options = MagicsockOptions{},
                                           std::pmr::memory_resource* resource = default_resource()) {
    auto self = MagicsockPtr::make(resource, ring, node_key, options, resource);
    // Hold a self-reference so the completion callbacks can capture a strong
    // handle by value (see self_); close() drops it to break the cycle.
    self->self_ = self;
    return self;
  }

  Magicsock(const Magicsock&) = delete;
  Magicsock& operator=(const Magicsock&) = delete;

  /// Binds the UDP sockets, starts the permanent RecvFrom loops, discovers local
  /// endpoints and starts the STUN netcheck. Local socket setup uses synchronous
  /// syscalls once at startup; all packet I/O afterwards is async on the ring.
  void start();
  void close();
  ~Magicsock();
  [[nodiscard]] bool closed() const noexcept { return closed_; }

  void set_packet_handler(PacketHandler handler) { on_packet_ = std::move(handler); }
  void set_derp_send_handler(DerpSendHandler handler) { derp_send_ = std::move(handler); }

  /// Registers a peer (learned from a MeowPing or from the connection info).
  void add_peer(NodePublic node, DiscoPublic disco);
  void remove_peer(const NodePublic& node);
  [[nodiscard]] bool has_peer(const NodePublic& node) const;

  /// Sends a Disco CallMeMaybe with the current endpoint set, always over DERP.
  void send_call_me_maybe(const NodePublic& peer);
  /// Re-advertises endpoints to every known peer (called when endpoints change).
  void advertise_endpoints();
  /// Handles a Disco packet that arrived as a DERP payload.
  void handle_derp_packet(const NodePublic& peer, PmrVector<std::uint8_t> payload);
  /// Sends a data packet following the path-selection rule: direct UDP when the
  /// path is DirectActive and fresh, DERP otherwise (unless fallback disabled).
  void send_packet(const NodePublic& peer, PmrVector<std::uint8_t> payload);
  /// Sends a control/handshake packet. Unlike data, it may always use DERP even
  /// when the data-plane fallback is disabled: the handshake is what bootstraps
  /// the direct path (H-04).
  void send_control(const NodePublic& peer, PmrVector<std::uint8_t> payload);

  /// Current advertised endpoints (local interface + STUN reflexive), IPv4
  /// addresses as IPv4-mapped IPv6, each with the bound UDP port.
  [[nodiscard]] PmrVector<dojio::Ipv6Endpoint> endpoints() const;
  [[nodiscard]] PeerPathState peer_state(const NodePublic& peer) const;
  [[nodiscard]] bool has_direct_path(const NodePublic& peer) const;
  [[nodiscard]] std::optional<IpEndpoint> active_endpoint(const NodePublic& peer) const;
  [[nodiscard]] const MagicsockStats& stats() const noexcept { return stats_; }
  [[nodiscard]] std::optional<std::uint16_t> udp4_port() const noexcept;
  [[nodiscard]] std::optional<std::uint16_t> udp6_port() const noexcept;

  [[nodiscard]] dojio::RingEngine& ring() noexcept { return ring_; }
  [[nodiscard]] NodePublic node_public() const noexcept { return node_key_.public_key(); }
  [[nodiscard]] DiscoPublic disco_public() const noexcept { return disco_private_.public_key(); }
  [[nodiscard]] const DiscoPrivate& disco_private() const noexcept { return disco_private_; }

private:
  struct PeerState {
    PeerState() = default;
    explicit PeerState(std::pmr::memory_resource* resource) : candidates(resource) {}

    NodePublic node{};
    DiscoPublic disco{};
    PeerPathState state = PeerPathState::NoPath;
    PmrVector<dojio::Ipv6Endpoint> candidates;
    std::optional<IpEndpoint> active{};
    std::chrono::steady_clock::time_point last_pong{};
    std::chrono::steady_clock::time_point demoted_at{};
    std::uint32_t probe_rounds_left = 0;
    dojio::OperationId probe_timer{};
    dojio::OperationId heartbeat_timer{};
    /// A CallMeMaybe has already been answered once for this peer, so the
    /// endpoint exchange cannot loop (H-04/H-05).
    bool call_me_maybe_replied = false;
  };

  struct ProbeEntry {
    NodePublic peer{};
    dojio::Ipv6Endpoint target{};
    dojio::OperationId timer{};
  };

  struct StunProbe {
    IpEndpoint server{};
    dojio::OperationId timer{};
  };

  // UDP sockets and receive loops.
  void recv_loop_v4();
  void recv_loop_v6();
  void dispatch_udp(std::span<const std::uint8_t> packet, IpEndpoint source);
  void handle_disco_udp(std::span<const std::uint8_t> packet, IpEndpoint source);
  void handle_stun_packet(std::span<const std::uint8_t> packet);
  void handle_data_udp(std::span<const std::uint8_t> packet, IpEndpoint source);

  // Disco.
  void handle_disco_message(const NodePublic& peer, std::span<const std::uint8_t> plaintext,
                            std::optional<IpEndpoint> udp_source);
  void on_disco_ping(const NodePublic& peer, const DiscoPing& ping, std::optional<IpEndpoint> udp_source);
  void on_disco_pong(const NodePublic& peer, const DiscoPong& pong, std::optional<IpEndpoint> udp_source);
  void on_disco_call_me_maybe(const NodePublic& peer, const DiscoCallMeMaybe& message);
  void send_ping(PeerState& state, dojio::Ipv6Endpoint target);
  void start_probing(const NodePublic& peer);
  void probe_round(const NodePublic& peer);
  void promote(PeerState& state, IpEndpoint observed);
  void heartbeat_tick(const NodePublic& peer);

  // Sending.
  void send_udp(PmrVector<std::uint8_t> packet, IpEndpoint target);
  PmrVector<std::uint8_t> acquire_send_buffer();
  void release_send_buffer(PmrVector<std::uint8_t> buffer);

  // Endpoint gathering and STUN.
  void discover_local_endpoints();
  void add_endpoint(dojio::Ipv6Endpoint endpoint);
  void add_reflexive_endpoint(dojio::Ipv6Endpoint endpoint);
  void notify_endpoints_changed();
  void stun_round();

  [[nodiscard]] bool fresh(const PeerState& state) const noexcept;
  [[nodiscard]] PeerState* find_peer(const NodePublic& peer);
  [[nodiscard]] const PeerState* find_peer(const NodePublic& peer) const;
  [[nodiscard]] dojio::FileDescriptor socket_for(const IpEndpoint& target) const;
  /// True when we hold a UDP socket for the endpoint's address family.
  [[nodiscard]] bool can_reach(const IpEndpoint& target) const noexcept;
  /// Records `endpoint` as a live endpoint of `node`, bounded by
  /// k_max_endpoint_index so a replayed Disco packet with a spoofed source
  /// cannot grow the index without limit (H-05).
  void index_endpoint(dojio::Ipv6Endpoint endpoint, const NodePublic& node);

  dojio::RingEngine& ring_;
  std::pmr::memory_resource* resource_;
  NodePrivate node_key_;
  DiscoPrivate disco_private_;
  MagicsockOptions options_;
  PmrVector<IpEndpoint> stun_servers_;

  dojio::FileDescriptor fd4_;
  dojio::FileDescriptor fd6_;
  std::optional<std::uint16_t> port4_;
  std::optional<std::uint16_t> port6_;
  PmrVector<std::uint8_t> recv_buf4_;
  PmrVector<std::uint8_t> recv_buf6_;

  PmrMap<NodePublic, PeerState> peers_;
  PmrMap<KeyBytes, NodePublic> disco_index_;
  PmrMap<dojio::Ipv6Endpoint, NodePublic> endpoint_index_;
  PmrMap<DiscoTxId, ProbeEntry> outstanding_;
  /// Recently seen Disco Ping transaction ids, to drop exact replays (H-05).
  PmrDeque<DiscoTxId> recent_ping_ids_;
  PmrMap<StunTxId, StunProbe> stun_pending_;
  PmrVector<dojio::Ipv6Endpoint> endpoints_;
  PmrVector<dojio::Ipv6Endpoint> advertised_;
  PmrDeque<PmrVector<std::uint8_t>> send_free_;

  PacketHandler on_packet_;
  DerpSendHandler derp_send_;
  MagicsockStats stats_;
  dojio::OperationId stun_timer_{};
  dojio::OperationId recv_op4_{};
  dojio::OperationId recv_op6_{};
  bool reflexive_known_ = false;
  /// Consecutive STUN rounds with zero responses (UDP blocked) and the response
  /// count of the current round, used for exponential back-off.
  std::uint32_t stun_failure_streak_ = 0;
  std::uint32_t stun_round_responses_ = 0;
  bool started_ = false;
  bool closed_ = false;
  /// Strong self-handle captured by value in every dojio completion callback
  /// (misc/DOJIO_USAGE_GUIDELINE.md rules #1/#2): the callback keeps this
  /// magicsock alive for its whole execution, so it never reads a freed
  /// `this`. Cleared by close() (and therefore by the destructor) to break the
  /// self-reference cycle.
  dojio::SharedValue<Magicsock> self_;
};

/// True when the IPv6 endpoint is an IPv4-mapped address (::ffff:a.b.c.d).
[[nodiscard]] bool is_v4_mapped(dojio::Ipv6Endpoint endpoint) noexcept;
/// Converts an Ipv6Endpoint to an IpEndpoint, unmapping IPv4-mapped addresses.
[[nodiscard]] IpEndpoint to_ip_endpoint(dojio::Ipv6Endpoint endpoint) noexcept;
/// Converts an IpEndpoint to an Ipv6Endpoint, mapping IPv4 to ::ffff:a.b.c.d.
[[nodiscard]] dojio::Ipv6Endpoint to_v6(const IpEndpoint& endpoint) noexcept;

} // namespace tailpeer
