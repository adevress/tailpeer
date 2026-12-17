#pragma once

/// Direct-style Magicsock: UDP path discovery, STUN netcheck and Disco hole
/// punching. All loops are fibers forked into a caller-provided Switch.

#include <chrono>
#include <cstdint>
#include <memory_resource>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

#include <dojio/dojio_memory.hpp>
#include <dojio/fd.hpp>
#include <dojio/fiber.hpp>
#include <dojio/socket.hpp>

#include <tailpeer/detail/fiber_sync.hpp>

#include <tailpeer/addr.hpp>
#include <tailpeer/disco.hpp>
#include <tailpeer/error.hpp>
#include <tailpeer/key.hpp>
#include <tailpeer/pmr.hpp>
#include <tailpeer/stun.hpp>

namespace tailpeer {

inline constexpr std::uint64_t k_magicsock_udp_buffer_size = 2048;
inline constexpr auto k_default_heartbeat_interval = std::chrono::seconds{25};
inline constexpr auto k_default_heartbeat_timeout = std::chrono::seconds{75};
inline constexpr auto k_default_probe_interval = std::chrono::milliseconds{250};
inline constexpr auto k_default_probe_timeout = std::chrono::seconds{5};
inline constexpr std::uint32_t k_default_probe_rounds = 8;
inline constexpr auto k_default_stun_interval = std::chrono::seconds{5};
inline constexpr auto k_default_stun_timeout = std::chrono::seconds{5};
inline constexpr std::size_t k_max_probe_candidates = 16;
inline constexpr std::size_t k_max_send_buffers = 16;

enum class PeerPathState : std::uint8_t {
  NoPath = 0,
  Probing = 1,
  DirectActive = 2,
  Degraded = 3,
};

[[nodiscard]] std::string_view to_string(PeerPathState state) noexcept;

struct MagicsockOptions {
  std::vector<IpEndpoint> stun_servers;
  std::chrono::nanoseconds heartbeat_interval = k_default_heartbeat_interval;
  std::chrono::nanoseconds heartbeat_timeout = k_default_heartbeat_timeout;
  std::chrono::nanoseconds probe_interval = k_default_probe_interval;
  std::chrono::nanoseconds probe_timeout = k_default_probe_timeout;
  std::uint32_t probe_rounds = k_default_probe_rounds;
  std::chrono::nanoseconds stun_interval = k_default_stun_interval;
  std::chrono::nanoseconds stun_timeout = k_default_stun_timeout;
  bool disable_derp_fallback = false;
  /// Test hook: route every datagram through a userspace NAT gateway that
  /// translates the source to a public endpoint. When set, only STUN-reflexive
  /// endpoints are advertised (local interface endpoints are hidden).
  std::optional<IpEndpoint> udp_nat_gateway{};
};

struct MagicsockStats {
  std::uint64_t udp_packets_sent = 0;
  std::uint64_t udp_packets_received = 0;
  std::uint64_t direct_sends = 0;
  std::uint64_t derp_fallback_sends = 0;
  std::uint64_t derp_fallback_dropped = 0;
  std::uint64_t disco_pings_sent = 0;
  std::uint64_t disco_pings_received = 0;
  std::uint64_t disco_pongs_sent = 0;
  std::uint64_t disco_pongs_received = 0;
  std::uint64_t call_me_maybe_sent = 0;
  std::uint64_t call_me_maybe_received = 0;
  std::uint64_t stun_requests_sent = 0;
  std::uint64_t stun_responses = 0;
  std::uint64_t data_packets_received = 0;
  std::uint64_t udp_recv_errors = 0;
  std::uint64_t udp_send_errors = 0;
};

/// Packet received on the direct UDP path (or via DERP fallback).
struct MagicsockPacket {
  NodePublic peer{};
  PmrVector<std::uint8_t> payload{};
};

/// Packet Magicsock wants sent through the DERP control channel (CallMeMaybe,
/// Disco over DERP, or fallback data). Consumed by the owner's relay fiber.
struct MagicsockDerpOutbound {
  NodePublic peer{};
  PmrVector<std::uint8_t> payload{};
};

class Magicsock;
using MagicsockPtr = dojio::SharedValue<Magicsock>;

/// Magicsock path selector. All public methods are direct-style and must be
/// called from inside an effio fiber on the owning scheduler.
class Magicsock {
public:
  Magicsock(NodePrivate node_key, MagicsockOptions options = {},
            std::pmr::memory_resource* resource = default_resource());

  [[nodiscard]] static MagicsockPtr create(const NodePrivate& node_key, const MagicsockOptions& options = {},
                                           std::pmr::memory_resource* resource = default_resource()) {
    return dojio::SharedValue<Magicsock>::make_with_allocator(resource, node_key, options, resource);
  }

  Magicsock(const Magicsock&) = delete;
  Magicsock& operator=(const Magicsock&) = delete;

  /// Closes the sockets and the packet channels. The forked loops must already be
  /// gone: cancel the owning Switch (or call close()) and let it drain before the
  /// last MagicsockPtr is dropped, as they reference this object.
  ~Magicsock();

  /// Creates the UDP sockets, discovers local endpoints and starts STUN; forks
  /// the receive and timer loops into sw. Must be called inside a fiber.
  [[nodiscard]] Result<void> start(dojio::effio::Switch& sw);

  /// Signals shutdown. The owning Switch cancellation wakes pending recv fibers.
  void close();

  [[nodiscard]] bool closed() const noexcept { return closed_; }

  void add_peer(NodePublic node, DiscoPublic disco);
  void remove_peer(const NodePublic& node);
  [[nodiscard]] bool has_peer(const NodePublic& node) const;

  /// Queues a Disco CallMeMaybe for peer through the DERP outbox.
  void send_call_me_maybe(const NodePublic& peer);
  /// Re-advertises endpoints to every known peer through the DERP outbox.
  void advertise_endpoints();
  /// Handles a Disco packet that arrived as a DERP payload; may send UDP Pong
  /// or queue a DERP CallMeMaybe.
  void handle_derp_packet(const NodePublic& peer, PmrVector<std::uint8_t> payload);
  /// Sends a data packet: direct UDP when the path is DirectActive and fresh,
  /// otherwise queues it through the DERP outbox (or drops when fallback is off).
  void send_packet(const NodePublic& peer, PmrVector<std::uint8_t> payload);

  /// Blocks the calling fiber until an inbound data packet is available.
  [[nodiscard]] Result<MagicsockPacket> recv_data();
  /// Blocks until an outbound DERP control/fallback packet is queued.
  [[nodiscard]] Result<MagicsockDerpOutbound> recv_derp_outbound();

  [[nodiscard]] PmrVector<dojio::Ipv6Endpoint> endpoints() const;
  [[nodiscard]] PeerPathState peer_state(const NodePublic& peer) const;
  [[nodiscard]] bool has_direct_path(const NodePublic& peer) const;
  [[nodiscard]] std::optional<IpEndpoint> active_endpoint(const NodePublic& peer) const;
  [[nodiscard]] const MagicsockStats& stats() const noexcept { return stats_; }
  [[nodiscard]] std::optional<std::uint16_t> udp4_port() const noexcept;
  [[nodiscard]] std::optional<std::uint16_t> udp6_port() const noexcept;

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
    std::chrono::steady_clock::time_point next_probe{};
    std::chrono::steady_clock::time_point next_heartbeat{};
    std::uint32_t probe_rounds_left = 0;
  };

  struct ProbeEntry {
    NodePublic peer{};
    std::chrono::steady_clock::time_point started{};
  };

  struct StunProbe {
    IpEndpoint server{};
    std::chrono::steady_clock::time_point started{};
  };

  void recv_loop(dojio::FileDescriptor fd);
  void timer_loop();
  void run_due_work(std::chrono::steady_clock::time_point now);
  [[nodiscard]] bool wait_for_work(std::chrono::nanoseconds wait);
  void wake_timer() noexcept { timer_event_.notify(); }
  void dispatch_udp(std::span<const std::uint8_t> packet, const IpEndpoint& source);
  void handle_disco_udp(std::span<const std::uint8_t> packet, const IpEndpoint& source);
  void handle_stun_packet(std::span<const std::uint8_t> packet);
  void handle_data_udp(std::span<const std::uint8_t> packet, const IpEndpoint& source);
  void handle_disco_message(NodePublic peer, std::span<const std::uint8_t> plaintext,
                            std::optional<IpEndpoint> udp_source);
  void on_disco_ping(const NodePublic& peer, const DiscoPing& ping, const std::optional<IpEndpoint>& udp_source);
  void on_disco_pong(const NodePublic& peer, const DiscoPong& pong, const std::optional<IpEndpoint>& udp_source);
  void on_disco_call_me_maybe(const NodePublic& peer, const DiscoCallMeMaybe& message);
  void send_ping(const NodePublic& peer, dojio::Ipv6Endpoint target);
  void start_probing(const NodePublic& peer);
  void probe_round(const NodePublic& peer, std::chrono::steady_clock::time_point now);
  void promote(PeerState& state, IpEndpoint observed);
  void heartbeat_tick(const NodePublic& peer, std::chrono::steady_clock::time_point now);
  void add_endpoint_mapping(const NodePublic& peer, dojio::Ipv6Endpoint endpoint);
  void expire_probes(std::chrono::steady_clock::time_point now);
  void expire_stun_probes(std::chrono::steady_clock::time_point now);
  [[nodiscard]] std::chrono::steady_clock::time_point next_wakeup() const noexcept;
  void send_udp(PmrVector<std::uint8_t> packet, IpEndpoint target);
  [[nodiscard]] PmrVector<std::uint8_t> acquire_send_buffer();
  void release_send_buffer(PmrVector<std::uint8_t> buffer);
  void discover_local_endpoints();
  void add_endpoint(dojio::Ipv6Endpoint endpoint);
  void add_reflexive_endpoint(dojio::Ipv6Endpoint endpoint);
  void notify_endpoints_changed();
  void stun_round(std::chrono::steady_clock::time_point now);
  [[nodiscard]] bool fresh(const PeerState& state) const noexcept;
  [[nodiscard]] PeerState* find_peer(const NodePublic& peer);
  [[nodiscard]] const PeerState* find_peer(const NodePublic& peer) const;
  [[nodiscard]] dojio::FileDescriptor socket_for(const IpEndpoint& target) const;
  [[nodiscard]] bool can_reach(const IpEndpoint& target) const noexcept;

  std::pmr::memory_resource* resource_;
  NodePrivate node_key_;
  DiscoPrivate disco_private_;
  MagicsockOptions options_;
  PmrVector<IpEndpoint> stun_servers_;

  dojio::FileDescriptor fd4_;
  dojio::FileDescriptor fd6_;
  std::optional<std::uint16_t> port4_;
  std::optional<std::uint16_t> port6_;

  PmrMap<NodePublic, PeerState> peers_;
  PmrMap<KeyBytes, NodePublic> disco_index_;
  PmrMap<dojio::Ipv6Endpoint, NodePublic> endpoint_index_;
  PmrMap<DiscoTxId, ProbeEntry> outstanding_;
  PmrMap<StunTxId, StunProbe> stun_pending_;
  PmrVector<dojio::Ipv6Endpoint> endpoints_;
  PmrVector<dojio::Ipv6Endpoint> advertised_;
  PmrVector<PmrVector<std::uint8_t>> send_free_;

  detail::FiberChannel<MagicsockPacket> data_inbox_;
  detail::FiberChannel<MagicsockDerpOutbound> derp_outbox_;
  /// Wakes the timer fiber when a path/peer change moves a deadline.
  detail::FiberEvent timer_event_{};
  MagicsockStats stats_;
  std::chrono::steady_clock::time_point next_stun_{};
  bool reflexive_known_ = false;
  std::uint32_t stun_failure_streak_ = 0;
  std::uint32_t stun_round_responses_ = 0;
  bool started_ = false;
  bool closed_ = false;
};

[[nodiscard]] bool is_v4_mapped(dojio::Ipv6Endpoint endpoint) noexcept;
[[nodiscard]] IpEndpoint to_ip_endpoint(dojio::Ipv6Endpoint endpoint) noexcept;
[[nodiscard]] dojio::Ipv6Endpoint to_v6(const IpEndpoint& endpoint) noexcept;

} // namespace tailpeer
