#pragma once

/// Direct-style Magicsock: UDP path discovery, STUN netcheck and Disco hole
/// punching. All loops are fibers forked into a caller-provided Switch.

#include <chrono>
#include <cstdint>
#include <memory_resource>
#include <optional>
#include <string_view>
#include <vector>

#include <dojio/dojio_memory.hpp>
#include <dojio/fiber.hpp>
#include <dojio/socket.hpp>

#include <tailpeer/addr.hpp>
#include <tailpeer/error.hpp>
#include <tailpeer/key.hpp>
#include <tailpeer/pmr.hpp>

namespace tailpeer {

inline constexpr std::uint64_t k_magicsock_udp_buffer_size = 2048;
inline constexpr auto k_default_heartbeat_interval = std::chrono::seconds{3};
inline constexpr auto k_default_heartbeat_timeout = std::chrono::milliseconds{6500};
inline constexpr auto k_default_disco_ping_interval = std::chrono::seconds{5};
inline constexpr auto k_default_session_active_timeout = std::chrono::seconds{45};
inline constexpr auto k_default_upgrade_interval = std::chrono::seconds{60};
inline constexpr auto k_default_good_enough_latency = std::chrono::milliseconds{5};
inline constexpr auto k_default_endpoints_fresh_duration = std::chrono::seconds{27};
inline constexpr auto k_default_restun_min_interval = std::chrono::seconds{20};
inline constexpr auto k_default_restun_max_interval = std::chrono::seconds{26};
inline constexpr auto k_default_probe_interval = std::chrono::milliseconds{250};
inline constexpr auto k_default_probe_timeout = std::chrono::seconds{5};
inline constexpr std::uint32_t k_default_probe_rounds = 4;
inline constexpr auto k_default_stun_interval = std::chrono::seconds{5};
inline constexpr auto k_default_stun_timeout = std::chrono::seconds{3};
inline constexpr std::uint64_t k_max_probe_candidates = 16;
inline constexpr std::uint64_t k_max_send_buffers = 16;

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
  std::chrono::nanoseconds disco_ping_interval = k_default_disco_ping_interval;
  std::chrono::nanoseconds session_active_timeout = k_default_session_active_timeout;
  std::chrono::nanoseconds upgrade_interval = k_default_upgrade_interval;
  std::chrono::nanoseconds good_enough_latency = k_default_good_enough_latency;
  std::chrono::nanoseconds endpoints_fresh_duration = k_default_endpoints_fresh_duration;
  std::chrono::nanoseconds restun_min_interval = k_default_restun_min_interval;
  std::chrono::nanoseconds restun_max_interval = k_default_restun_max_interval;
  std::chrono::nanoseconds probe_interval = k_default_probe_interval;
  std::chrono::nanoseconds probe_timeout = k_default_probe_timeout;
  std::uint32_t probe_rounds = k_default_probe_rounds;
  std::chrono::nanoseconds stun_interval = k_default_stun_interval;
  std::chrono::nanoseconds stun_timeout = k_default_stun_timeout;
  std::chrono::nanoseconds hard_nat_probe_cooldown = std::chrono::seconds{60};
  std::uint32_t birthday_probe_sockets = 64;
  std::chrono::nanoseconds birthday_probe_window = std::chrono::seconds{2};
  std::uint16_t preferred_port = 0;
  bool disable_derp_fallback = false;
  bool disable_portmapper = false;
  bool disable_upnp = false;
  bool disable_hard_nat_probing = false;
  /// Test hooks for deterministic PortMapper integration tests.
  std::optional<dojio::Ipv4Endpoint> portmap_test_gateway{};
  std::optional<dojio::Ipv4Endpoint> portmap_test_ssdp{};
  /// Test hook: route every datagram through a userspace NAT gateway that
  /// translates the source to a public endpoint. When set, only STUN-reflexive
  /// endpoints are advertised (local interface endpoints are hidden).
  std::optional<IpEndpoint> udp_nat_gateway{};
};

struct MagicsockDiscoPingResult {
  std::chrono::nanoseconds latency{};
  std::optional<IpEndpoint> direct_endpoint{};
  bool via_derp = false;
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
  std::uint64_t disco_replays_dropped = 0;
  std::uint64_t stun_requests_sent = 0;
  std::uint64_t stun_responses = 0;
  std::uint64_t hard_nat_probes_sent = 0;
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

namespace detail {
class MagicsockImpl;
} // namespace detail

/// Move-only Magicsock path selector backed by a Pimpl implementation. All
/// public methods are direct-style and must be called from inside an effio
/// fiber on the owning scheduler.
class Magicsock {
public:
  Magicsock() noexcept;
  explicit Magicsock(NodePrivate node_key, MagicsockOptions options = {},
                     std::pmr::memory_resource* resource = default_resource());

  Magicsock(Magicsock&&) noexcept;
  Magicsock& operator=(Magicsock&&) noexcept;
  Magicsock(const Magicsock&) = delete;
  Magicsock& operator=(const Magicsock&) = delete;

  /// Closes the sockets and the packet channels. The forked loops must already
  /// be gone: cancel the owning Switch (or call close()) and let it drain
  /// before destroying this Magicsock.
  ~Magicsock();

  [[nodiscard]] explicit operator bool() const noexcept { return static_cast<bool>(impl_); }

  /// Creates the UDP sockets, discovers local endpoints and starts STUN; forks
  /// the receive and timer loops into sw. Must be called inside a fiber.
  [[nodiscard]] Result<void> start(dojio::effio::Switch& sw);

  /// Signals shutdown. The owning Switch cancellation wakes pending recv fibers.
  void close();

  [[nodiscard]] bool closed() const noexcept;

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
  /// otherwise queues it through the DERP outbox (or drops when fallback is off)
  /// and triggers rate-limited direct path discovery.
  void send_packet(const NodePublic& peer, PmrVector<std::uint8_t> payload);

  /// Sends an active Disco Ping to peer (triggering direct path discovery if
  /// not already DirectActive) and waits for the first Pong over direct UDP or DERP.
  [[nodiscard]] Result<MagicsockDiscoPingResult> disco_ping(const NodePublic& peer,
                                                            std::chrono::nanoseconds timeout = std::chrono::seconds{5});

  /// Blocks the calling fiber until an inbound data packet is available.
  [[nodiscard]] Result<MagicsockPacket> recv_data();
  /// Blocks until an outbound DERP control/fallback packet is queued.
  [[nodiscard]] Result<MagicsockDerpOutbound> recv_derp_outbound();

  [[nodiscard]] PmrVector<dojio::Ipv6Endpoint> endpoints() const;
  [[nodiscard]] PeerPathState peer_state(const NodePublic& peer) const;
  [[nodiscard]] bool has_direct_path(const NodePublic& peer) const;
  [[nodiscard]] std::optional<IpEndpoint> active_endpoint(const NodePublic& peer) const;
  [[nodiscard]] MagicsockStats stats() const noexcept;
  [[nodiscard]] std::optional<std::uint16_t> udp4_port() const noexcept;
  [[nodiscard]] std::optional<std::uint16_t> udp6_port() const noexcept;
  [[nodiscard]] std::optional<bool> mapping_varies_by_dest_ip() const noexcept;
  [[nodiscard]] std::optional<dojio::Ipv4Endpoint> portmapped_endpoint() const noexcept;

  [[nodiscard]] NodePublic node_public() const noexcept;
  [[nodiscard]] DiscoPublic disco_public() const noexcept;
  [[nodiscard]] DiscoPrivate disco_private() const noexcept;

private:
  dojio::SharedValue<detail::MagicsockImpl> impl_;
};

[[nodiscard]] bool is_v4_mapped(dojio::Ipv6Endpoint endpoint) noexcept;
[[nodiscard]] IpEndpoint to_ip_endpoint(dojio::Ipv6Endpoint endpoint) noexcept;
[[nodiscard]] dojio::Ipv6Endpoint to_v6(const IpEndpoint& endpoint) noexcept;

} // namespace tailpeer
