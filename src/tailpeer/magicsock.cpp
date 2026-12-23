#include <tailpeer/magicsock.hpp>

#include <algorithm>
#include <array>
#include <bit>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <random>
#include <span>
#include <string>
#include <utility>
#include <variant>

#include <arpa/inet.h>
#include <cerrno>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <dojio/fd.hpp>
#include <fmt/format.h>

#include <tailpeer/detail/fiber_sync.hpp>
#include <tailpeer/disco.hpp>
#include <tailpeer/stun.hpp>

#include "crypto.hpp"
#include "endian.hpp"
#include "log.hpp"
#include "net_util.hpp"
#include "portmapper.hpp"

namespace tailpeer {
namespace {

constexpr std::chrono::nanoseconds k_min_timer_tick = std::chrono::milliseconds{1};
constexpr std::chrono::nanoseconds k_stun_burst_step = std::chrono::milliseconds{100};
constexpr std::uint32_t k_stun_burst_retries = 2U; // 1 initial + 2 retries at +100ms, +200ms
constexpr std::chrono::nanoseconds k_cmm_stun_grace = std::chrono::milliseconds{500};
constexpr auto k_endpoint_tracker_lifetime = std::chrono::seconds{310}; // 5m10s (matches tailscale endpointTracker)
constexpr std::size_t k_endpoint_tracker_max_per_ip = 6U;
constexpr std::uint32_t k_max_sequential_probes = 16U;
constexpr std::uint32_t k_max_birthday_sockets = 128U;

bool env_flag_set(const char* name) noexcept {
  const char* value = std::getenv(name);
  return value != nullptr && value[0] != '\0' && std::strcmp(value, "0") != 0;
}

std::uint16_t random_ephemeral_port() {
  std::array<std::uint8_t, 2> bytes{};
  crypto::random_bytes(bytes);
  const std::uint16_t raw = static_cast<std::uint16_t>((static_cast<std::uint16_t>(bytes[0]) << 8U) | bytes[1]);
  return static_cast<std::uint16_t>(1024U + (raw % static_cast<std::uint16_t>(65535U - 1024U)));
}

bool same_ipv6_endpoint(const dojio::Ipv6Endpoint& a, const dojio::Ipv6Endpoint& b) noexcept {
  return a.address == b.address && a.port == b.port;
}

/// Bound on the per-peer candidate endpoint list kept from CallMeMaybe and on
/// local advertised endpoints.
constexpr std::size_t k_max_candidates = 32;
/// Bound on in-flight Disco Ping transaction ids tracked at once.
constexpr std::size_t k_max_outstanding_probes = 1024;
/// Replay protection for authenticated Disco control messages. A Disco envelope
/// has a random 24-byte nonce; remembering recent (peer, nonce) pairs rejects
/// duplicates replayed by the relay or an on-path attacker while keeping memory
/// bounded. The time window bounds how long a captured message stays rejected.
constexpr auto k_disco_replay_window = std::chrono::minutes{2};
constexpr std::size_t k_max_disco_replay_entries = 4096;
using DiscoReplayKey = std::array<std::uint8_t, k_key_size + k_disco_nonce_size>;

DiscoReplayKey make_disco_replay_key(const NodePublic& peer, const DiscoNonce& nonce) noexcept {
  DiscoReplayKey key{};
  const auto peer_raw = peer.raw();
  std::copy(peer_raw.begin(), peer_raw.end(), key.begin());
  std::copy(nonce.begin(), nonce.end(), key.begin() + static_cast<std::ptrdiff_t>(k_key_size));
  return key;
}

template <typename Container> bool contains_endpoint(const Container& container, const dojio::Ipv6Endpoint& endpoint) {
  return std::any_of(container.begin(), container.end(), [&endpoint](const dojio::Ipv6Endpoint& candidate) {
    return same_ipv6_endpoint(candidate, endpoint);
  });
}

/// Loopback endpoints must stay usable (loopback tests) but never take the
/// limited probe-candidate slots from real routable addresses.
bool is_loopback_endpoint(const dojio::Ipv6Endpoint& endpoint) noexcept {
  if (is_v4_mapped(endpoint)) {
    return endpoint.address[12] == 127U;
  }
  for (std::size_t i = 0; i < 15U; i += 1U) {
    if (endpoint.address[i] != 0U) {
      return false;
    }
  }
  return endpoint.address[15] == 1U;
}

using detail::read_be16;
using detail::read_be32;

/// True for 0.0.0.0 / [::]: such an address names no destination and must never
/// be used as a path endpoint.
bool is_unspecified(const IpEndpoint& endpoint) noexcept {
  return std::visit(
      [](const auto& ep) noexcept {
        using T = std::decay_t<decltype(ep)>;
        if constexpr (std::is_same_v<T, dojio::Ipv4Endpoint>) {
          return ep.address == 0U;
        } else {
          for (const auto byte : ep.address) {
            if (byte != 0U) {
              return false;
            }
          }
          return true;
        }
      },
      endpoint);
}

bool is_multicast_or_broadcast(const IpEndpoint& endpoint) noexcept {
  return std::visit(
      [](const auto& ep) noexcept {
        using T = std::decay_t<decltype(ep)>;
        if constexpr (std::is_same_v<T, dojio::Ipv4Endpoint>) {
          const std::uint8_t first = static_cast<std::uint8_t>((ep.address >> 24U) & 0xFFU);
          return (first >= 224U && first <= 239U) || ep.address == 0xFFFFFFFFU;
        } else {
          return ep.address[0] == 0xFFU;
        }
      },
      endpoint);
}

bool is_link_local(const IpEndpoint& endpoint) noexcept {
  return std::visit(
      [](const auto& ep) noexcept {
        using T = std::decay_t<decltype(ep)>;
        if constexpr (std::is_same_v<T, dojio::Ipv4Endpoint>) {
          return ((ep.address >> 16U) & 0xFFFFU) == 0xA9FEU; // 169.254.0.0/16
        } else {
          return ep.address[0] == 0xFEU && (ep.address[1] & 0xC0U) == 0x80U; // fe80::/10
        }
      },
      endpoint);
}

bool is_private_ip(const IpEndpoint& endpoint) noexcept {
  return std::visit(
      [](const auto& ep) noexcept {
        using T = std::decay_t<decltype(ep)>;
        if constexpr (std::is_same_v<T, dojio::Ipv4Endpoint>) {
          const std::uint8_t a = static_cast<std::uint8_t>((ep.address >> 24U) & 0xFFU);
          const std::uint8_t b = static_cast<std::uint8_t>((ep.address >> 16U) & 0xFFU);
          if (a == 10U) {
            return true;
          }
          if (a == 172U && b >= 16U && b <= 31U) {
            return true;
          }
          if (a == 192U && b == 168U) {
            return true;
          }
          if (a == 100U && b >= 64U && b <= 127U) {
            return true; // CGNAT / Tailscale overlay
          }
          return false;
        } else {
          return (ep.address[0] & 0xFEU) == 0xFCU; // fc00::/7 ULA
        }
      },
      endpoint);
}

bool is_loopback_ip(const IpEndpoint& endpoint) noexcept { return is_loopback_endpoint(to_v6(endpoint)); }

std::uint16_t endpoint_port(const IpEndpoint& endpoint) noexcept {
  return std::visit([](const auto& ep) noexcept { return ep.port; }, endpoint);
}

bool is_valid_candidate_endpoint(const IpEndpoint& endpoint) noexcept {
  return endpoint_port(endpoint) != 0U && !is_unspecified(endpoint) && !is_multicast_or_broadcast(endpoint) &&
         !(std::holds_alternative<dojio::Ipv6Endpoint>(endpoint) && is_link_local(endpoint));
}

/// Scores candidate path `a` vs current path `b`, matching Tailscale's
/// `magicsock.betterAddr()` (latency improvement percentage + private/IPv6/
/// loopback preference with 1% hysteresis to avoid path flapping).
bool is_better_path(const IpEndpoint& a, std::chrono::nanoseconds a_latency, const IpEndpoint& b,
                    std::chrono::nanoseconds b_latency) noexcept {
  if (a == b) {
    return false;
  }
  const auto a_ns = std::max<std::int64_t>(a_latency.count(), 1);
  const auto b_ns = std::max<std::int64_t>(b_latency.count(), 1);
  std::int64_t a_points = 0;
  std::int64_t b_points = 0;
  if (a_ns > b_ns) {
    b_points = 100 - ((b_ns * 100) / a_ns);
  } else if (b_ns > a_ns) {
    a_points = 100 - ((a_ns * 100) / b_ns);
  }

  const auto add_bonus = [](const IpEndpoint& ep, std::int64_t& points) noexcept {
    if (is_loopback_ip(ep)) {
      points += 50;
    } else if (is_link_local(ep)) {
      points += 30;
    } else if (is_private_ip(ep)) {
      points += 20;
    }
    if (std::holds_alternative<dojio::Ipv6Endpoint>(ep)) {
      points += 10;
    }
  };
  add_bonus(a, a_points);
  add_bonus(b, b_points);

  // Hysteresis: ignore <1% improvement with no structural preference boost.
  if (a_points <= 1 && b_points == 0) {
    return false;
  }
  return a_points > b_points;
}

bool is_soft_udp_error(const dojio::ErrorCode& error) noexcept {
  const auto* io = std::get_if<dojio::IoError>(&error);
  if (io == nullptr) {
    return false;
  }
  switch (io->value) {
  case ECONNREFUSED:
  case EHOSTUNREACH:
  case ENETUNREACH:
  case EMSGSIZE:
  case ENOBUFS:
  case EAGAIN:
    return true;
  default:
    return false;
  }
}

bool starts_with_disco_magic(std::span<const std::uint8_t> packet) noexcept {
  return packet.size() >= 6U && std::equal(std::begin(k_disco_magic), std::end(k_disco_magic), packet.begin());
}

bool is_stun_binding_response(std::span<const std::uint8_t> packet) noexcept {
  return packet.size() >= 20U && read_be16(packet, 0) == k_stun_binding_response &&
         read_be32(packet, 4) == k_stun_magic_cookie;
}

/// Upstream magicsock sizes its UDP sockets at 7 MiB (tailscale
/// wgengine/magicsock: socketBufferSize) so that a burst of MTU-sized datagrams
/// is not dropped by the kernel between two receive calls. Linux doubles the
/// requested value and clamps it to net.core.{r,w}mem_max; failures only affect
/// throughput and are ignored, as upstream does.
void grow_udp_socket_buffers(dojio::FileDescriptor fd) noexcept {
  constexpr std::int32_t k_socket_buffer_size = 7 << 20;
  const std::int32_t size = k_socket_buffer_size;
  (void)::setsockopt(fd.value(), SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
  (void)::setsockopt(fd.value(), SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
}

DiscoTxId random_tx_id() {
  DiscoTxId tx_id{};
  crypto::random_bytes(tx_id);
  return tx_id;
}

std::chrono::nanoseconds jittered_duration(std::chrono::nanoseconds min_dur, std::chrono::nanoseconds max_dur) {
  if (max_dur <= min_dur) {
    return min_dur;
  }
  std::array<std::uint8_t, 8> bytes{};
  crypto::random_bytes(bytes);
  std::uint64_t rnd = 0;
  for (const auto b : bytes) {
    rnd = (rnd << 8U) | static_cast<std::uint64_t>(b);
  }
  const auto span = static_cast<std::uint64_t>((max_dur - min_dur).count());
  return min_dur + std::chrono::nanoseconds{static_cast<std::int64_t>(rnd % (span + 1U))};
}

/// Reads the port the kernel assigned to a bound datagram socket.
std::optional<std::uint16_t> bound_port(dojio::FileDescriptor fd, dojio::AddressFamily family) {
  if (family == dojio::AddressFamily::Inet) {
    sockaddr_in addr{};
    socklen_t len = sizeof(addr);
    if (::getsockname(fd.value(), reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
      return std::nullopt;
    }
    return static_cast<std::uint16_t>(ntohs(addr.sin_port));
  }
  sockaddr_in6 addr{};
  socklen_t len = sizeof(addr);
  if (::getsockname(fd.value(), reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
    return std::nullopt;
  }
  return static_cast<std::uint16_t>(ntohs(addr.sin6_port));
}

constexpr std::uint8_t k_nat_envelope_version = 1;
constexpr std::size_t k_nat_envelope_size = 2U + 16U + 2U;

PmrVector<std::uint8_t> encode_nat_envelope(const IpEndpoint& endpoint, std::span<const std::uint8_t> payload,
                                            std::pmr::memory_resource* resource) {
  PmrVector<std::uint8_t> out(resource);
  out.reserve(k_nat_envelope_size + payload.size());
  out.push_back(k_nat_envelope_version);
  out.push_back(0U);
  const dojio::Ipv6Endpoint v6 = to_v6(endpoint);
  out.insert(out.end(), v6.address.begin(), v6.address.end());
  out.push_back(static_cast<std::uint8_t>((v6.port >> 8U) & 0xFFU));
  out.push_back(static_cast<std::uint8_t>(v6.port & 0xFFU));
  out.insert(out.end(), payload.begin(), payload.end());
  return out;
}

struct DecodedNatEnvelope {
  IpEndpoint source{};
  std::span<const std::uint8_t> payload{};
};

std::optional<DecodedNatEnvelope> decode_nat_envelope(std::span<const std::uint8_t> bytes) {
  if (bytes.size() < k_nat_envelope_size || bytes[0] != k_nat_envelope_version) {
    return std::nullopt;
  }
  dojio::Ipv6Endpoint v6{};
  std::copy_n(bytes.begin() + 2, 16, v6.address.begin());
  v6.port =
      static_cast<std::uint16_t>((static_cast<std::uint16_t>(bytes[18]) << 8U) | static_cast<std::uint16_t>(bytes[19]));
  return DecodedNatEnvelope{to_ip_endpoint(v6), bytes.subspan(k_nat_envelope_size)};
}

} // namespace

std::string_view to_string(PeerPathState state) noexcept {
  switch (state) {
  case PeerPathState::NoPath:
    return "NoPath";
  case PeerPathState::Probing:
    return "Probing";
  case PeerPathState::DirectActive:
    return "DirectActive";
  case PeerPathState::Degraded:
    return "Degraded";
  }
  return "?";
}

bool is_v4_mapped(dojio::Ipv6Endpoint endpoint) noexcept {
  for (std::size_t i = 0; i < 10U; i += 1U) {
    if (endpoint.address[i] != 0U) {
      return false;
    }
  }
  return endpoint.address[10] == 0xFFU && endpoint.address[11] == 0xFFU;
}

IpEndpoint to_ip_endpoint(dojio::Ipv6Endpoint endpoint) noexcept {
  if (is_v4_mapped(endpoint)) {
    const std::uint32_t address = (static_cast<std::uint32_t>(endpoint.address[12]) << 24U) |
                                  (static_cast<std::uint32_t>(endpoint.address[13]) << 16U) |
                                  (static_cast<std::uint32_t>(endpoint.address[14]) << 8U) |
                                  static_cast<std::uint32_t>(endpoint.address[15]);
    return dojio::Ipv4Endpoint{address, endpoint.port};
  }
  return endpoint;
}

dojio::Ipv6Endpoint to_v6(const IpEndpoint& endpoint) noexcept {
  return std::visit(
      [](const auto& ep) -> dojio::Ipv6Endpoint {
        using T = std::decay_t<decltype(ep)>;
        if constexpr (std::is_same_v<T, dojio::Ipv4Endpoint>) {
          dojio::Ipv6Endpoint out{};
          out.address[10] = 0xFFU;
          out.address[11] = 0xFFU;
          out.address[12] = static_cast<std::uint8_t>((ep.address >> 24U) & 0xFFU);
          out.address[13] = static_cast<std::uint8_t>((ep.address >> 16U) & 0xFFU);
          out.address[14] = static_cast<std::uint8_t>((ep.address >> 8U) & 0xFFU);
          out.address[15] = static_cast<std::uint8_t>(ep.address & 0xFFU);
          out.port = ep.port;
          return out;
        } else {
          return ep;
        }
      },
      endpoint);
}

namespace detail {

class MagicsockImpl {
public:
  MagicsockImpl(NodePrivate node_key, MagicsockOptions options, std::pmr::memory_resource* resource);
  MagicsockImpl(const MagicsockImpl&) = delete;
  MagicsockImpl& operator=(const MagicsockImpl&) = delete;
  ~MagicsockImpl();

  [[nodiscard]] Result<void> start(const dojio::SharedValue<MagicsockImpl>& self, dojio::effio::Switch& sw);
  void close();
  [[nodiscard]] bool closed() const noexcept { return closed_; }

  void add_peer(NodePublic node, DiscoPublic disco);
  void remove_peer(const NodePublic& node);
  [[nodiscard]] bool has_peer(const NodePublic& node) const;

  void send_call_me_maybe(const NodePublic& peer);
  void advertise_endpoints();
  void handle_derp_packet(const NodePublic& peer, PmrVector<std::uint8_t> payload);
  void send_packet(const NodePublic& peer, PmrVector<std::uint8_t> payload);
  [[nodiscard]] Result<MagicsockDiscoPingResult> disco_ping(const dojio::SharedValue<MagicsockImpl>& self,
                                                            const NodePublic& peer, std::chrono::nanoseconds timeout);

  [[nodiscard]] Result<MagicsockPacket> recv_data();
  [[nodiscard]] Result<MagicsockDerpOutbound> recv_derp_outbound();

  [[nodiscard]] PmrVector<dojio::Ipv6Endpoint> endpoints() const;
  [[nodiscard]] PeerPathState peer_state(const NodePublic& peer) const;
  [[nodiscard]] bool has_direct_path(const NodePublic& peer) const;
  [[nodiscard]] std::optional<IpEndpoint> active_endpoint(const NodePublic& peer) const;
  [[nodiscard]] MagicsockStats stats() const noexcept { return stats_; }
  [[nodiscard]] std::optional<std::uint16_t> udp4_port() const noexcept;
  [[nodiscard]] std::optional<std::uint16_t> udp6_port() const noexcept;
  [[nodiscard]] std::optional<bool> mapping_varies_by_dest_ip() const noexcept { return mapping_varies_by_dest_ip_; }
  [[nodiscard]] std::optional<dojio::Ipv4Endpoint> portmapped_endpoint() const noexcept {
    return port_mapping_ ? std::optional<dojio::Ipv4Endpoint>{port_mapping_->external} : std::nullopt;
  }

  [[nodiscard]] NodePublic node_public() const noexcept { return node_key_.public_key(); }
  [[nodiscard]] DiscoPublic disco_public() const noexcept { return disco_private_.public_key(); }
  [[nodiscard]] DiscoPrivate disco_private() const noexcept { return disco_private_; }

private:
  struct PeerState {
    PeerState() = default;
    explicit PeerState(std::pmr::memory_resource* resource) : candidates(resource), last_ping_back(resource) {}

    NodePublic node{};
    DiscoPublic disco{};
    PeerPathState state = PeerPathState::NoPath;
    PmrVector<dojio::Ipv6Endpoint> candidates;
    PmrMap<dojio::Ipv6Endpoint, std::chrono::steady_clock::time_point> last_ping_back;
    std::optional<IpEndpoint> active{};
    std::chrono::nanoseconds active_latency = std::chrono::hours{1};
    std::chrono::steady_clock::time_point last_pong{};
    std::chrono::steady_clock::time_point demoted_at{};
    std::chrono::steady_clock::time_point last_send_ext{};
    std::chrono::steady_clock::time_point last_full_ping = std::chrono::steady_clock::time_point::min();
    std::chrono::steady_clock::time_point last_hard_nat_probe = std::chrono::steady_clock::time_point::min();
    std::chrono::steady_clock::time_point next_probe = std::chrono::steady_clock::time_point::max();
    std::chrono::steady_clock::time_point next_heartbeat = std::chrono::steady_clock::time_point::max();
    std::uint32_t probe_rounds_left = 0;
    std::uint32_t failed_discovery_cycles = 0;
    bool active_not_in_cmm = false;
  };

  struct ProbeEntry {
    NodePublic peer{};
    std::chrono::steady_clock::time_point started{};
    std::uint64_t waiter_id = 0;
    dojio::FileDescriptor reply_fd{};
    bool is_heartbeat = false;
  };

  struct DiscoPingWaiter {
    FiberEvent event{};
    bool done = false;
    MagicsockDiscoPingResult result{};
  };

  struct StunProbe {
    IpEndpoint server{};
    std::chrono::steady_clock::time_point started{};
  };

  struct DiscoReplayEntry {
    DiscoReplayKey key{};
    std::chrono::steady_clock::time_point received_at{};
  };

  struct CachedReflexive {
    dojio::Ipv6Endpoint endpoint{};
    std::chrono::steady_clock::time_point expires{};
  };

  void recv_loop(dojio::FileDescriptor fd);
  void timer_loop(const dojio::SharedValue<MagicsockImpl>& self);
  void portmapper_loop();
  void run_due_work(const dojio::SharedValue<MagicsockImpl>& self, std::chrono::steady_clock::time_point now);
  [[nodiscard]] bool wait_for_work(const dojio::SharedValue<MagicsockImpl>& self, std::chrono::nanoseconds wait);
  void wake_timer() noexcept { timer_event_.notify(); }
  void dispatch_udp(std::span<const std::uint8_t> packet, const IpEndpoint& source, dojio::FileDescriptor recv_fd = {});
  void handle_disco_udp(std::span<const std::uint8_t> packet, const IpEndpoint& source,
                        dojio::FileDescriptor recv_fd = {});
  void handle_stun_packet(std::span<const std::uint8_t> packet, const IpEndpoint& source);
  void handle_data_udp(std::span<const std::uint8_t> packet, const IpEndpoint& source);
  void handle_disco_message(NodePublic peer, std::span<const std::uint8_t> plaintext,
                            std::optional<IpEndpoint> udp_source, dojio::FileDescriptor recv_fd = {});
  void on_disco_ping(const NodePublic& peer, const DiscoPing& ping, const std::optional<IpEndpoint>& udp_source,
                     dojio::FileDescriptor recv_fd = {});
  void on_disco_pong(const NodePublic& peer, const DiscoPong& pong, const std::optional<IpEndpoint>& udp_source,
                     dojio::FileDescriptor recv_fd = {});
  void on_disco_call_me_maybe(const NodePublic& peer, const DiscoCallMeMaybe& message);
  void send_ping(const NodePublic& peer, dojio::Ipv6Endpoint target, bool is_heartbeat = false,
                 std::uint64_t waiter_id = 0, dojio::FileDescriptor override_fd = {});
  void send_derp_ping(const NodePublic& peer, std::uint64_t waiter_id);
  void enqueue_call_me_maybe(const NodePublic& peer, std::chrono::steady_clock::time_point now);
  void send_call_me_maybe_now(const NodePublic& peer);
  void flush_pending_call_me_maybe(std::chrono::steady_clock::time_point now, bool force_all);
  void discover_peer(const NodePublic& peer, std::chrono::steady_clock::time_point now, bool send_cmm);
  void maybe_hard_nat_probe(const NodePublic& peer, std::chrono::steady_clock::time_point now);
  void send_sequential_hard_nat_probes(const NodePublic& peer, dojio::Ipv4Endpoint base_v4);
  void run_birthday_probe(const dojio::SharedValue<MagicsockImpl>& self, NodePublic peer, dojio::Ipv4Endpoint base_v4);
  [[nodiscard]] std::optional<dojio::Ipv4Endpoint> primary_peer_ipv4_candidate(const PeerState& state) const noexcept;
  void start_probing(const NodePublic& peer);
  void probe_round(const NodePublic& peer, std::chrono::steady_clock::time_point now);
  void promote(PeerState& state, IpEndpoint observed, std::chrono::nanoseconds latency,
               dojio::FileDescriptor winning_fd = {});
  void heartbeat_tick(const NodePublic& peer, std::chrono::steady_clock::time_point now);
  void add_endpoint_mapping(const NodePublic& peer, dojio::Ipv6Endpoint endpoint, bool verified = false);
  void expire_probes(std::chrono::steady_clock::time_point now);
  void expire_stun_probes(std::chrono::steady_clock::time_point now);
  void expire_disco_replays(std::chrono::steady_clock::time_point now);
  [[nodiscard]] bool record_disco_nonce(const NodePublic& peer, const DiscoNonce& nonce,
                                        std::chrono::steady_clock::time_point now);
  [[nodiscard]] std::chrono::steady_clock::time_point next_wakeup() const noexcept;
  void send_udp(PmrVector<std::uint8_t> packet, IpEndpoint target, dojio::FileDescriptor override_fd = {});
  [[nodiscard]] PmrVector<std::uint8_t> acquire_send_buffer();
  void release_send_buffer(PmrVector<std::uint8_t> buffer);
  void discover_local_endpoints();
  void record_reflexive_endpoint(dojio::Ipv6Endpoint endpoint, std::chrono::steady_clock::time_point now);
  void update_mapping_variability(dojio::Ipv4Endpoint stun_server, dojio::Ipv4Endpoint mapped);
  void rebuild_endpoints(std::chrono::steady_clock::time_point now);
  void notify_endpoints_changed();
  void start_stun_burst(std::chrono::steady_clock::time_point now);
  void send_stun_requests(std::chrono::steady_clock::time_point now);
  void schedule_next_stun(std::chrono::steady_clock::time_point now);
  [[nodiscard]] bool endpoints_fresh(std::chrono::steady_clock::time_point now) const noexcept;
  [[nodiscard]] bool any_peer_active(std::chrono::steady_clock::time_point now) const noexcept;
  [[nodiscard]] bool want_full_ping(const PeerState& state, std::chrono::steady_clock::time_point now) const noexcept;
  [[nodiscard]] bool fresh(const PeerState& state) const noexcept;
  [[nodiscard]] PeerState* find_peer(const NodePublic& peer);
  [[nodiscard]] const PeerState* find_peer(const NodePublic& peer) const;
  [[nodiscard]] dojio::FileDescriptor socket_for(const IpEndpoint& target) const;
  [[nodiscard]] dojio::FileDescriptor socket_for_peer(const NodePublic& peer, const IpEndpoint& target) const;
  [[nodiscard]] bool can_reach(const IpEndpoint& target) const noexcept;

  std::pmr::memory_resource* resource_;
  NodePrivate node_key_;
  DiscoPrivate disco_private_;
  MagicsockOptions options_;
  PmrVector<IpEndpoint> stun_servers_;

  dojio::effio::Switch* switch_ = nullptr;
  dojio::FileDescriptor fd4_;
  dojio::FileDescriptor fd6_;
  std::optional<std::uint16_t> port4_;
  std::optional<std::uint16_t> port6_;
  PmrMap<NodePublic, dojio::FileDescriptor> peer_sockets_;
  PmrVector<dojio::FileDescriptor> retired_peer_fds_;

  PmrMap<NodePublic, PeerState> peers_;
  PmrMap<KeyBytes, NodePublic> disco_index_;
  PmrMap<dojio::Ipv6Endpoint, NodePublic> endpoint_index_;
  PmrMap<DiscoTxId, ProbeEntry> outstanding_;
  PmrMap<std::uint64_t, dojio::SharedValue<DiscoPingWaiter>> ping_waiters_;
  std::uint64_t next_waiter_id_ = 1;
  std::optional<std::pair<NodePublic, dojio::Ipv4Endpoint>> pending_birthday_probe_{};
  PmrMap<NodePublic, std::chrono::steady_clock::time_point> pending_call_me_maybe_;
  PmrMap<StunTxId, StunProbe> stun_pending_;
  PmrMap<std::uint64_t, dojio::Ipv4Endpoint> stun_observations_;
  std::optional<bool> mapping_varies_by_dest_ip_{};
  std::uint16_t observed_port_delta_ = 1;
  std::optional<PortMapping> port_mapping_{};
  PmrMap<DiscoReplayKey, std::chrono::steady_clock::time_point> disco_replay_index_;
  PmrDeque<DiscoReplayEntry> disco_replay_order_;
  PmrVector<CachedReflexive> reflexive_cache_;
  PmrVector<dojio::Ipv6Endpoint> local_endpoints_;
  PmrVector<dojio::Ipv6Endpoint> endpoints_;
  PmrVector<dojio::Ipv6Endpoint> advertised_;
  PmrVector<PmrVector<std::uint8_t>> send_free_;

  FiberChannel<MagicsockPacket> data_inbox_;
  FiberChannel<MagicsockDerpOutbound> derp_outbox_;
  FiberEvent timer_event_{};
  MagicsockStats stats_;
  std::chrono::steady_clock::time_point last_stun_ok_ = std::chrono::steady_clock::time_point::min();
  std::chrono::steady_clock::time_point next_stun_ = std::chrono::steady_clock::time_point::max();
  std::chrono::steady_clock::time_point next_stun_burst_ = std::chrono::steady_clock::time_point::max();
  std::uint32_t stun_burst_remaining_ = 0;
  std::uint32_t stun_failure_streak_ = 0;
  std::uint32_t stun_round_responses_ = 0;
  bool reflexive_known_ = false;
  bool birthday_probe_active_ = false;
  bool started_ = false;
  bool closed_ = false;
};

} // namespace detail

detail::MagicsockImpl::MagicsockImpl(NodePrivate node_key, MagicsockOptions options,
                                     std::pmr::memory_resource* resource)
    : resource_(resource), node_key_(std::move(node_key)), disco_private_(disco_private_for_node(node_key_)),
      options_(std::move(options)), stun_servers_(resource), peer_sockets_(resource), retired_peer_fds_(resource),
      peers_(resource), disco_index_(resource), endpoint_index_(resource), outstanding_(resource),
      ping_waiters_(resource), pending_call_me_maybe_(resource), stun_pending_(resource), stun_observations_(resource),
      disco_replay_index_(resource), disco_replay_order_(resource), reflexive_cache_(resource),
      local_endpoints_(resource), endpoints_(resource), advertised_(resource), send_free_(resource),
      data_inbox_(resource, 1024U), derp_outbox_(resource, 4096U) {
  stun_servers_.reserve(options_.stun_servers.size());
  for (const auto& server : options_.stun_servers) {
    stun_servers_.push_back(server);
  }
}

detail::MagicsockImpl::~MagicsockImpl() {
  close();
  // Defer ::close() until destruction (after the owning Switch has drained its
  // recv_loop fibers) so no in-flight io_uring recv_from can race with fd reuse.
  for (auto& [peer, pfd] : peer_sockets_) {
    (void)peer;
    if (pfd) {
      ::close(pfd.value());
    }
  }
  peer_sockets_.clear();
  for (const auto& rfd : retired_peer_fds_) {
    if (rfd) {
      ::close(rfd.value());
    }
  }
  retired_peer_fds_.clear();
  if (fd4_) {
    ::close(fd4_.value());
    fd4_ = dojio::FileDescriptor{};
  }
  if (fd6_) {
    ::close(fd6_.value());
    fd6_ = dojio::FileDescriptor{};
  }
}

// ---------------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------------

Result<void> detail::MagicsockImpl::start(const dojio::SharedValue<MagicsockImpl>& self, dojio::effio::Switch& sw) {
  if (closed_) {
    return tl::unexpected(make_error(ErrorOpcode::Closed, "magicsock closed"));
  }
  if (started_) {
    return {};
  }
  started_ = true;
  switch_ = &sw;

  auto created4 = dojio::create_socket(dojio::AddressFamily::Inet, dojio::SocketType::Dgram, dojio::SocketProtocol::Udp,
                                       dojio::SocketFlag::NonBlock | dojio::SocketFlag::CloExec);
  if (!created4) {
    return tl::unexpected(detail::from_dojio_error(created4.error(), "magicsock: UDP4 socket() failed"));
  }
  grow_udp_socket_buffers(*created4);
  bool bound4 = false;
  if (options_.preferred_port != 0U) {
    if (auto pref = dojio::effio::bind(*created4, dojio::Ipv4Endpoint{0U, options_.preferred_port}); pref) {
      bound4 = true;
    }
  }
  if (!bound4) {
    if (auto bound = dojio::effio::bind(*created4, dojio::Ipv4Endpoint{0U, 0U}); !bound) {
      ::close(created4->value());
      return tl::unexpected(detail::from_dojio_error(bound.error(), "magicsock: bind() on 0.0.0.0:0 failed"));
    }
  }
  port4_ = bound_port(*created4, dojio::AddressFamily::Inet);
  if (!port4_) {
    ::close(created4->value());
    return tl::unexpected(make_error(ErrorOpcode::IoFailure, "magicsock: getsockname() failed", errno));
  }
  fd4_ = *created4;

  // IPv6 is optional: a host without IPv6 connectivity still punches over IPv4.
  auto created6 =
      dojio::create_socket(dojio::AddressFamily::Inet6, dojio::SocketType::Dgram, dojio::SocketProtocol::Udp,
                           dojio::SocketFlag::NonBlock | dojio::SocketFlag::CloExec);
  if (created6) {
    // Keep IPv6 strictly IPv6-only so IPv4 packets never arrive as v4-mapped on fd6_.
    const std::int32_t v6_only = 1;
    static_cast<void>(
        ::setsockopt(created6->value(), IPPROTO_IPV6, IPV6_V6ONLY, &v6_only, static_cast<socklen_t>(sizeof(v6_only))));
    grow_udp_socket_buffers(*created6);
    if (auto bound = dojio::effio::bind(*created6, dojio::Ipv6Endpoint{}); bound) {
      port6_ = bound_port(*created6, dojio::AddressFamily::Inet6);
      if (port6_) {
        fd6_ = *created6;
      }
    }
    if (!fd6_) {
      ::close(created6->value());
      detail::log(LogLevel::Debug, "magicsock: no usable IPv6 socket, IPv4 only");
    }
  }

  detail::log(LogLevel::Debug, "magicsock: UDP sockets bound, local v4 port {}, local v6 port {}",
              port4_ ? std::to_string(*port4_) : std::string("none"),
              port6_ ? std::to_string(*port6_) : std::string("none"));

  discover_local_endpoints();

  if (fd4_) {
    const dojio::FileDescriptor fd = fd4_;
    sw.fork([self, fd] { self->recv_loop(fd); });
  }
  if (fd6_) {
    const dojio::FileDescriptor fd = fd6_;
    sw.fork([self, fd] { self->recv_loop(fd); });
  }
  sw.fork([self] { self->timer_loop(self); });

  const bool disable_pm = options_.disable_portmapper || env_flag_set("TAILPEER_DISABLE_PORTMAPPER");
  const bool run_pm = !disable_pm && !options_.udp_nat_gateway.has_value() && port4_.has_value() &&
                      (!stun_servers_.empty() || options_.portmap_test_gateway.has_value());
  if (run_pm) {
    sw.fork([self] { self->portmapper_loop(); });
  }

  if (!stun_servers_.empty()) {
    for (const auto& server : stun_servers_) {
      detail::log(LogLevel::Debug, "magicsock: using STUN server {}", endpoint_to_string(server));
    }
    start_stun_burst(std::chrono::steady_clock::now());
  }
  return {};
}

void detail::MagicsockImpl::portmapper_loop() {
  PortMapperOptions pm_opts;
  pm_opts.disable_upnp = options_.disable_upnp || env_flag_set("TAILPEER_DISABLE_UPNP");
  if (options_.portmap_test_gateway.has_value()) {
    pm_opts.test_gateway = GatewayInfo{options_.portmap_test_gateway->address, options_.portmap_test_gateway->address};
    pm_opts.pxp_port = options_.portmap_test_gateway->port;
  }
  if (options_.portmap_test_ssdp.has_value()) {
    pm_opts.test_ssdp_target = options_.portmap_test_ssdp;
  }

  std::uint32_t fail_streak = 0;
  while (!closed_ && port4_.has_value()) {
    const std::uint16_t suggested = port_mapping_ ? port_mapping_->external.port : *port4_;
    const PortMapping* existing = port_mapping_ ? &*port_mapping_ : nullptr;
    auto mapped = create_or_renew_port_mapping(*port4_, suggested, pm_opts, existing, resource_);
    if (closed_ || dojio::effio::check_cancelled()) {
      return;
    }
    if (mapped) {
      fail_streak = 0;
      port_mapping_ = std::move(*mapped);
      const auto now = std::chrono::steady_clock::now();
      rebuild_endpoints(now);
      const auto wait = port_mapping_->renew_after > now ? (port_mapping_->renew_after - now)
                                                         : std::chrono::nanoseconds{std::chrono::seconds{60}};
      if (!dojio::effio::sleep(wait)) {
        return;
      }
      continue;
    }
    fail_streak = std::min(fail_streak + 1U, 4U);
    // Back off gently (30s, 60s, 120s, 240s, 480s) when router has no portmapper.
    const auto backoff = std::chrono::seconds{30U << fail_streak};
    if (!dojio::effio::sleep(backoff)) {
      return;
    }
  }
}

void detail::MagicsockImpl::close() {
  if (closed_) {
    return;
  }
  closed_ = true;
  if (port_mapping_.has_value()) {
    PortMapperOptions pm_opts;
    pm_opts.disable_upnp = options_.disable_upnp || env_flag_set("TAILPEER_DISABLE_UPNP");
    release_port_mapping(*port_mapping_, pm_opts, resource_);
    port_mapping_.reset();
  }
  data_inbox_.close();
  derp_outbox_.close();
  for (auto& [id, waiter] : ping_waiters_) {
    (void)id;
    waiter->event.notify();
  }
  ping_waiters_.clear();
  pending_call_me_maybe_.clear();
  wake_timer();
  outstanding_.clear();
  stun_pending_.clear();
  disco_replay_index_.clear();
  disco_replay_order_.clear();
}

// ---------------------------------------------------------------------------
// Peers
// ---------------------------------------------------------------------------

void detail::MagicsockImpl::add_peer(NodePublic node, DiscoPublic disco) {
  const auto now = std::chrono::steady_clock::now();
  const auto it = peers_.find(node);
  if (it != peers_.end()) {
    if (it->second.disco != disco) {
      disco_index_.erase(it->second.disco.bytes());
      it->second.disco = disco;
      disco_index_[disco.bytes()] = node;
    }
    it->second.last_send_ext = now;
    if (it->second.next_heartbeat == std::chrono::steady_clock::time_point::max()) {
      it->second.next_heartbeat = now + options_.heartbeat_interval;
    }
    wake_timer();
    return;
  }
  PeerState state(resource_);
  state.node = node;
  state.disco = disco;
  state.last_send_ext = now;
  state.next_probe = std::chrono::steady_clock::time_point::max();
  state.next_heartbeat = now + options_.heartbeat_interval;
  peers_.emplace(node, std::move(state));
  disco_index_[disco.bytes()] = node;
  if (!stun_servers_.empty() && next_stun_ == std::chrono::steady_clock::time_point::max()) {
    schedule_next_stun(now);
  }
  wake_timer();
}

void detail::MagicsockImpl::add_endpoint_mapping(const NodePublic& peer, dojio::Ipv6Endpoint endpoint, bool verified) {
  const auto existing = endpoint_index_.find(endpoint);
  if (existing != endpoint_index_.end()) {
    if (existing->second == peer) {
      return;
    }
    if (!verified) {
      // Never let an unverified 1-way packet steal an endpoint owned by a
      // DirectActive peer. A 2-way verified Pong (promote) may take over when a
      // NAT port is reused by a newer peer.
      const auto* owner = find_peer(existing->second);
      if (owner != nullptr && owner->state == PeerPathState::DirectActive && fresh(*owner) && owner->active &&
          to_v6(*owner->active) == endpoint) {
        return;
      }
    }
    existing->second = peer;
    return;
  }
  constexpr std::size_t k_max_endpoint_mappings = 4096U;
  constexpr std::size_t k_max_mappings_per_peer = k_max_candidates;
  if (endpoint_index_.size() >= k_max_endpoint_mappings) {
    return;
  }
  std::size_t peer_count = 0;
  for (const auto& [mapped_endpoint, mapped_peer] : endpoint_index_) {
    (void)mapped_endpoint;
    if (mapped_peer == peer) {
      peer_count += 1U;
    }
  }
  if (peer_count >= k_max_mappings_per_peer) {
    return;
  }
  endpoint_index_[endpoint] = peer;
}

void detail::MagicsockImpl::remove_peer(const NodePublic& node) {
  const auto it = peers_.find(node);
  if (it == peers_.end()) {
    return;
  }
  disco_index_.erase(it->second.disco.bytes());
  pending_call_me_maybe_.erase(node);
  if (const auto ps = peer_sockets_.find(node); ps != peer_sockets_.end()) {
    if (ps->second) {
      retired_peer_fds_.push_back(ps->second);
    }
    peer_sockets_.erase(ps);
  }
  for (auto ep = endpoint_index_.begin(); ep != endpoint_index_.end();) {
    if (ep->second == node) {
      ep = endpoint_index_.erase(ep);
    } else {
      ++ep;
    }
  }
  for (auto probe = outstanding_.begin(); probe != outstanding_.end();) {
    if (probe->second.peer == node) {
      probe = outstanding_.erase(probe);
    } else {
      ++probe;
    }
  }
  peers_.erase(it);
  wake_timer();
}

bool detail::MagicsockImpl::has_peer(const NodePublic& node) const { return peers_.find(node) != peers_.end(); }

detail::MagicsockImpl::PeerState* detail::MagicsockImpl::find_peer(const NodePublic& peer) {
  const auto it = peers_.find(peer);
  return it != peers_.end() ? &it->second : nullptr;
}

const detail::MagicsockImpl::PeerState* detail::MagicsockImpl::find_peer(const NodePublic& peer) const {
  const auto it = peers_.find(peer);
  return it != peers_.end() ? &it->second : nullptr;
}

void detail::MagicsockImpl::expire_disco_replays(std::chrono::steady_clock::time_point now) {
  while (!disco_replay_order_.empty() && now - disco_replay_order_.front().received_at > k_disco_replay_window) {
    disco_replay_index_.erase(disco_replay_order_.front().key);
    disco_replay_order_.pop_front();
  }
}

bool detail::MagicsockImpl::record_disco_nonce(const NodePublic& peer, const DiscoNonce& nonce,
                                               std::chrono::steady_clock::time_point now) {
  expire_disco_replays(now);
  const DiscoReplayKey key = make_disco_replay_key(peer, nonce);
  if (disco_replay_index_.find(key) != disco_replay_index_.end()) {
    return false;
  }
  while (disco_replay_index_.size() >= k_max_disco_replay_entries && !disco_replay_order_.empty()) {
    disco_replay_index_.erase(disco_replay_order_.front().key);
    disco_replay_order_.pop_front();
  }
  disco_replay_index_.emplace(key, now);
  disco_replay_order_.push_back(DiscoReplayEntry{key, now});
  return true;
}

bool detail::MagicsockImpl::fresh(const PeerState& state) const noexcept {
  return std::chrono::steady_clock::now() - state.last_pong <= options_.heartbeat_timeout;
}

bool detail::MagicsockImpl::endpoints_fresh(std::chrono::steady_clock::time_point now) const noexcept {
  if (stun_servers_.empty()) {
    return true;
  }
  return last_stun_ok_ != std::chrono::steady_clock::time_point::min() &&
         now - last_stun_ok_ <= options_.endpoints_fresh_duration;
}

bool detail::MagicsockImpl::any_peer_active(std::chrono::steady_clock::time_point now) const noexcept {
  for (const auto& [node, peer] : peers_) {
    (void)node;
    if (peer.state == PeerPathState::Probing) {
      return true;
    }
    if (options_.session_active_timeout <= std::chrono::nanoseconds{0} ||
        now - peer.last_send_ext <= options_.session_active_timeout) {
      return true;
    }
  }
  return false;
}

bool detail::MagicsockImpl::want_full_ping(const PeerState& state,
                                           std::chrono::steady_clock::time_point now) const noexcept {
  if (state.state != PeerPathState::DirectActive || !fresh(state)) {
    return true;
  }
  if (state.last_full_ping == std::chrono::steady_clock::time_point::min()) {
    return true;
  }
  if (state.active_latency <= options_.good_enough_latency) {
    return false;
  }
  return now - state.last_full_ping >= options_.upgrade_interval;
}

PeerPathState detail::MagicsockImpl::peer_state(const NodePublic& peer) const {
  const auto* state = find_peer(peer);
  return state != nullptr ? state->state : PeerPathState::NoPath;
}

bool detail::MagicsockImpl::has_direct_path(const NodePublic& peer) const {
  const auto* state = find_peer(peer);
  return state != nullptr && state->state == PeerPathState::DirectActive && fresh(*state);
}

std::optional<IpEndpoint> detail::MagicsockImpl::active_endpoint(const NodePublic& peer) const {
  const auto* state = find_peer(peer);
  return state != nullptr ? state->active : std::nullopt;
}

std::optional<std::uint16_t> detail::MagicsockImpl::udp4_port() const noexcept { return port4_; }
std::optional<std::uint16_t> detail::MagicsockImpl::udp6_port() const noexcept { return port6_; }

PmrVector<dojio::Ipv6Endpoint> detail::MagicsockImpl::endpoints() const { return endpoints_; }

// ---------------------------------------------------------------------------
// UDP receive loops and dispatch
// ---------------------------------------------------------------------------

void detail::MagicsockImpl::recv_loop(dojio::FileDescriptor fd) {
  PmrVector<std::uint8_t> buffer(static_cast<std::size_t>(k_magicsock_udp_buffer_size), resource_);
  while (!closed_) {
    auto received = dojio::effio::recv_from(fd, std::move(buffer));
    if (!received) {
      // Cancellation is the normal shutdown path (close() + Switch::cancel()).
      // Transient ICMP errors on unconnected UDP are soft; re-arm cleanly.
      if (closed_ || dojio::effio::check_cancelled()) {
        return;
      }
      if (!is_soft_udp_error(received.error())) {
        stats_.udp_recv_errors += 1U;
      }
      buffer = PmrVector<std::uint8_t>(static_cast<std::size_t>(k_magicsock_udp_buffer_size), resource_);
      continue;
    }
    if (closed_) {
      return;
    }
    const auto count = static_cast<std::size_t>(received->size);
    IpEndpoint source = received->peer;
    std::span<const std::uint8_t> payload(received->buffer.data(), count);
    if (options_.udp_nat_gateway.has_value()) {
      auto decoded = decode_nat_envelope(payload);
      if (!decoded) {
        buffer = std::move(received->buffer);
        buffer.resize(static_cast<std::size_t>(k_magicsock_udp_buffer_size));
        continue;
      }
      source = decoded->source;
      payload = decoded->payload;
    }
    if (!payload.empty()) {
      dispatch_udp(payload, source, fd);
    }
    // dojio uses size() as the receive length: restore the full datagram
    // capacity, otherwise the next recv_from would truncate to this datagram.
    buffer = std::move(received->buffer);
    buffer.resize(static_cast<std::size_t>(k_magicsock_udp_buffer_size));
  }
}

void detail::MagicsockImpl::dispatch_udp(std::span<const std::uint8_t> packet, const IpEndpoint& source,
                                         dojio::FileDescriptor recv_fd) {
  stats_.udp_packets_received += 1U;
  if (starts_with_disco_magic(packet)) {
    handle_disco_udp(packet, source, recv_fd);
    return;
  }
  if (is_stun_binding_response(packet)) {
    handle_stun_packet(packet, source);
    return;
  }
  handle_data_udp(packet, source);
}

void detail::MagicsockImpl::handle_data_udp(std::span<const std::uint8_t> packet, const IpEndpoint& source) {
  stats_.data_packets_received += 1U;
  const auto it = endpoint_index_.find(to_v6(source));
  if (it == endpoint_index_.end()) {
    return; // unknown source: drop silently (like WireGuard's unknown receiver index)
  }
  data_inbox_.push(MagicsockPacket{it->second, PmrVector<std::uint8_t>(packet.begin(), packet.end(), resource_)});
}

// ---------------------------------------------------------------------------
// Disco
// ---------------------------------------------------------------------------

void detail::MagicsockImpl::handle_disco_udp(std::span<const std::uint8_t> packet, const IpEndpoint& source,
                                             dojio::FileDescriptor recv_fd) {
  if (packet.size() < 62U) {
    return;
  }
  KeyBytes sender_bytes{};
  std::copy(packet.begin() + 6, packet.begin() + 38, sender_bytes.begin());
  const auto node_it = disco_index_.find(sender_bytes);
  if (node_it == disco_index_.end()) {
    return; // disco from an unknown peer
  }
  const NodePublic peer = node_it->second;
  const auto envelope = decode_disco_envelope(disco_private_, DiscoPublic{sender_bytes}, packet, resource_);
  if (!envelope) {
    return;
  }
  if (!record_disco_nonce(peer, envelope->nonce, std::chrono::steady_clock::now())) {
    stats_.disco_replays_dropped += 1U;
    return;
  }
  handle_disco_message(peer, envelope->plaintext, source, recv_fd);
}

void detail::MagicsockImpl::handle_derp_packet(const NodePublic& peer, PmrVector<std::uint8_t> payload) {
  // 6 magic bytes + 32 sender key + 24 nonce: the shortest valid Disco envelope.
  if (closed_ || payload.size() < 62U || !starts_with_disco_magic(payload)) {
    return;
  }
  const auto* message = find_peer(peer);
  if (message == nullptr) {
    return;
  }
  const DiscoPublic disco = message->disco;
  KeyBytes sender_bytes{};
  std::copy(payload.begin() + 6, payload.begin() + 38, sender_bytes.begin());
  if (DiscoPublic{sender_bytes} != disco) {
    return;
  }
  const auto envelope = decode_disco_envelope(disco_private_, disco, payload, resource_);
  if (!envelope) {
    return;
  }
  if (!record_disco_nonce(peer, envelope->nonce, std::chrono::steady_clock::now())) {
    stats_.disco_replays_dropped += 1U;
    return;
  }
  handle_disco_message(peer, envelope->plaintext, std::nullopt);
}

void detail::MagicsockImpl::handle_disco_message(NodePublic peer, std::span<const std::uint8_t> plaintext,
                                                 std::optional<IpEndpoint> udp_source, dojio::FileDescriptor recv_fd) {
  if (plaintext.size() < 2U) {
    return;
  }
  switch (plaintext[0]) {
  case k_disco_ping: {
    const auto ping = decode_disco_ping(plaintext);
    if (ping) {
      on_disco_ping(peer, *ping, udp_source, recv_fd);
    }
    return;
  }
  case k_disco_pong: {
    const auto pong = decode_disco_pong(plaintext);
    if (pong) {
      on_disco_pong(peer, *pong, udp_source, recv_fd);
    }
    return;
  }
  case k_disco_call_me_maybe: {
    const auto message = decode_disco_call_me_maybe(plaintext, resource_);
    if (message) {
      on_disco_call_me_maybe(peer, *message);
    }
    return;
  }
  default:
    return;
  }
}

void detail::MagicsockImpl::on_disco_ping(const NodePublic& peer, const DiscoPing& ping,
                                          const std::optional<IpEndpoint>& udp_source, dojio::FileDescriptor recv_fd) {
  if (ping.sender != peer) {
    return;
  }
  stats_.disco_pings_received += 1U;
  detail::log(LogLevel::Debug, "magicsock: Disco Ping received from peer {}{}", peer.to_string(),
              udp_source ? fmt::format(" via {}", endpoint_to_string(*udp_source)) : std::string(" over DERP"));
  auto* found = find_peer(peer);
  if (found == nullptr) {
    return;
  }
  const DiscoPublic disco = found->disco;

  // A direct Ping proves the sender's source endpoint reaches us: record it as
  // a candidate and punch back if we have no direct path yet OR if the peer
  // appears to have roamed to a new NAT mapping.
  if (udp_source && is_valid_candidate_endpoint(*udp_source)) {
    const dojio::Ipv6Endpoint source6 = to_v6(*udp_source);
    add_endpoint_mapping(peer, source6);
    auto* state = find_peer(peer);
    if (state == nullptr) {
      return;
    }
    const auto existing = std::find(state->candidates.begin(), state->candidates.end(), source6);
    if (existing != state->candidates.end()) {
      state->candidates.erase(existing);
    }
    state->candidates.insert(state->candidates.begin(), source6);
    if (state->candidates.size() > k_max_candidates) {
      state->candidates.pop_back();
    }
    const bool not_direct = state->state != PeerPathState::DirectActive || !fresh(*state);
    const bool roamed_source = state->active.has_value() && *state->active != *udp_source;
    if (not_direct || roamed_source) {
      // Rate-limit ping-backs per (peer, source_endpoint) to prevent dual-stack
      // or multi-homed ping-ping amplification loops (matches tailscale's
      // discoPingInterval gate in handlePingLocked).
      const auto now = std::chrono::steady_clock::now();
      const auto min_gap = std::min<std::chrono::nanoseconds>(options_.disco_ping_interval, std::chrono::seconds{1});
      const auto pb_it = state->last_ping_back.find(source6);
      const bool ping_back_allowed = pb_it == state->last_ping_back.end() || (now - pb_it->second >= min_gap);
      if (ping_back_allowed) {
        if (state->last_ping_back.size() >= k_max_candidates * 2U) {
          state->last_ping_back.clear();
        }
        state->last_ping_back[source6] = now;
        // Punch back immediately on the observed source (and matching recv_fd if
        // received on a dedicated/birthday socket) so staggered punches and NAT
        // rebinds converge in 1 RTT.
        send_ping(peer, source6, false, 0U, recv_fd);
      }
      const auto* probing = find_peer(peer);
      if (probing != nullptr && probing->state == PeerPathState::NoPath) {
        start_probing(peer);
      }
    }
  }

  auto buffer = acquire_send_buffer();
  const dojio::Ipv6Endpoint reported = udp_source ? to_v6(*udp_source) : dojio::Ipv6Endpoint{};
  if (!encode_disco_pong_into(buffer, disco_private_, disco, ping.tx_id, reported)) {
    release_send_buffer(std::move(buffer));
    return;
  }
  stats_.disco_pongs_sent += 1U;
  if (udp_source) {
    send_udp(std::move(buffer), *udp_source, recv_fd);
    return;
  }
  derp_outbox_.push(MagicsockDerpOutbound{peer, std::move(buffer)});
}

void detail::MagicsockImpl::on_disco_pong(const NodePublic& peer, const DiscoPong& pong,
                                          const std::optional<IpEndpoint>& udp_source, dojio::FileDescriptor recv_fd) {
  stats_.disco_pongs_received += 1U;
  detail::log(LogLevel::Debug, "magicsock: Disco Pong received from peer {}{}", peer.to_string(),
              udp_source ? fmt::format(" via {}", endpoint_to_string(*udp_source)) : std::string(" over DERP"));
  const auto probe_it = outstanding_.find(pong.tx_id);
  if (probe_it == outstanding_.end() || probe_it->second.peer != peer) {
    return;
  }
  const auto now = std::chrono::steady_clock::now();
  const auto latency = now - probe_it->second.started;
  const bool is_heartbeat = probe_it->second.is_heartbeat;
  const std::uint64_t waiter_id = probe_it->second.waiter_id;
  const dojio::FileDescriptor probe_fd = probe_it->second.reply_fd;
  outstanding_.erase(probe_it);

  // Notify an explicit disco_ping() caller regardless of direct vs DERP path.
  if (waiter_id != 0U) {
    if (const auto wit = ping_waiters_.find(waiter_id); wit != ping_waiters_.end()) {
      auto waiter = wit->second;
      if (!waiter->done) {
        waiter->done = true;
        waiter->result.latency = latency;
        waiter->result.direct_endpoint = udp_source;
        waiter->result.via_derp = !udp_source.has_value();
        waiter->event.notify();
      }
    }
  }

  // A Pong relayed over DERP proves nothing about direct UDP reachability and
  // carries no trustworthy source endpoint: never promote or refresh from it.
  if (!udp_source) {
    return;
  }
  auto* state = find_peer(peer);
  if (state == nullptr) {
    return;
  }
  const IpEndpoint observed = *udp_source;
  if (!can_reach(observed) || !is_valid_candidate_endpoint(observed)) {
    return;
  }
  const dojio::FileDescriptor winning_fd = recv_fd ? recv_fd : probe_fd;
  if (state->state == PeerPathState::DirectActive && fresh(*state) && state->active) {
    if (*state->active == observed) {
      state->last_pong = now;
      state->active_latency = latency;
    } else if (state->active_not_in_cmm || is_heartbeat ||
               is_better_path(observed, latency, *state->active, state->active_latency)) {
      promote(*state, observed, latency, winning_fd);
    }
    return;
  }
  promote(*state, observed, latency, winning_fd);
}

void detail::MagicsockImpl::on_disco_call_me_maybe(const NodePublic& peer, const DiscoCallMeMaybe& message) {
  stats_.call_me_maybe_received += 1U;
  auto* state = find_peer(peer);
  if (state == nullptr) {
    return;
  }
  const auto now = std::chrono::steady_clock::now();
  state->last_send_ext = now;
  if (state->next_heartbeat == std::chrono::steady_clock::time_point::max()) {
    state->next_heartbeat = now + options_.heartbeat_interval;
  }
  detail::log(LogLevel::Debug, "magicsock: CallMeMaybe <- peer {} with {} endpoint(s)", peer.to_string(),
              message.endpoints.size());

  // Refresh the peer's candidate list. If the peer's new CallMeMaybe no longer
  // includes our currently active endpoint (e.g. NAT port rebind or restart),
  // clear the stale latency advantage so the first live candidate Pong wins
  // immediately rather than losing a 1% latency comparison against a dead port.
  PmrVector<dojio::Ipv6Endpoint> next(resource_);
  bool active_still_advertised = false;
  if (state->active) {
    const dojio::Ipv6Endpoint active6 = to_v6(*state->active);
    for (const auto& endpoint : message.endpoints) {
      if (same_ipv6_endpoint(endpoint, active6)) {
        active_still_advertised = true;
        break;
      }
    }
    if (active_still_advertised) {
      state->active_not_in_cmm = false;
      next.push_back(active6);
    } else {
      state->active_not_in_cmm = true;
      state->active_latency = std::chrono::nanoseconds::max();
    }
  }
  for (const auto& endpoint : message.endpoints) {
    if (next.size() >= k_max_candidates) {
      break;
    }
    if (!is_valid_candidate_endpoint(to_ip_endpoint(endpoint))) {
      continue;
    }
    if (!contains_endpoint(next, endpoint)) {
      next.push_back(endpoint);
    }
  }
  state->candidates = std::move(next);

  if (state->state == PeerPathState::DirectActive && fresh(*state)) {
    // Match tailscale handleCallMeMaybe: even if we think our path is active,
    // the peer explicitly asked us to open/refresh the UDP path (e.g. after a
    // peer restart or NAT rebind). Ping back without bouncing CallMeMaybe.
    discover_peer(peer, now, false);
    return;
  }
  start_probing(peer);
}

void detail::MagicsockImpl::enqueue_call_me_maybe(const NodePublic& peer, std::chrono::steady_clock::time_point now) {
  if (closed_ || find_peer(peer) == nullptr) {
    return;
  }
  if (endpoints_fresh(now)) {
    pending_call_me_maybe_.erase(peer);
    send_call_me_maybe_now(peer);
    return;
  }
  // Endpoints are stale (>27s) or initial STUN hasn't completed yet: run a
  // fresh STUN burst first so we advertise a live NAT mapping instead of an
  // expired port, bounded by a short grace deadline for UDP-blocked networks.
  const auto grace = std::min<std::chrono::nanoseconds>(k_cmm_stun_grace, options_.stun_timeout);
  const auto deadline = now + grace;
  const auto existing = pending_call_me_maybe_.find(peer);
  if (existing == pending_call_me_maybe_.end() || deadline < existing->second) {
    pending_call_me_maybe_[peer] = deadline;
  }
  if (stun_burst_remaining_ == 0U && next_stun_burst_ == std::chrono::steady_clock::time_point::max()) {
    start_stun_burst(now);
  }
  wake_timer();
}

void detail::MagicsockImpl::send_call_me_maybe_now(const NodePublic& peer) {
  if (closed_) {
    return;
  }
  const auto* state = find_peer(peer);
  if (state == nullptr) {
    return;
  }
  const DiscoPublic disco = state->disco;
  detail::log(LogLevel::Debug, "magicsock: CallMeMaybe -> peer {} with {} local endpoint(s)", peer.to_string(),
              endpoints_.size());
  auto buffer = acquire_send_buffer();
  if (!encode_disco_call_me_maybe_into(buffer, disco_private_, disco, endpoints_, resource_)) {
    release_send_buffer(std::move(buffer));
    return;
  }
  stats_.call_me_maybe_sent += 1U;
  derp_outbox_.push(MagicsockDerpOutbound{peer, std::move(buffer)});
}

void detail::MagicsockImpl::flush_pending_call_me_maybe(std::chrono::steady_clock::time_point now, bool force_all) {
  if (pending_call_me_maybe_.empty()) {
    return;
  }
  PmrVector<NodePublic> ready(resource_);
  for (const auto& [peer, deadline] : pending_call_me_maybe_) {
    if (force_all || now >= deadline) {
      ready.push_back(peer);
    }
  }
  for (const auto& peer : ready) {
    pending_call_me_maybe_.erase(peer);
    send_call_me_maybe_now(peer);
  }
}

void detail::MagicsockImpl::send_call_me_maybe(const NodePublic& peer) {
  enqueue_call_me_maybe(peer, std::chrono::steady_clock::now());
}

void detail::MagicsockImpl::advertise_endpoints() {
  // Snapshot peers because enqueue_call_me_maybe may trigger a STUN send_to
  // which suspends the fiber.
  const auto now = std::chrono::steady_clock::now();
  PmrVector<NodePublic> targets(resource_);
  targets.reserve(peers_.size());
  for (const auto& [node, state] : peers_) {
    (void)state;
    targets.push_back(node);
  }
  for (const auto& node : targets) {
    if (closed_) {
      return;
    }
    send_call_me_maybe_now(node);
  }
  flush_pending_call_me_maybe(now, true);
}

// ---------------------------------------------------------------------------
// Probing, discovery, promotion, heartbeat (the path state machine)
// ---------------------------------------------------------------------------

void detail::MagicsockImpl::discover_peer(const NodePublic& peer, std::chrono::steady_clock::time_point now,
                                          bool send_cmm) {
  if (closed_) {
    return;
  }
  auto* state = find_peer(peer);
  if (state == nullptr) {
    return;
  }
  state->last_full_ping = now;
  PmrVector<dojio::Ipv6Endpoint> candidates(state->candidates.begin(), state->candidates.end(), resource_);

  std::uint32_t sent = 0;
  for (const auto& candidate : candidates) {
    if (sent >= k_max_probe_candidates) {
      break;
    }
    if (find_peer(peer) == nullptr) {
      return;
    }
    const IpEndpoint target = to_ip_endpoint(candidate);
    if (!can_reach(target) || !is_valid_candidate_endpoint(target)) {
      continue;
    }
    detail::log(LogLevel::Debug, "magicsock: Disco discovery Ping -> {} (peer {})", endpoint_to_string(target),
                peer.to_string());
    send_ping(peer, candidate);
    sent += 1U;
  }
  if (send_cmm && !closed_ && find_peer(peer) != nullptr) {
    // Pinhole-first ordering (matching tailscale sendDiscoPingsLocked): UDP
    // Pings were just sent to open our local firewall/NAT; now tell the peer to
    // call us back (refreshing STUN first if stale). Also covers blind
    // CallMeMaybe when we know none of the peer's endpoints yet.
    enqueue_call_me_maybe(peer, std::chrono::steady_clock::now());
  }
  auto* after = find_peer(peer);
  if (after != nullptr && after->state != PeerPathState::DirectActive) {
    after->failed_discovery_cycles += 1U;
    maybe_hard_nat_probe(peer, std::chrono::steady_clock::now());
  }
}

std::optional<dojio::Ipv4Endpoint>
detail::MagicsockImpl::primary_peer_ipv4_candidate(const PeerState& state) const noexcept {
  std::optional<dojio::Ipv4Endpoint> loopback_fallback;
  for (const auto& ep6 : state.candidates) {
    const IpEndpoint ep = to_ip_endpoint(ep6);
    const auto* v4 = std::get_if<dojio::Ipv4Endpoint>(&ep);
    if (v4 == nullptr || !is_valid_candidate_endpoint(ep)) {
      continue;
    }
    const bool is_loopback = ((v4->address >> 24U) & 0xFFU) == 127U;
    if (is_loopback) {
      if (!loopback_fallback.has_value() &&
          (options_.udp_nat_gateway.has_value() || mapping_varies_by_dest_ip_.value_or(false))) {
        loopback_fallback = *v4;
      }
      continue;
    }
    return *v4;
  }
  return loopback_fallback;
}

void detail::MagicsockImpl::maybe_hard_nat_probe(const NodePublic& peer, std::chrono::steady_clock::time_point now) {
  if (closed_ || options_.disable_hard_nat_probing || !fd4_) {
    return;
  }
  auto* state = find_peer(peer);
  if (state == nullptr || state->state == PeerPathState::DirectActive) {
    return;
  }
  // Stage A (low-noise sequential/stride prediction): runs immediately after
  // the first failed rapid-probe cycle (cycle 1), because a Cone peer talking
  // to a remote Symmetric-NAT peer has mapping_varies_by_dest_ip == false yet
  // is the side whose sequential probes open the cone pinhole.
  // Stage B (bounded Birthday-Paradox probing): runs on cycle >= 2, subject to
  // per-peer cooldown and global concurrency limit (1 active burst at a time).
  if (state->failed_discovery_cycles < 1U) {
    return;
  }
  const auto base_v4 = primary_peer_ipv4_candidate(*state);
  if (!base_v4) {
    return;
  }
  if (state->failed_discovery_cycles == 1U) {
    detail::log(LogLevel::Debug, "magicsock: starting Stage-A sequential hard-NAT probe toward {} (delta={})",
                endpoint_to_string(*base_v4), observed_port_delta_);
    send_sequential_hard_nat_probes(peer, *base_v4);
    return;
  }
  // Stage B (bounded Birthday-Paradox probing): runs on cycle >= 3, subject to
  // per-peer cooldown and global concurrency limit (1 active burst at a time).
  if (birthday_probe_active_ || switch_ == nullptr || options_.birthday_probe_sockets == 0U) {
    return;
  }
  if (state->last_hard_nat_probe != std::chrono::steady_clock::time_point::min() &&
      now - state->last_hard_nat_probe < options_.hard_nat_probe_cooldown) {
    return;
  }
  state->last_hard_nat_probe = now;
  birthday_probe_active_ = true;
  pending_birthday_probe_ = std::make_pair(peer, *base_v4);
  wake_timer();
}

void detail::MagicsockImpl::send_sequential_hard_nat_probes(const NodePublic& peer, dojio::Ipv4Endpoint base_v4) {
  std::vector<std::uint16_t> ports;
  ports.reserve(k_max_sequential_probes);
  const auto add_port = [&ports, base_port = base_v4.port](std::int32_t candidate) {
    if (ports.size() >= k_max_sequential_probes) {
      return;
    }
    if (candidate < 1024 || candidate > 65535) {
      return;
    }
    const auto p = static_cast<std::uint16_t>(candidate);
    if (p == base_port || std::find(ports.begin(), ports.end(), p) != ports.end()) {
      return;
    }
    ports.push_back(p);
  };
  const std::int32_t base = static_cast<std::int32_t>(base_v4.port);
  const std::int32_t stride = std::max<std::int32_t>(1, static_cast<std::int32_t>(observed_port_delta_));
  for (std::int32_t step = 1; step <= 8; step += 1) {
    add_port(base + step * stride);
  }
  for (std::int32_t step = 1; step <= 4; step += 1) {
    add_port(base - step * stride);
  }
  if (stride > 1) {
    for (std::int32_t step = 1; step <= 4; step += 1) {
      add_port(base + step);
    }
  }
  for (const std::uint16_t port : ports) {
    if (closed_) {
      return;
    }
    const auto* state = find_peer(peer);
    if (state == nullptr || state->state == PeerPathState::DirectActive) {
      return;
    }
    stats_.hard_nat_probes_sent += 1U;
    send_ping(peer, to_v6(dojio::Ipv4Endpoint{base_v4.address, port}));
  }
}

void detail::MagicsockImpl::run_birthday_probe(const dojio::SharedValue<MagicsockImpl>& self, NodePublic peer,
                                               dojio::Ipv4Endpoint base_v4) {
  struct ActiveGuard {
    bool& flag;
    ~ActiveGuard() { flag = false; }
  } active_guard{birthday_probe_active_};

  const std::uint32_t socket_count = std::min(options_.birthday_probe_sockets, k_max_birthday_sockets);
  if (socket_count == 0U || closed_) {
    return;
  }

  // When running through the userspace NAT gateway test hook, all traffic goes
  // through fd4_ wrapped in the gateway envelope; send bounded random-port pings.
  if (options_.udp_nat_gateway.has_value()) {
    for (std::uint32_t i = 0; i < socket_count && !closed_; i += 1U) {
      const auto* state = find_peer(peer);
      if (state == nullptr || state->state == PeerPathState::DirectActive) {
        return;
      }
      const std::uint16_t port = random_ephemeral_port();
      stats_.hard_nat_probes_sent += 1U;
      send_ping(peer, to_v6(dojio::Ipv4Endpoint{base_v4.address, port}));
    }
    return;
  }

  struct BirthdayProbeContext {
    std::vector<dojio::FileDescriptor> pool;
    NodePublic peer{};
    dojio::FileDescriptor promoted_fd{};
  };
  auto ctx = dojio::SharedValue<BirthdayProbeContext>::make_with_allocator(resource_);
  ctx->peer = peer;
  ctx->pool.reserve(socket_count);
  for (std::uint32_t i = 0; i < socket_count; i += 1U) {
    auto created =
        dojio::create_socket(dojio::AddressFamily::Inet, dojio::SocketType::Dgram, dojio::SocketProtocol::Udp,
                             dojio::SocketFlag::NonBlock | dojio::SocketFlag::CloExec);
    if (!created) {
      break;
    }
    if (!dojio::effio::bind(*created, dojio::Ipv4Endpoint{0U, 0U})) {
      static_cast<void>(::close(created->value()));
      continue;
    }
    ctx->pool.push_back(*created);
  }
  if (ctx->pool.empty()) {
    return;
  }

  const auto window = options_.birthday_probe_window;
  dojio::effio::Switch::run([self, ctx, base_v4, window](dojio::effio::Switch& probe_sw) {
    dojio::effio::Switch* probe_sw_ptr = &probe_sw;
    for (const dojio::FileDescriptor pfd : ctx->pool) {
      probe_sw.fork([self, ctx, pfd, probe_sw_ptr] {
        PmrVector<std::uint8_t> buf(static_cast<std::size_t>(k_magicsock_udp_buffer_size), self->resource_);
        while (!self->closed_ && !probe_sw_ptr->is_cancelled()) {
          auto recvd = dojio::effio::recv_from(pfd, std::move(buf));
          if (!recvd) {
            return;
          }
          const std::span<const std::uint8_t> payload(recvd->buffer.data(), static_cast<std::size_t>(recvd->size));
          if (!payload.empty() && starts_with_disco_magic(payload)) {
            self->handle_disco_udp(payload, recvd->peer, pfd);
            const auto* st = self->find_peer(ctx->peer);
            if (st != nullptr && st->state == PeerPathState::DirectActive) {
              const auto ps = self->peer_sockets_.find(ctx->peer);
              if (ps != self->peer_sockets_.end() && ps->second == pfd) {
                ctx->promoted_fd = pfd;
              }
              probe_sw_ptr->cancel();
              return;
            }
          }
          buf = std::move(recvd->buffer);
          buf.resize(static_cast<std::size_t>(k_magicsock_udp_buffer_size));
        }
      });
    }

    probe_sw.fork([self, ctx, base_v4, window, probe_sw_ptr] {
      for (const dojio::FileDescriptor pfd : ctx->pool) {
        if (self->closed_ || probe_sw_ptr->is_cancelled()) {
          return;
        }
        const auto* st = self->find_peer(ctx->peer);
        if (st == nullptr || st->state == PeerPathState::DirectActive) {
          probe_sw_ptr->cancel();
          return;
        }
        const std::uint16_t target_port = random_ephemeral_port();
        self->stats_.hard_nat_probes_sent += 1U;
        self->send_ping(ctx->peer, to_v6(dojio::Ipv4Endpoint{base_v4.address, target_port}), false, 0U, pfd);
      }
      if (dojio::effio::sleep(window)) {
        probe_sw_ptr->cancel();
      }
    });
  });

  // Close every non-winning temporary socket immediately; the winning socket
  // (if any) is now owned by peer_sockets_[peer] and gets a permanent recv_loop.
  const dojio::FileDescriptor promoted_fd = ctx->promoted_fd;
  for (const dojio::FileDescriptor pfd : ctx->pool) {
    if (pfd != promoted_fd) {
      static_cast<void>(::close(pfd.value()));
    }
  }
  if (promoted_fd && !closed_ && switch_ != nullptr) {
    grow_udp_socket_buffers(promoted_fd);
    switch_->fork([self, promoted_fd] { self->recv_loop(promoted_fd); });
  }
}

void detail::MagicsockImpl::start_probing(const NodePublic& peer) {
  auto* state = find_peer(peer);
  if (state == nullptr || closed_) {
    return;
  }
  const auto now = std::chrono::steady_clock::now();
  state->state = PeerPathState::Probing;
  state->probe_rounds_left = options_.probe_rounds;
  state->last_full_ping = now;
  if (state->next_heartbeat == std::chrono::steady_clock::time_point::max()) {
    state->next_heartbeat = now + options_.heartbeat_interval;
  }
  detail::log(LogLevel::Debug, "magicsock: path to peer {} -> Probing ({} candidate endpoint(s), {} rounds)",
              peer.to_string(), state->candidates.size(), options_.probe_rounds);
  wake_timer();
  probe_round(peer, now);
}

void detail::MagicsockImpl::probe_round(const NodePublic& peer, std::chrono::steady_clock::time_point now) {
  if (closed_) {
    return;
  }
  auto* state = find_peer(peer);
  if (state == nullptr || state->state != PeerPathState::Probing || state->probe_rounds_left == 0U) {
    return;
  }
  state->probe_rounds_left -= 1U;
  // Arm the next round before sending: sending suspends this fiber, and the
  // timer fiber must not re-enter the round while it is parked.
  state->next_probe = now + options_.probe_interval;
  const std::uint32_t round = options_.probe_rounds - state->probe_rounds_left;
  // Snapshot the candidates: sending suspends the fiber and a concurrent
  // CallMeMaybe may replace the peer's list meanwhile.
  PmrVector<dojio::Ipv6Endpoint> candidates(state->candidates.begin(), state->candidates.end(), resource_);

  std::uint32_t sent = 0;
  for (const auto& candidate : candidates) {
    if (sent >= k_max_probe_candidates) {
      break;
    }
    if (find_peer(peer) == nullptr) {
      return;
    }
    const IpEndpoint target = to_ip_endpoint(candidate);
    if (!can_reach(target) || !is_valid_candidate_endpoint(target)) {
      detail::log(LogLevel::Debug, "magicsock: skipping candidate {} (unreachable or invalid)",
                  endpoint_to_string(target));
      continue;
    }
    detail::log(LogLevel::Debug, "magicsock: Disco Ping -> {} (round {}, peer {})", endpoint_to_string(target), round,
                peer.to_string());
    send_ping(peer, candidate);
    sent += 1U;
  }

  auto* current = find_peer(peer);
  if (current == nullptr || current->state != PeerPathState::Probing || current->probe_rounds_left > 0U) {
    return;
  }
  // Rapid burst exhausted without a Pong: leave Probing -> NoPath and trigger
  // hard-NAT port prediction if applicable. Heartbeat and traffic-driven
  // discovery continue retrying every disco_ping_interval.
  current->state = PeerPathState::NoPath;
  current->next_probe = std::chrono::steady_clock::time_point::max();
  current->failed_discovery_cycles += 1U;
  maybe_hard_nat_probe(peer, now);
}

void detail::MagicsockImpl::send_ping(const NodePublic& peer, dojio::Ipv6Endpoint target, bool is_heartbeat,
                                      std::uint64_t waiter_id, dojio::FileDescriptor override_fd) {
  const auto* state = find_peer(peer);
  if (state == nullptr || outstanding_.size() >= k_max_outstanding_probes) {
    return;
  }
  const DiscoPublic disco = state->disco;
  const DiscoTxId tx_id = random_tx_id();
  auto buffer = acquire_send_buffer();
  if (!encode_disco_ping_into(buffer, disco_private_, disco, node_public(), tx_id)) {
    release_send_buffer(std::move(buffer));
    return;
  }
  const IpEndpoint ip_target = to_ip_endpoint(target);
  const dojio::FileDescriptor fd = override_fd ? override_fd : socket_for_peer(peer, ip_target);
  ProbeEntry entry{};
  entry.peer = peer;
  entry.started = std::chrono::steady_clock::now();
  entry.waiter_id = waiter_id;
  entry.reply_fd = fd;
  entry.is_heartbeat = is_heartbeat;
  outstanding_.emplace(tx_id, entry);
  stats_.disco_pings_sent += 1U;
  send_udp(std::move(buffer), ip_target, fd);
}

void detail::MagicsockImpl::send_derp_ping(const NodePublic& peer, std::uint64_t waiter_id) {
  const auto* state = find_peer(peer);
  if (state == nullptr || outstanding_.size() >= k_max_outstanding_probes) {
    return;
  }
  const DiscoPublic disco = state->disco;
  const DiscoTxId tx_id = random_tx_id();
  auto buffer = acquire_send_buffer();
  if (!encode_disco_ping_into(buffer, disco_private_, disco, node_public(), tx_id)) {
    release_send_buffer(std::move(buffer));
    return;
  }
  ProbeEntry entry{};
  entry.peer = peer;
  entry.started = std::chrono::steady_clock::now();
  entry.waiter_id = waiter_id;
  entry.is_heartbeat = false;
  outstanding_.emplace(tx_id, entry);
  stats_.disco_pings_sent += 1U;
  derp_outbox_.push(MagicsockDerpOutbound{peer, std::move(buffer)});
}

Result<MagicsockDiscoPingResult> detail::MagicsockImpl::disco_ping(const dojio::SharedValue<MagicsockImpl>& self,
                                                                   const NodePublic& peer,
                                                                   std::chrono::nanoseconds timeout) {
  if (closed_) {
    return tl::unexpected(make_error(ErrorOpcode::Closed, "magicsock closed"));
  }
  auto* state = find_peer(peer);
  if (state == nullptr) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "unknown peer for disco_ping"));
  }
  const auto now = std::chrono::steady_clock::now();
  state->last_send_ext = now;
  if (state->next_heartbeat == std::chrono::steady_clock::time_point::max()) {
    state->next_heartbeat = now + options_.heartbeat_interval;
  }
  const std::uint64_t waiter_id = next_waiter_id_;
  next_waiter_id_ += 1U;
  auto waiter = dojio::SharedValue<DiscoPingWaiter>::make_with_allocator(resource_);
  ping_waiters_.emplace(waiter_id, waiter);
  struct WaiterGuard {
    PmrMap<std::uint64_t, dojio::SharedValue<DiscoPingWaiter>>& map;
    std::uint64_t id;
    ~WaiterGuard() { map.erase(id); }
  } guard{ping_waiters_, waiter_id};

  const bool direct_trusted = state->state == PeerPathState::DirectActive && fresh(*state) && state->active.has_value();
  if (direct_trusted) {
    send_ping(peer, to_v6(*state->active), false, waiter_id);
  } else {
    // Prefer direct UDP discovery first (matching tailscale ping): probe known
    // candidates and trigger CallMeMaybe, giving direct UDP a short head-start
    // before falling back to a DERP-relayed Disco Ping.
    PmrVector<dojio::Ipv6Endpoint> candidates(state->candidates.begin(), state->candidates.end(), resource_);
    std::uint32_t sent = 0;
    for (const auto& candidate : candidates) {
      if (sent >= k_max_probe_candidates) {
        break;
      }
      if (find_peer(peer) == nullptr) {
        break;
      }
      const IpEndpoint target = to_ip_endpoint(candidate);
      if (can_reach(target) && is_valid_candidate_endpoint(target)) {
        send_ping(peer, candidate, false, waiter_id);
        sent += 1U;
      }
    }
    enqueue_call_me_maybe(peer, now);

    const auto direct_grace = std::min<std::chrono::nanoseconds>(std::chrono::milliseconds{500}, timeout / 2);
    const auto grace_deadline = now + direct_grace;
    while (!waiter->done && !closed_ && std::chrono::steady_clock::now() < grace_deadline) {
      const auto* cur = find_peer(peer);
      if (cur != nullptr && cur->state == PeerPathState::DirectActive && cur->active.has_value()) {
        send_ping(peer, to_v6(*cur->active), false, waiter_id);
        break;
      }
      const auto step = std::min<std::chrono::nanoseconds>(std::chrono::milliseconds{25},
                                                           grace_deadline - std::chrono::steady_clock::now());
      static_cast<void>(dojio::effio::with_timeout(step, [self, waiter] {
        return wait_until(waiter->event, [self, waiter] { return waiter->done || self->closed_; });
      }));
    }
    if (!waiter->done && !closed_ && find_peer(peer) != nullptr) {
      const auto* cur = find_peer(peer);
      if (cur != nullptr && cur->state == PeerPathState::DirectActive && cur->active.has_value()) {
        send_ping(peer, to_v6(*cur->active), false, waiter_id);
      } else {
        send_derp_ping(peer, waiter_id);
      }
    }
  }

  const auto elapsed = std::chrono::steady_clock::now() - now;
  const auto remaining = elapsed < timeout ? (timeout - elapsed) : std::chrono::nanoseconds{1};
  auto waited = dojio::effio::with_timeout(remaining, [self, waiter] {
    return wait_until(waiter->event, [self, waiter] { return waiter->done || self->closed_; });
  });
  if (!waited) {
    if (closed_ || dojio::effio::check_cancelled()) {
      return tl::unexpected(make_error(ErrorOpcode::Cancelled, "disco_ping cancelled"));
    }
    return tl::unexpected(make_error(ErrorOpcode::Timeout, "disco_ping timed out"));
  }
  if (!*waited) {
    return tl::unexpected((*waited).error());
  }
  if (closed_ || !waiter->done) {
    return tl::unexpected(make_error(ErrorOpcode::Closed, "magicsock closed"));
  }
  return waiter->result;
}

void detail::MagicsockImpl::promote(PeerState& state, IpEndpoint observed, std::chrono::nanoseconds latency,
                                    dojio::FileDescriptor winning_fd) {
  const bool promoted = state.state != PeerPathState::DirectActive;
  const bool roamed = state.active.has_value() && *state.active != observed;
  if (promoted || roamed) {
    detail::log(LogLevel::Debug, "magicsock: {} for peer {}: DirectActive via {} (rtt={}us)",
                promoted ? "hole punched" : "direct path roamed", state.node.to_string(), endpoint_to_string(observed),
                std::chrono::duration_cast<std::chrono::microseconds>(latency).count());
  }
  const auto now = std::chrono::steady_clock::now();
  state.state = PeerPathState::DirectActive;
  state.active = observed;
  state.active_latency = latency;
  state.last_pong = now;
  state.last_send_ext = now;
  state.demoted_at = {};
  state.probe_rounds_left = 0U;
  state.failed_discovery_cycles = 0U;
  state.active_not_in_cmm = false;
  state.next_probe = std::chrono::steady_clock::time_point::max();
  state.next_heartbeat = now + options_.heartbeat_interval;
  if (winning_fd && winning_fd != fd4_ && winning_fd != fd6_) {
    const auto existing = peer_sockets_.find(state.node);
    if (existing != peer_sockets_.end() && existing->second && existing->second != winning_fd) {
      retired_peer_fds_.push_back(existing->second);
    }
    peer_sockets_[state.node] = winning_fd;
  } else if (winning_fd == fd4_ || winning_fd == fd6_) {
    const auto existing = peer_sockets_.find(state.node);
    if (existing != peer_sockets_.end()) {
      if (existing->second) {
        retired_peer_fds_.push_back(existing->second);
      }
      peer_sockets_.erase(existing);
    }
  }
  add_endpoint_mapping(state.node, to_v6(observed), true);
  wake_timer();
}

void detail::MagicsockImpl::heartbeat_tick(const NodePublic& peer, std::chrono::steady_clock::time_point now) {
  if (closed_) {
    return;
  }
  auto* state = find_peer(peer);
  if (state == nullptr) {
    return;
  }
  // Pause heartbeats once the peer session has been idle past sessionActiveTimeout,
  // matching tailscale/magicsock (re-armed immediately when send_packet or
  // CallMeMaybe arrives).
  if (options_.session_active_timeout > std::chrono::nanoseconds{0} &&
      now - state->last_send_ext > options_.session_active_timeout) {
    state->next_heartbeat = std::chrono::steady_clock::time_point::max();
    return;
  }

  // Arm the next tick first: sending suspends this fiber, and the timer fiber
  // must not re-enter the heartbeat while it is parked.
  state->next_heartbeat = now + options_.heartbeat_interval;
  if (state->state == PeerPathState::DirectActive && !fresh(*state)) {
    // Silence beyond trust duration (6.5s default): demote; DERP takes traffic.
    state->state = PeerPathState::Degraded;
    state->demoted_at = now;
    detail::log(LogLevel::Warn, "magicsock: direct path to peer {} went silent, falling back to DERP",
                peer.to_string());
  } else if (state->state == PeerPathState::Degraded && now - state->demoted_at > options_.heartbeat_timeout) {
    // Still no pong: drop the path entirely and rediscover.
    state->state = PeerPathState::NoPath;
    state->active.reset();
    state->active_latency = std::chrono::hours{1};
    state->next_probe = std::chrono::steady_clock::time_point::max();
    detail::log(LogLevel::Warn, "magicsock: direct path to peer {} lost, punching again", peer.to_string());
    discover_peer(peer, now, true);
    return;
  }
  state = find_peer(peer);
  if (state == nullptr) {
    return;
  }
  if ((state->state == PeerPathState::DirectActive || state->state == PeerPathState::Degraded) && state->active) {
    // Heartbeat: a Disco Ping on the direct path; the Pong refreshes last_pong.
    const dojio::Ipv6Endpoint target = to_v6(*state->active);
    send_ping(peer, target, true);
  }
  state = find_peer(peer);
  if (state == nullptr || closed_) {
    return;
  }
  if (want_full_ping(*state, now) && (state->last_full_ping == std::chrono::steady_clock::time_point::min() ||
                                      now - state->last_full_ping >= options_.disco_ping_interval)) {
    discover_peer(peer, now, true);
  }
}

void detail::MagicsockImpl::expire_probes(std::chrono::steady_clock::time_point now) {
  for (auto it = outstanding_.begin(); it != outstanding_.end();) {
    if (now - it->second.started >= options_.probe_timeout) {
      it = outstanding_.erase(it);
    } else {
      ++it;
    }
  }
}

void detail::MagicsockImpl::expire_stun_probes(std::chrono::steady_clock::time_point now) {
  for (auto it = stun_pending_.begin(); it != stun_pending_.end();) {
    if (now - it->second.started >= options_.stun_timeout) {
      it = stun_pending_.erase(it);
    } else {
      ++it;
    }
  }
}

std::chrono::steady_clock::time_point detail::MagicsockImpl::next_wakeup() const noexcept {
  auto next = std::chrono::steady_clock::time_point::max();
  for (const auto& [node, peer] : peers_) {
    (void)node;
    next = std::min(next, peer.next_heartbeat);
    if (peer.state == PeerPathState::Probing && peer.probe_rounds_left > 0U) {
      next = std::min(next, peer.next_probe);
    }
  }
  for (const auto& [peer, deadline] : pending_call_me_maybe_) {
    (void)peer;
    next = std::min(next, deadline);
  }
  for (const auto& [tx_id, probe] : outstanding_) {
    (void)tx_id;
    next = std::min(next, probe.started + options_.probe_timeout);
  }
  for (const auto& [tx_id, probe] : stun_pending_) {
    (void)tx_id;
    next = std::min(next, probe.started + options_.stun_timeout);
  }
  next = std::min(next, next_stun_);
  return std::min(next, next_stun_burst_);
}

void detail::MagicsockImpl::run_due_work(const dojio::SharedValue<MagicsockImpl>& self,
                                         std::chrono::steady_clock::time_point now) {
  expire_probes(now);
  expire_stun_probes(now);
  flush_pending_call_me_maybe(now, false);

  if (!stun_servers_.empty()) {
    if (stun_burst_remaining_ > 0U && now >= next_stun_burst_) {
      stun_burst_remaining_ -= 1U;
      next_stun_burst_ =
          stun_burst_remaining_ > 0U ? now + k_stun_burst_step : std::chrono::steady_clock::time_point::max();
      send_stun_requests(now);
    } else if (now >= next_stun_) {
      start_stun_burst(now);
    }
  }

  // Collect the due peers first: probing and heartbeat suspend the fiber (they
  // send UDP), and the peer map must not be walked across a suspension point.
  PmrVector<NodePublic> due(resource_);
  for (const auto& [node, peer] : peers_) {
    const bool heartbeat_due = peer.next_heartbeat <= now;
    const bool probe_due =
        peer.state == PeerPathState::Probing && peer.probe_rounds_left > 0U && peer.next_probe <= now;
    if (heartbeat_due || probe_due) {
      due.push_back(node);
    }
  }
  for (const auto& peer : due) {
    if (closed_) {
      return;
    }
    const auto* state = find_peer(peer);
    if (state == nullptr) {
      continue;
    }
    if (state->state == PeerPathState::Probing && state->probe_rounds_left > 0U && state->next_probe <= now) {
      probe_round(peer, now);
    }
    const auto* after_probe = find_peer(peer);
    if (after_probe != nullptr && after_probe->next_heartbeat <= now) {
      heartbeat_tick(peer, now);
    }
  }
  if (pending_birthday_probe_.has_value() && !closed_ && switch_ != nullptr) {
    const auto [bp_peer, bp_base] = *pending_birthday_probe_;
    pending_birthday_probe_.reset();
    detail::log(LogLevel::Debug, "magicsock: starting Stage-B birthday-paradox hard-NAT probe toward {} ({} sockets)",
                endpoint_to_string(bp_base), std::min(options_.birthday_probe_sockets, k_max_birthday_sockets));
    switch_->fork([self, bp_peer, bp_base] { self->run_birthday_probe(self, bp_peer, bp_base); });
  }
}

bool detail::MagicsockImpl::wait_for_work(const dojio::SharedValue<MagicsockImpl>& self,
                                          std::chrono::nanoseconds wait) {
  const std::uint64_t seen = timer_event_.generation();
  // Clamp the wait: next_wakeup() returns time_point::max() when no peer/probe/
  // STUN deadline is armed; passing a ~292-year duration to with_timeout would
  // overflow time_point arithmetic. Re-evaluation after the clamp is cheap.
  constexpr auto k_max_timer_wait = std::chrono::seconds{10};
  const auto bounded = std::min(std::max(wait, k_min_timer_tick), std::chrono::nanoseconds{k_max_timer_wait});
  static_cast<void>(dojio::effio::with_timeout(bounded, [self, seen] { return self->timer_event_.wait_since(seen); }));
  return closed_ || dojio::effio::check_cancelled();
}

void detail::MagicsockImpl::timer_loop(const dojio::SharedValue<MagicsockImpl>& self) {
  while (!closed_) {
    const auto now = std::chrono::steady_clock::now();
    run_due_work(self, now);
    if (closed_) {
      return;
    }
    const auto computed_at = std::chrono::steady_clock::now();
    const auto next = next_wakeup();
    const auto wait = next > computed_at ? next - computed_at : std::chrono::nanoseconds{0};
    if (wait_for_work(self, wait)) {
      return;
    }
  }
}

// ---------------------------------------------------------------------------
// Sending
// ---------------------------------------------------------------------------

dojio::FileDescriptor detail::MagicsockImpl::socket_for(const IpEndpoint& target) const {
  if (std::holds_alternative<dojio::Ipv4Endpoint>(target)) {
    return fd4_;
  }
  return fd6_;
}

dojio::FileDescriptor detail::MagicsockImpl::socket_for_peer(const NodePublic& peer, const IpEndpoint& target) const {
  if (std::holds_alternative<dojio::Ipv4Endpoint>(target)) {
    if (const auto it = peer_sockets_.find(peer); it != peer_sockets_.end() && it->second) {
      return it->second;
    }
  }
  return socket_for(target);
}

bool detail::MagicsockImpl::can_reach(const IpEndpoint& target) const noexcept {
  return static_cast<bool>(socket_for(target));
}

void detail::MagicsockImpl::send_udp(PmrVector<std::uint8_t> packet, IpEndpoint target,
                                     dojio::FileDescriptor override_fd) {
  const dojio::FileDescriptor fd = override_fd ? override_fd : socket_for(target);
  if (!fd) {
    release_send_buffer(std::move(packet));
    return;
  }
  stats_.udp_packets_sent += 1U;
  if (options_.udp_nat_gateway.has_value()) {
    auto envelope = encode_nat_envelope(target, packet, resource_);
    release_send_buffer(std::move(packet));
    auto gateway_socket = socket_for(*options_.udp_nat_gateway);
    if (!gateway_socket) {
      release_send_buffer(std::move(envelope));
      return;
    }
    auto sent_gateway = dojio::effio::send_to(gateway_socket, std::move(envelope), *options_.udp_nat_gateway);
    if (sent_gateway) {
      release_send_buffer(std::move(sent_gateway->buffer));
      return;
    }
    if (closed_ || dojio::effio::check_cancelled()) {
      return;
    }
    if (!is_soft_udp_error(sent_gateway.error())) {
      stats_.udp_send_errors += 1U;
    }
    return;
  }
  auto sent = dojio::effio::send_to(fd, std::move(packet), target);
  if (sent) {
    release_send_buffer(std::move(sent->buffer));
    return;
  }
  if (closed_ || dojio::effio::check_cancelled()) {
    return; // shutdown, not a send error
  }
  if (is_soft_udp_error(sent.error())) {
    return;
  }
  stats_.udp_send_errors += 1U;
  if (stats_.udp_send_errors == 1U) {
    detail::log(LogLevel::Warn, "magicsock: direct UDP send failed: {}", dojio::detail::describe(sent.error()));
  }
}

void detail::MagicsockImpl::send_packet(const NodePublic& peer, PmrVector<std::uint8_t> payload) {
  if (closed_) {
    return;
  }
  const auto now = std::chrono::steady_clock::now();
  auto* state = find_peer(peer);
  if (state != nullptr) {
    state->last_send_ext = now;
    if (state->next_heartbeat == std::chrono::steady_clock::time_point::max()) {
      state->next_heartbeat = now + options_.heartbeat_interval;
      wake_timer();
    }
    if (!stun_servers_.empty() && next_stun_ == std::chrono::steady_clock::time_point::max()) {
      schedule_next_stun(now);
      wake_timer();
    }
  }
  if (state != nullptr && state->state == PeerPathState::DirectActive && fresh(*state) && state->active) {
    // Primary path: direct UDP hole-punched endpoint.
    const IpEndpoint target = *state->active;
    stats_.direct_sends += 1U;
    if (stats_.direct_sends == 1U) {
      detail::log(LogLevel::Info, "magicsock: tunnel data now flowing over the direct UDP path to {}",
                  endpoint_to_string(target));
    }
    send_udp(std::move(payload), target, socket_for_peer(peer, target));
    return;
  }
  if (state != nullptr && state->state == PeerPathState::DirectActive && !fresh(*state)) {
    state->state = PeerPathState::Degraded;
    state->demoted_at = now;
    detail::log(LogLevel::Warn, "magicsock: direct path trust expired for peer {}, falling back to DERP",
                peer.to_string());
  }
  if (options_.disable_derp_fallback) {
    stats_.derp_fallback_dropped += 1U;
  } else {
    stats_.derp_fallback_sends += 1U;
    if (stats_.derp_fallback_sends == 1U) {
      detail::log(LogLevel::Debug, "magicsock: no direct path yet to peer {}, tunnel data goes over the DERP relay",
                  peer.to_string());
    }
    derp_outbox_.push(MagicsockDerpOutbound{peer, std::move(payload)});
  }
  // Traffic-driven discovery (matching tailscale endpoint.send): actively try
  // to upgrade off DERP every disco_ping_interval whenever data is flowing.
  if (state != nullptr && (state->last_full_ping == std::chrono::steady_clock::time_point::min() ||
                           now - state->last_full_ping >= options_.disco_ping_interval)) {
    discover_peer(peer, now, true);
  }
}

Result<MagicsockPacket> detail::MagicsockImpl::recv_data() { return data_inbox_.pop(); }

Result<MagicsockDerpOutbound> detail::MagicsockImpl::recv_derp_outbound() { return derp_outbox_.pop(); }

PmrVector<std::uint8_t> detail::MagicsockImpl::acquire_send_buffer() {
  if (!send_free_.empty()) {
    PmrVector<std::uint8_t> buffer = std::move(send_free_.back());
    send_free_.pop_back();
    buffer.clear();
    return buffer;
  }
  return PmrVector<std::uint8_t>(resource_);
}

void detail::MagicsockImpl::release_send_buffer(PmrVector<std::uint8_t> buffer) {
  buffer.clear();
  if (send_free_.size() < k_max_send_buffers) {
    send_free_.push_back(std::move(buffer));
  }
}

// ---------------------------------------------------------------------------
// Endpoint gathering, EndpointTracker, and STUN
// ---------------------------------------------------------------------------

void detail::MagicsockImpl::discover_local_endpoints() {
  local_endpoints_.clear();
  if (options_.udp_nat_gateway.has_value()) {
    rebuild_endpoints(std::chrono::steady_clock::now());
    return;
  }
  ifaddrs* interfaces = nullptr;
  if (::getifaddrs(&interfaces) != 0) {
    return;
  }
  PmrVector<dojio::Ipv6Endpoint> routable(resource_);
  PmrVector<dojio::Ipv6Endpoint> loopbacks(resource_);
  for (ifaddrs* it = interfaces; it != nullptr; it = it->ifa_next) {
    if (it->ifa_addr == nullptr) {
      continue;
    }
    if ((it->ifa_flags & IFF_UP) == 0U || (it->ifa_flags & IFF_RUNNING) == 0U) {
      continue;
    }
    if (it->ifa_addr->sa_family == AF_INET && port4_) {
      const auto* in = reinterpret_cast<const sockaddr_in*>(it->ifa_addr);
      const std::uint32_t address = ntohl(in->sin_addr.s_addr);
      const IpEndpoint ep{dojio::Ipv4Endpoint{address, *port4_}};
      if (!is_valid_candidate_endpoint(ep)) {
        continue;
      }
      const dojio::Ipv6Endpoint ep6 = to_v6(ep);
      if (is_loopback_endpoint(ep6)) {
        if (!contains_endpoint(loopbacks, ep6)) {
          loopbacks.push_back(ep6);
        }
      } else if (!contains_endpoint(routable, ep6)) {
        routable.push_back(ep6);
      }
    } else if (it->ifa_addr->sa_family == AF_INET6 && port6_) {
      const auto* in6 = reinterpret_cast<const sockaddr_in6*>(it->ifa_addr);
      dojio::Ipv6Endpoint endpoint{};
      endpoint.address = std::bit_cast<std::array<std::uint8_t, 16>>(in6->sin6_addr);
      endpoint.port = *port6_;
      if (!is_valid_candidate_endpoint(IpEndpoint{endpoint})) {
        continue;
      }
      if (is_loopback_endpoint(endpoint)) {
        if (!contains_endpoint(loopbacks, endpoint)) {
          loopbacks.push_back(endpoint);
        }
      } else if (!contains_endpoint(routable, endpoint)) {
        routable.push_back(endpoint);
      }
    }
  }
  ::freeifaddrs(interfaces);

  for (const auto& ep : routable) {
    if (local_endpoints_.size() < k_max_candidates) {
      local_endpoints_.push_back(ep);
      detail::log(LogLevel::Debug, "magicsock: candidate local endpoint {}", endpoint_to_string(to_ip_endpoint(ep)));
    }
  }
  for (const auto& ep : loopbacks) {
    if (local_endpoints_.size() < k_max_candidates) {
      local_endpoints_.push_back(ep);
    }
  }
  rebuild_endpoints(std::chrono::steady_clock::now());
}

void detail::MagicsockImpl::record_reflexive_endpoint(dojio::Ipv6Endpoint endpoint,
                                                      std::chrono::steady_clock::time_point now) {
  // Remove expired entries first (EndpointTracker semantics).
  reflexive_cache_.erase(std::remove_if(reflexive_cache_.begin(), reflexive_cache_.end(),
                                        [now](const CachedReflexive& entry) { return now >= entry.expires; }),
                         reflexive_cache_.end());

  const auto until = now + k_endpoint_tracker_lifetime;
  const auto existing =
      std::find_if(reflexive_cache_.begin(), reflexive_cache_.end(),
                   [&endpoint](const CachedReflexive& entry) { return same_ipv6_endpoint(entry.endpoint, endpoint); });
  if (existing != reflexive_cache_.end()) {
    reflexive_cache_.erase(existing);
  }
  reflexive_cache_.insert(reflexive_cache_.begin(), CachedReflexive{endpoint, until});

  // Cap cached ports per IP address (k_endpoint_tracker_max_per_ip = 6) so old
  // NAT ports never crowd out fresh ones or local interfaces.
  std::size_t same_ip_count = 0;
  for (auto it = reflexive_cache_.begin(); it != reflexive_cache_.end();) {
    if (it->endpoint.address == endpoint.address) {
      same_ip_count += 1U;
      if (same_ip_count > k_endpoint_tracker_max_per_ip) {
        it = reflexive_cache_.erase(it);
        continue;
      }
    }
    ++it;
  }
  detail::log(LogLevel::Debug, "magicsock: reflexive endpoint {}", endpoint_to_string(to_ip_endpoint(endpoint)));
  rebuild_endpoints(now);
}

void detail::MagicsockImpl::update_mapping_variability(dojio::Ipv4Endpoint stun_server, dojio::Ipv4Endpoint mapped) {
  const std::uint64_t key =
      (static_cast<std::uint64_t>(stun_server.address) << 16U) | static_cast<std::uint64_t>(stun_server.port);
  stun_observations_[key] = mapped;
  if (stun_observations_.size() < 2U) {
    return;
  }
  bool varies = false;
  const dojio::Ipv4Endpoint first = stun_observations_.begin()->second;
  for (const auto& [srv_key, obs] : stun_observations_) {
    (void)srv_key;
    if (obs.address != first.address || obs.port != first.port) {
      varies = true;
      if (obs.address == first.address) {
        const std::uint16_t diff = obs.port > first.port ? static_cast<std::uint16_t>(obs.port - first.port)
                                                         : static_cast<std::uint16_t>(first.port - obs.port);
        if (diff >= 1U && diff <= 64U) {
          observed_port_delta_ = diff;
        }
      }
      break;
    }
  }
  if (!mapping_varies_by_dest_ip_.has_value() || *mapping_varies_by_dest_ip_ != varies) {
    mapping_varies_by_dest_ip_ = varies;
    detail::log(LogLevel::Debug, "magicsock: NAT MappingVariesByDestIP={} (observed_delta={})",
                varies ? "true (symmetric/hard NAT)" : "false (endpoint-independent NAT)", observed_port_delta_);
  }
}

void detail::MagicsockImpl::rebuild_endpoints(std::chrono::steady_clock::time_point now) {
  reflexive_cache_.erase(std::remove_if(reflexive_cache_.begin(), reflexive_cache_.end(),
                                        [now](const CachedReflexive& entry) { return now >= entry.expires; }),
                         reflexive_cache_.end());

  PmrVector<dojio::Ipv6Endpoint> next(resource_);
  const auto append_unique = [&next](const dojio::Ipv6Endpoint& ep) {
    if (next.size() < k_max_candidates && !contains_endpoint(next, ep)) {
      next.push_back(ep);
    }
  };
  // 1. Router port-mapped endpoint (highest priority: full-cone inbound).
  if (port_mapping_.has_value() && now < port_mapping_->good_until) {
    append_unique(to_v6(port_mapping_->external));
  }
  // 2. STUN reflexive endpoints (newest first).
  for (const auto& cached : reflexive_cache_) {
    append_unique(cached.endpoint);
  }
  // 3. EndpointSTUN4LocalPort (matching tailscale magicsock.go:1388): if behind
  //    hard NAT with an explicit local port, also advertise external_ip:local_port.
  if (mapping_varies_by_dest_ip_.value_or(false) && options_.preferred_port != 0U && port4_.has_value()) {
    for (const auto& cached : reflexive_cache_) {
      const IpEndpoint ep = to_ip_endpoint(cached.endpoint);
      if (const auto* v4 = std::get_if<dojio::Ipv4Endpoint>(&ep)) {
        append_unique(to_v6(dojio::Ipv4Endpoint{v4->address, *port4_}));
        break;
      }
    }
  }
  // 4. Active local interface endpoints.
  for (const auto& local : local_endpoints_) {
    append_unique(local);
  }
  endpoints_ = std::move(next);
  notify_endpoints_changed();
}

void detail::MagicsockImpl::notify_endpoints_changed() {
  bool same = endpoints_.size() == advertised_.size();
  for (std::size_t i = 0; same && i < endpoints_.size(); i += 1U) {
    same = same_ipv6_endpoint(endpoints_[i], advertised_[i]);
  }
  if (same) {
    return;
  }
  advertised_ = endpoints_;
  advertise_endpoints();
  // A mapping that changed after our probe window closed (e.g. a delayed STUN
  // answer, or a new interface) must restart probing: the peer may be pinging an
  // address our NAT no longer maps, and without punching back the path would
  // stay on DERP forever.
  PmrVector<NodePublic> idle(resource_);
  for (const auto& [node, peer] : peers_) {
    if (peer.state == PeerPathState::NoPath) {
      idle.push_back(node);
    }
  }
  for (const auto& node : idle) {
    start_probing(node);
  }
}

void detail::MagicsockImpl::start_stun_burst(std::chrono::steady_clock::time_point now) {
  if (closed_ || stun_servers_.empty()) {
    return;
  }
  // Responses to the previous round arrive while this one runs (each send
  // suspends the fiber), so judge the back-off on the count observed since then.
  const std::uint32_t responses_last_round = stun_round_responses_;
  stun_round_responses_ = 0;
  stun_burst_remaining_ = k_stun_burst_retries;
  next_stun_burst_ = now + k_stun_burst_step;
  send_stun_requests(now);

  if (reflexive_known_) {
    stun_failure_streak_ = 0;
  } else if (responses_last_round == 0U) {
    stun_failure_streak_ = std::min(stun_failure_streak_ + 1U, 5U);
  } else {
    stun_failure_streak_ = 0;
  }
  schedule_next_stun(std::chrono::steady_clock::now());
  wake_timer();
}

void detail::MagicsockImpl::send_stun_requests(std::chrono::steady_clock::time_point now) {
  for (const auto& server : stun_servers_) {
    if (!can_reach(server)) {
      continue;
    }
    detail::log(LogLevel::Debug, "magicsock: STUN binding request -> {}", endpoint_to_string(server));
    const auto request = make_stun_binding_request();
    auto buffer = encode_stun_binding_request(request, "tailpeer", resource_);
    StunProbe probe{};
    probe.server = server;
    probe.started = now;
    stun_pending_.emplace(request.tx_id, std::move(probe));
    stats_.stun_requests_sent += 1U;
    send_udp(std::move(buffer), server);
  }
}

void detail::MagicsockImpl::schedule_next_stun(std::chrono::steady_clock::time_point now) {
  if (stun_servers_.empty()) {
    next_stun_ = std::chrono::steady_clock::time_point::max();
    return;
  }
  if (reflexive_known_) {
    if (any_peer_active(now)) {
      // Keep NAT mappings alive every 20-26s (under standard 30s UDP NAT timeout)
      // while peers are active, matching tailscale/magicsock.
      next_stun_ = now + jittered_duration(options_.restun_min_interval, options_.restun_max_interval);
    } else {
      // Idle: stop periodic public STUN traffic; enqueue_call_me_maybe will
      // run a fresh STUN on demand as soon as a peer connects.
      next_stun_ = std::chrono::steady_clock::time_point::max();
    }
    return;
  }
  const std::uint32_t shift = stun_failure_streak_ > 0U ? (stun_failure_streak_ - 1U) : 0U;
  next_stun_ = now + options_.stun_interval * (std::uint32_t{1} << shift);
}

void detail::MagicsockImpl::handle_stun_packet(std::span<const std::uint8_t> packet, const IpEndpoint& source) {
  StunTxId tx_id{};
  std::copy(packet.begin() + 8, packet.begin() + 20, tx_id.begin());
  const auto it = stun_pending_.find(tx_id);
  if (it == stun_pending_.end()) {
    return;
  }
  if (it->second.server != source) {
    return;
  }
  const IpEndpoint server = it->second.server;
  stun_pending_.erase(it);
  const auto mapped = parse_stun_binding_response(packet, tx_id);
  if (!mapped) {
    return;
  }
  const auto now = std::chrono::steady_clock::now();
  stats_.stun_responses += 1U;
  stun_round_responses_ += 1U;
  reflexive_known_ = true;
  last_stun_ok_ = now;
  stun_failure_streak_ = 0;

  // Cancel remaining burst retries once every probed address family answered
  // (or when all servers are same family, immediately after first answer).
  bool awaiting_other_family = false;
  const bool got_v6 = mapped->is_ipv6;
  for (const auto& s : stun_servers_) {
    const bool server_v6 = std::holds_alternative<dojio::Ipv6Endpoint>(s);
    if (server_v6 != got_v6 && can_reach(s)) {
      awaiting_other_family = true;
      break;
    }
  }
  if (!awaiting_other_family || stun_round_responses_ >= 2U) {
    stun_burst_remaining_ = 0U;
    next_stun_burst_ = std::chrono::steady_clock::time_point::max();
  }
  schedule_next_stun(now);

  if (mapped->is_ipv6) {
    detail::log(LogLevel::Debug, "magicsock: STUN mapped endpoint {} (via {})", endpoint_to_string(mapped->ipv6),
                endpoint_to_string(server));
    record_reflexive_endpoint(mapped->ipv6, now);
  } else {
    detail::log(LogLevel::Debug, "magicsock: STUN mapped endpoint {} (via {})", endpoint_to_string(mapped->ipv4),
                endpoint_to_string(server));
    if (const auto* srv4 = std::get_if<dojio::Ipv4Endpoint>(&server)) {
      update_mapping_variability(*srv4, mapped->ipv4);
    }
    record_reflexive_endpoint(to_v6(mapped->ipv4), now);
  }
  // Flush any deferred CallMeMaybe messages that were waiting for a fresh STUN.
  flush_pending_call_me_maybe(now, true);
}

// ---------------------------------------------------------------------------
// Magicsock Pimpl facade
// ---------------------------------------------------------------------------

Magicsock::Magicsock() noexcept = default;

Magicsock::Magicsock(NodePrivate node_key, MagicsockOptions options, std::pmr::memory_resource* resource) {
  impl_ = dojio::SharedValue<detail::MagicsockImpl>::make_with_allocator(resource, std::move(node_key),
                                                                         std::move(options), resource);
}

Magicsock::Magicsock(Magicsock&&) noexcept = default;
Magicsock& Magicsock::operator=(Magicsock&&) noexcept = default;
Magicsock::~Magicsock() = default;

Result<void> Magicsock::start(dojio::effio::Switch& sw) {
  if (!impl_) {
    return tl::unexpected(make_error(ErrorOpcode::Closed, "magicsock moved-from"));
  }
  return impl_->start(impl_, sw);
}

void Magicsock::close() {
  if (impl_) {
    impl_->close();
  }
}

bool Magicsock::closed() const noexcept { return !impl_ || impl_->closed(); }

void Magicsock::add_peer(NodePublic node, DiscoPublic disco) {
  if (impl_) {
    impl_->add_peer(node, disco);
  }
}

void Magicsock::remove_peer(const NodePublic& node) {
  if (impl_) {
    impl_->remove_peer(node);
  }
}

bool Magicsock::has_peer(const NodePublic& node) const { return impl_ && impl_->has_peer(node); }

void Magicsock::send_call_me_maybe(const NodePublic& peer) {
  if (impl_) {
    impl_->send_call_me_maybe(peer);
  }
}

void Magicsock::advertise_endpoints() {
  if (impl_) {
    impl_->advertise_endpoints();
  }
}

void Magicsock::handle_derp_packet(const NodePublic& peer, PmrVector<std::uint8_t> payload) {
  if (impl_) {
    impl_->handle_derp_packet(peer, std::move(payload));
  }
}

void Magicsock::send_packet(const NodePublic& peer, PmrVector<std::uint8_t> payload) {
  if (impl_) {
    impl_->send_packet(peer, std::move(payload));
  }
}

Result<MagicsockDiscoPingResult> Magicsock::disco_ping(const NodePublic& peer, std::chrono::nanoseconds timeout) {
  if (!impl_) {
    return tl::unexpected(make_error(ErrorOpcode::Closed, "magicsock moved-from"));
  }
  return impl_->disco_ping(impl_, peer, timeout);
}

Result<MagicsockPacket> Magicsock::recv_data() {
  if (!impl_) {
    return tl::unexpected(make_error(ErrorOpcode::Closed, "magicsock moved-from"));
  }
  return impl_->recv_data();
}

Result<MagicsockDerpOutbound> Magicsock::recv_derp_outbound() {
  if (!impl_) {
    return tl::unexpected(make_error(ErrorOpcode::Closed, "magicsock moved-from"));
  }
  return impl_->recv_derp_outbound();
}

PmrVector<dojio::Ipv6Endpoint> Magicsock::endpoints() const {
  return impl_ ? impl_->endpoints() : PmrVector<dojio::Ipv6Endpoint>(default_resource());
}

PeerPathState Magicsock::peer_state(const NodePublic& peer) const {
  return impl_ ? impl_->peer_state(peer) : PeerPathState::NoPath;
}

bool Magicsock::has_direct_path(const NodePublic& peer) const { return impl_ && impl_->has_direct_path(peer); }

std::optional<IpEndpoint> Magicsock::active_endpoint(const NodePublic& peer) const {
  return impl_ ? impl_->active_endpoint(peer) : std::nullopt;
}

MagicsockStats Magicsock::stats() const noexcept { return impl_ ? impl_->stats() : MagicsockStats{}; }

std::optional<std::uint16_t> Magicsock::udp4_port() const noexcept { return impl_ ? impl_->udp4_port() : std::nullopt; }

std::optional<std::uint16_t> Magicsock::udp6_port() const noexcept { return impl_ ? impl_->udp6_port() : std::nullopt; }

std::optional<bool> Magicsock::mapping_varies_by_dest_ip() const noexcept {
  return impl_ ? impl_->mapping_varies_by_dest_ip() : std::nullopt;
}

std::optional<dojio::Ipv4Endpoint> Magicsock::portmapped_endpoint() const noexcept {
  return impl_ ? impl_->portmapped_endpoint() : std::nullopt;
}

NodePublic Magicsock::node_public() const noexcept { return impl_ ? impl_->node_public() : NodePublic{}; }

DiscoPublic Magicsock::disco_public() const noexcept { return impl_ ? impl_->disco_public() : DiscoPublic{}; }

DiscoPrivate Magicsock::disco_private() const noexcept { return impl_ ? impl_->disco_private() : DiscoPrivate{}; }

} // namespace tailpeer
