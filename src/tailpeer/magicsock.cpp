#include <tailpeer/magicsock.hpp>

#include <algorithm>
#include <array>
#include <bit>
#include <chrono>
#include <cstdint>
#include <span>
#include <string>
#include <utility>
#include <variant>

#include <arpa/inet.h>
#include <cerrno>
#include <ifaddrs.h>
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

namespace tailpeer {
namespace {

constexpr std::chrono::nanoseconds k_min_timer_tick = std::chrono::milliseconds{1};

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

  [[nodiscard]] Result<void> start(dojio::effio::Switch& sw);
  void close();
  [[nodiscard]] bool closed() const noexcept { return closed_; }

  void add_peer(NodePublic node, DiscoPublic disco);
  void remove_peer(const NodePublic& node);
  [[nodiscard]] bool has_peer(const NodePublic& node) const;

  void send_call_me_maybe(const NodePublic& peer);
  void advertise_endpoints();
  void handle_derp_packet(const NodePublic& peer, PmrVector<std::uint8_t> payload);
  void send_packet(const NodePublic& peer, PmrVector<std::uint8_t> payload);

  [[nodiscard]] Result<MagicsockPacket> recv_data();
  [[nodiscard]] Result<MagicsockDerpOutbound> recv_derp_outbound();

  [[nodiscard]] PmrVector<dojio::Ipv6Endpoint> endpoints() const;
  [[nodiscard]] PeerPathState peer_state(const NodePublic& peer) const;
  [[nodiscard]] bool has_direct_path(const NodePublic& peer) const;
  [[nodiscard]] std::optional<IpEndpoint> active_endpoint(const NodePublic& peer) const;
  [[nodiscard]] MagicsockStats stats() const noexcept { return stats_; }
  [[nodiscard]] std::optional<std::uint16_t> udp4_port() const noexcept;
  [[nodiscard]] std::optional<std::uint16_t> udp6_port() const noexcept;

  [[nodiscard]] NodePublic node_public() const noexcept { return node_key_.public_key(); }
  [[nodiscard]] DiscoPublic disco_public() const noexcept { return disco_private_.public_key(); }
  [[nodiscard]] DiscoPrivate disco_private() const noexcept { return disco_private_; }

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
    bool is_heartbeat = false;
  };

  struct StunProbe {
    IpEndpoint server{};
    std::chrono::steady_clock::time_point started{};
  };

  struct DiscoReplayEntry {
    DiscoReplayKey key{};
    std::chrono::steady_clock::time_point received_at{};
  };

  void recv_loop(dojio::FileDescriptor fd);
  void timer_loop();
  void run_due_work(std::chrono::steady_clock::time_point now);
  [[nodiscard]] bool wait_for_work(std::chrono::nanoseconds wait);
  void wake_timer() noexcept { timer_event_.notify(); }
  void dispatch_udp(std::span<const std::uint8_t> packet, const IpEndpoint& source);
  void handle_disco_udp(std::span<const std::uint8_t> packet, const IpEndpoint& source);
  void handle_stun_packet(std::span<const std::uint8_t> packet, const IpEndpoint& source);
  void handle_data_udp(std::span<const std::uint8_t> packet, const IpEndpoint& source);
  void handle_disco_message(NodePublic peer, std::span<const std::uint8_t> plaintext,
                            std::optional<IpEndpoint> udp_source);
  void on_disco_ping(const NodePublic& peer, const DiscoPing& ping, const std::optional<IpEndpoint>& udp_source);
  void on_disco_pong(const NodePublic& peer, const DiscoPong& pong, const std::optional<IpEndpoint>& udp_source);
  void on_disco_call_me_maybe(const NodePublic& peer, const DiscoCallMeMaybe& message);
  void send_ping(const NodePublic& peer, dojio::Ipv6Endpoint target, bool is_heartbeat = false);
  void start_probing(const NodePublic& peer);
  void probe_round(const NodePublic& peer, std::chrono::steady_clock::time_point now);
  void promote(PeerState& state, IpEndpoint observed);
  void heartbeat_tick(const NodePublic& peer, std::chrono::steady_clock::time_point now);
  void add_endpoint_mapping(const NodePublic& peer, dojio::Ipv6Endpoint endpoint, bool verified = false);
  void expire_probes(std::chrono::steady_clock::time_point now);
  void expire_stun_probes(std::chrono::steady_clock::time_point now);
  void expire_disco_replays(std::chrono::steady_clock::time_point now);
  [[nodiscard]] bool record_disco_nonce(const NodePublic& peer, const DiscoNonce& nonce,
                                        std::chrono::steady_clock::time_point now);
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
  PmrMap<DiscoReplayKey, std::chrono::steady_clock::time_point> disco_replay_index_;
  PmrDeque<DiscoReplayEntry> disco_replay_order_;
  PmrVector<dojio::Ipv6Endpoint> endpoints_;
  PmrVector<dojio::Ipv6Endpoint> advertised_;
  PmrVector<PmrVector<std::uint8_t>> send_free_;

  FiberChannel<MagicsockPacket> data_inbox_;
  FiberChannel<MagicsockDerpOutbound> derp_outbox_;
  FiberEvent timer_event_{};
  MagicsockStats stats_;
  std::chrono::steady_clock::time_point next_stun_{};
  bool reflexive_known_ = false;
  std::uint32_t stun_failure_streak_ = 0;
  std::uint32_t stun_round_responses_ = 0;
  bool started_ = false;
  bool closed_ = false;
};

} // namespace detail

detail::MagicsockImpl::MagicsockImpl(NodePrivate node_key, MagicsockOptions options,
                                     std::pmr::memory_resource* resource)
    : resource_(resource), node_key_(std::move(node_key)), disco_private_(disco_private_for_node(node_key_)),
      options_(std::move(options)), stun_servers_(resource), peers_(resource), disco_index_(resource),
      endpoint_index_(resource), outstanding_(resource), stun_pending_(resource), disco_replay_index_(resource),
      disco_replay_order_(resource), endpoints_(resource), advertised_(resource), send_free_(resource),
      data_inbox_(resource, 1024U), derp_outbox_(resource, 4096U),
      next_stun_(std::chrono::steady_clock::time_point::max()) {
  stun_servers_.reserve(options_.stun_servers.size());
  for (const auto& server : options_.stun_servers) {
    stun_servers_.push_back(server);
  }
}

detail::MagicsockImpl::~MagicsockImpl() {
  close();
  // Defer ::close() until destruction (after the owning Switch has drained its
  // recv_loop fibers) so no in-flight io_uring recv_from can race with fd reuse.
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

Result<void> detail::MagicsockImpl::start(dojio::effio::Switch& sw) {
  if (closed_) {
    return tl::unexpected(make_error(ErrorOpcode::Closed, "magicsock closed"));
  }
  if (started_) {
    return {};
  }
  started_ = true;

  auto created4 = dojio::create_socket(dojio::AddressFamily::Inet, dojio::SocketType::Dgram, dojio::SocketProtocol::Udp,
                                       dojio::SocketFlag::NonBlock | dojio::SocketFlag::CloExec);
  if (!created4) {
    return tl::unexpected(detail::from_dojio_error(created4.error(), "magicsock: UDP4 socket() failed"));
  }
  grow_udp_socket_buffers(*created4);
  if (auto bound = dojio::effio::bind(*created4, dojio::Ipv4Endpoint{0U, 0U}); !bound) {
    ::close(created4->value());
    return tl::unexpected(detail::from_dojio_error(bound.error(), "magicsock: bind() on 0.0.0.0:0 failed"));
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
    sw.fork([this, fd] { recv_loop(fd); });
  }
  if (fd6_) {
    const dojio::FileDescriptor fd = fd6_;
    sw.fork([this, fd] { recv_loop(fd); });
  }
  sw.fork([this] { timer_loop(); });

  if (!stun_servers_.empty()) {
    for (const auto& server : stun_servers_) {
      detail::log(LogLevel::Debug, "magicsock: using STUN server {}", endpoint_to_string(server));
    }
    stun_round(std::chrono::steady_clock::now());
  }
  return {};
}

void detail::MagicsockImpl::close() {
  if (closed_) {
    return;
  }
  closed_ = true;
  data_inbox_.close();
  derp_outbox_.close();
  wake_timer();
  outstanding_.clear();
  stun_pending_.clear();
  disco_replay_index_.clear();
  disco_replay_order_.clear();
  if (fd4_) {
    static_cast<void>(::shutdown(fd4_.value(), SHUT_RDWR));
  }
  if (fd6_) {
    static_cast<void>(::shutdown(fd6_.value(), SHUT_RDWR));
  }
}

// ---------------------------------------------------------------------------
// Peers
// ---------------------------------------------------------------------------

void detail::MagicsockImpl::add_peer(NodePublic node, DiscoPublic disco) {
  const auto it = peers_.find(node);
  if (it != peers_.end()) {
    if (it->second.disco != disco) {
      disco_index_.erase(it->second.disco.bytes());
      it->second.disco = disco;
      disco_index_[disco.bytes()] = node;
    }
    return;
  }
  PeerState state(resource_);
  state.node = node;
  state.disco = disco;
  state.next_probe = std::chrono::steady_clock::time_point::max();
  state.next_heartbeat = std::chrono::steady_clock::time_point::max();
  peers_.emplace(node, std::move(state));
  disco_index_[disco.bytes()] = node;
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
      // Anything else is a transient datagram error: count it and re-arm.
      if (closed_ || dojio::effio::check_cancelled()) {
        return;
      }
      stats_.udp_recv_errors += 1U;
      buffer = PmrVector<std::uint8_t>(static_cast<std::size_t>(k_magicsock_udp_buffer_size), resource_);
      continue;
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
      dispatch_udp(payload, source);
    }
    // dojio uses size() as the receive length: restore the full datagram
    // capacity, otherwise the next recv_from would truncate to this datagram.
    buffer = std::move(received->buffer);
    buffer.resize(static_cast<std::size_t>(k_magicsock_udp_buffer_size));
  }
}

void detail::MagicsockImpl::dispatch_udp(std::span<const std::uint8_t> packet, const IpEndpoint& source) {
  stats_.udp_packets_received += 1U;
  if (starts_with_disco_magic(packet)) {
    handle_disco_udp(packet, source);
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

void detail::MagicsockImpl::handle_disco_udp(std::span<const std::uint8_t> packet, const IpEndpoint& source) {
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
  handle_disco_message(peer, envelope->plaintext, source);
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
                                                 std::optional<IpEndpoint> udp_source) {
  if (plaintext.size() < 2U) {
    return;
  }
  switch (plaintext[0]) {
  case k_disco_ping: {
    const auto ping = decode_disco_ping(plaintext);
    if (ping) {
      on_disco_ping(peer, *ping, udp_source);
    }
    return;
  }
  case k_disco_pong: {
    const auto pong = decode_disco_pong(plaintext);
    if (pong) {
      on_disco_pong(peer, *pong, udp_source);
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
                                          const std::optional<IpEndpoint>& udp_source) {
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

  // A ping proves the sender's source endpoint reaches us: record it as a
  // candidate and punch back if we have no direct path yet.
  if (udp_source) {
    const dojio::Ipv6Endpoint source6 = to_v6(*udp_source);
    add_endpoint_mapping(peer, source6);
    auto* state = find_peer(peer);
    if (state == nullptr) {
      return;
    }
    // The observed source is a proven-live mapping: keep it at the front so the
    // next probe round reaches it, and bound the candidate list (an unauthenticated
    // peer could otherwise make it grow without limit).
    const auto existing = std::find(state->candidates.begin(), state->candidates.end(), source6);
    if (existing != state->candidates.end()) {
      state->candidates.erase(existing);
    }
    state->candidates.insert(state->candidates.begin(), source6);
    if (state->candidates.size() > k_max_candidates) {
      state->candidates.pop_back();
    }
    if (state->state != PeerPathState::DirectActive) {
      // A peer's Ping proves its source reaches us. Punch back immediately on
      // that observed endpoint instead of waiting for the next probe round:
      // this is what rescues a staggered punch when our own probe window has
      // already ended.
      send_ping(peer, source6);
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
    send_udp(std::move(buffer), *udp_source);
    return;
  }
  derp_outbox_.push(MagicsockDerpOutbound{peer, std::move(buffer)});
}

void detail::MagicsockImpl::on_disco_pong(const NodePublic& peer, const DiscoPong& pong,
                                          const std::optional<IpEndpoint>& udp_source) {
  stats_.disco_pongs_received += 1U;
  detail::log(LogLevel::Debug, "magicsock: Disco Pong received from peer {}{}", peer.to_string(),
              udp_source ? fmt::format(" via {}", endpoint_to_string(*udp_source)) : std::string(" over DERP"));
  // A Pong relayed over DERP proves nothing about direct UDP reachability and
  // carries no trustworthy source endpoint: never promote or refresh from it.
  if (!udp_source) {
    return;
  }
  auto* state = find_peer(peer);
  if (state == nullptr) {
    return;
  }
  // Require a matching in-flight transaction id belonging to this peer so an
  // on-path attacker replaying an old Pong from a spoofed IP cannot hijack the
  // active endpoint or keep a dead path alive indefinitely.
  const auto probe_it = outstanding_.find(pong.tx_id);
  if (probe_it == outstanding_.end() || probe_it->second.peer != peer) {
    return;
  }
  const bool is_heartbeat = probe_it->second.is_heartbeat;
  outstanding_.erase(probe_it);
  const IpEndpoint observed = *udp_source;
  if (!can_reach(observed) || is_unspecified(observed)) {
    return;
  }
  if (state->state == PeerPathState::DirectActive && fresh(*state)) {
    // Heartbeat response on the active endpoint refreshes it; a heartbeat Pong
    // arriving from a new endpoint indicates NAT rebinding / roaming, whereas
    // extra probe replies from other candidates during setup do not flap.
    if (state->active && *state->active == observed) {
      state->last_pong = std::chrono::steady_clock::now();
    } else if (is_heartbeat) {
      promote(*state, observed);
    }
    return;
  }
  promote(*state, observed);
}

void detail::MagicsockImpl::on_disco_call_me_maybe(const NodePublic& peer, const DiscoCallMeMaybe& message) {
  stats_.call_me_maybe_received += 1U;
  auto* state = find_peer(peer);
  if (state == nullptr) {
    return;
  }
  detail::log(LogLevel::Debug, "magicsock: CallMeMaybe <- peer {} with {} endpoint(s)", peer.to_string(),
              message.endpoints.size());
  if (state->state == PeerPathState::DirectActive && fresh(*state)) {
    // Keep the established path; just learn any new endpoints without letting
    // the candidate list grow without bound.
    for (const auto& endpoint : message.endpoints) {
      if (state->candidates.size() >= k_max_candidates) {
        break;
      }
      if (!contains_endpoint(state->candidates, endpoint)) {
        state->candidates.push_back(endpoint);
      }
    }
    return;
  }
  // The peer re-advertised its endpoints: refresh the candidate list instead
  // of appending to a stale one (NAT mappings and interfaces change).
  PmrVector<dojio::Ipv6Endpoint> next(resource_);
  if (state->active) {
    next.push_back(to_v6(*state->active));
  }
  for (const auto& endpoint : message.endpoints) {
    if (next.size() >= k_max_candidates) {
      break;
    }
    if (!contains_endpoint(next, endpoint)) {
      next.push_back(endpoint);
    }
  }
  state->candidates = std::move(next);
  start_probing(peer);
}

void detail::MagicsockImpl::send_call_me_maybe(const NodePublic& peer) {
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

void detail::MagicsockImpl::advertise_endpoints() {
  // send_call_me_maybe never suspends (it only queues on the DERP outbox), so
  // iterating the peer map here cannot be invalidated by a fiber switch.
  for (const auto& [node, state] : peers_) {
    (void)state;
    send_call_me_maybe(node);
  }
}

// ---------------------------------------------------------------------------
// Probing, promotion, heartbeat (the path state machine)
// ---------------------------------------------------------------------------

void detail::MagicsockImpl::start_probing(const NodePublic& peer) {
  auto* state = find_peer(peer);
  if (state == nullptr || closed_) {
    return;
  }
  state->state = PeerPathState::Probing;
  state->probe_rounds_left = options_.probe_rounds;
  state->next_heartbeat = std::chrono::steady_clock::time_point::max();
  detail::log(LogLevel::Debug, "magicsock: path to peer {} -> Probing ({} candidate endpoint(s), {} rounds)",
              peer.to_string(), state->candidates.size(), options_.probe_rounds);
  wake_timer();
  probe_round(peer, std::chrono::steady_clock::now());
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
  const std::uint32_t round = options_.probe_rounds - state->probe_rounds_left + 1U;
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
    if (!can_reach(target)) {
      detail::log(LogLevel::Debug, "magicsock: skipping candidate {} (no socket for its family)",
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
  // Probe window exhausted without a Pong: leave Probing so a late Disco Ping
  // from the peer can start a fresh round (and so we never claim a path we do
  // not have).
  current->state = PeerPathState::NoPath;
  current->next_probe = std::chrono::steady_clock::time_point::max();
}

void detail::MagicsockImpl::send_ping(const NodePublic& peer, dojio::Ipv6Endpoint target, bool is_heartbeat) {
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
  entry.is_heartbeat = is_heartbeat;
  outstanding_.emplace(tx_id, entry);
  stats_.disco_pings_sent += 1U;
  send_udp(std::move(buffer), to_ip_endpoint(target));
}

void detail::MagicsockImpl::promote(PeerState& state, IpEndpoint observed) {
  const bool promoted = state.state != PeerPathState::DirectActive;
  const bool roamed = state.active.has_value() && *state.active != observed;
  if (promoted || roamed) {
    detail::log(LogLevel::Debug, "magicsock: {} for peer {}: DirectActive via {}",
                promoted ? "hole punched" : "direct path roamed", state.node.to_string(), endpoint_to_string(observed));
  }
  const auto now = std::chrono::steady_clock::now();
  state.state = PeerPathState::DirectActive;
  state.active = observed;
  state.last_pong = now;
  state.demoted_at = {};
  state.probe_rounds_left = 0U;
  state.next_probe = std::chrono::steady_clock::time_point::max();
  state.next_heartbeat = now + options_.heartbeat_interval;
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
  // Arm the next tick first: sending suspends this fiber, and the timer fiber
  // must not re-enter the heartbeat while it is parked.
  state->next_heartbeat = now + options_.heartbeat_interval;
  if (state->state == PeerPathState::DirectActive && !fresh(*state)) {
    // Silence beyond the heartbeat timeout: demote; DERP takes the traffic.
    state->state = PeerPathState::Degraded;
    state->demoted_at = now;
    detail::log(LogLevel::Warn, "magicsock: direct path to peer {} went silent, falling back to DERP",
                peer.to_string());
  } else if (state->state == PeerPathState::Degraded && now - state->demoted_at > options_.heartbeat_timeout) {
    // Still no pong: drop the path entirely and punch again.
    state->state = PeerPathState::NoPath;
    state->active.reset();
    state->next_probe = std::chrono::steady_clock::time_point::max();
    state->next_heartbeat = std::chrono::steady_clock::time_point::max();
    detail::log(LogLevel::Warn, "magicsock: direct path to peer {} lost, punching again", peer.to_string());
    // Re-advertise endpoints so the peer punches back onto the new mapping.
    send_call_me_maybe(peer);
    start_probing(peer);
    return;
  }
  state = find_peer(peer);
  if (state == nullptr) {
    return;
  }
  if ((state->state == PeerPathState::DirectActive || state->state == PeerPathState::Degraded) && state->active) {
    // Heartbeat: a Disco Ping on the direct path; the Pong refreshes last_pong.
    // Degraded peers keep pinging too, so a transient blip recovers immediately
    // instead of waiting for the full heartbeat timeout to reach NoPath.
    const dojio::Ipv6Endpoint target = to_v6(*state->active);
    send_ping(peer, target, true);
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
  for (const auto& [tx_id, probe] : outstanding_) {
    (void)tx_id;
    next = std::min(next, probe.started + options_.probe_timeout);
  }
  for (const auto& [tx_id, probe] : stun_pending_) {
    (void)tx_id;
    next = std::min(next, probe.started + options_.stun_timeout);
  }
  return std::min(next, next_stun_);
}

void detail::MagicsockImpl::run_due_work(std::chrono::steady_clock::time_point now) {
  expire_probes(now);
  expire_stun_probes(now);

  if (!stun_servers_.empty() && now >= next_stun_) {
    stun_round(now);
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
}

bool detail::MagicsockImpl::wait_for_work(std::chrono::nanoseconds wait) {
  const std::uint64_t seen = timer_event_.generation();
  // Clamp the wait: next_wakeup() returns time_point::max() when no peer/probe/
  // STUN deadline is armed; passing a ~292-year duration to with_timeout would
  // overflow time_point arithmetic. Re-evaluation after the clamp is cheap.
  constexpr auto k_max_timer_wait = std::chrono::seconds{10};
  const auto bounded = std::min(std::max(wait, k_min_timer_tick), std::chrono::nanoseconds{k_max_timer_wait});
  // Both the deadline and the Switch cancellation end the wait: the caller
  // re-evaluates the due work from scratch, and only stops once shut down.
  static_cast<void>(dojio::effio::with_timeout(bounded, [this, seen] { return timer_event_.wait_since(seen); }));
  return closed_ || dojio::effio::check_cancelled();
}

void detail::MagicsockImpl::timer_loop() {
  while (!closed_) {
    const auto now = std::chrono::steady_clock::now();
    run_due_work(now);
    if (closed_) {
      return;
    }
    // Sleep until the next deadline, waking early when a path or peer change
    // moves it (start_probing / promote / add_peer / remove_peer notify).
    const auto computed_at = std::chrono::steady_clock::now();
    const auto next = next_wakeup();
    const auto wait = next > computed_at ? next - computed_at : std::chrono::nanoseconds{0};
    if (wait_for_work(wait)) {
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

bool detail::MagicsockImpl::can_reach(const IpEndpoint& target) const noexcept {
  return static_cast<bool>(socket_for(target));
}

void detail::MagicsockImpl::send_udp(PmrVector<std::uint8_t> packet, IpEndpoint target) {
  const dojio::FileDescriptor fd = socket_for(target);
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
    stats_.udp_send_errors += 1U;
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
  stats_.udp_send_errors += 1U;
  if (stats_.udp_send_errors == 1U) {
    detail::log(LogLevel::Warn, "magicsock: direct UDP send failed: {}", dojio::detail::describe(sent.error()));
  }
}

void detail::MagicsockImpl::send_packet(const NodePublic& peer, PmrVector<std::uint8_t> payload) {
  if (closed_) {
    return;
  }
  const auto* state = find_peer(peer);
  if (state != nullptr && state->state == PeerPathState::DirectActive && fresh(*state) && state->active) {
    // Primary path: direct UDP hole-punched endpoint.
    const IpEndpoint target = *state->active;
    stats_.direct_sends += 1U;
    if (stats_.direct_sends == 1U) {
      detail::log(LogLevel::Info, "magicsock: tunnel data now flowing over the direct UDP path to {}",
                  endpoint_to_string(target));
    }
    send_udp(std::move(payload), target);
    return;
  }
  if (options_.disable_derp_fallback) {
    stats_.derp_fallback_dropped += 1U;
    return;
  }
  stats_.derp_fallback_sends += 1U;
  if (stats_.derp_fallback_sends == 1U) {
    detail::log(LogLevel::Debug, "magicsock: no direct path yet to peer {}, tunnel data goes over the DERP relay",
                peer.to_string());
  }
  derp_outbox_.push(MagicsockDerpOutbound{peer, std::move(payload)});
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
// Endpoint gathering and STUN
// ---------------------------------------------------------------------------

void detail::MagicsockImpl::discover_local_endpoints() {
  if (options_.udp_nat_gateway.has_value()) {
    return;
  }
  ifaddrs* interfaces = nullptr;
  if (::getifaddrs(&interfaces) != 0) {
    return;
  }
  for (ifaddrs* it = interfaces; it != nullptr; it = it->ifa_next) {
    if (it->ifa_addr == nullptr) {
      continue;
    }
    if (it->ifa_addr->sa_family == AF_INET && port4_) {
      const auto* in = reinterpret_cast<const sockaddr_in*>(it->ifa_addr);
      const std::uint32_t address = ntohl(in->sin_addr.s_addr);
      if (address == 0U) {
        continue;
      }
      add_endpoint(to_v6(dojio::Ipv4Endpoint{address, *port4_}));
    } else if (it->ifa_addr->sa_family == AF_INET6 && port6_) {
      const auto* in6 = reinterpret_cast<const sockaddr_in6*>(it->ifa_addr);
      dojio::Ipv6Endpoint endpoint{};
      endpoint.address = std::bit_cast<std::array<std::uint8_t, 16>>(in6->sin6_addr);
      // Skip link-local addresses (fe80::/10): they need a scope id to be useful.
      if (endpoint.address[0] == 0xFEU && (endpoint.address[1] & 0xC0U) == 0x80U) {
        continue;
      }
      endpoint.port = *port6_;
      add_endpoint(endpoint);
    }
  }
  ::freeifaddrs(interfaces);
  notify_endpoints_changed();
}

void detail::MagicsockImpl::add_endpoint(dojio::Ipv6Endpoint endpoint) {
  if (contains_endpoint(endpoints_, endpoint) || endpoints_.size() >= k_max_candidates) {
    return;
  }
  if (is_loopback_endpoint(endpoint)) {
    endpoints_.push_back(endpoint);
  } else {
    // Keep routable interface addresses ahead of loopback so a machine with
    // many virtual interfaces still advertises the useful ones first.
    const auto pos = std::find_if(endpoints_.begin(), endpoints_.end(),
                                  [](const dojio::Ipv6Endpoint& existing) { return is_loopback_endpoint(existing); });
    endpoints_.insert(pos, endpoint);
  }
  detail::log(LogLevel::Debug, "magicsock: candidate local endpoint {}", endpoint_to_string(to_ip_endpoint(endpoint)));
}

void detail::MagicsockImpl::add_reflexive_endpoint(dojio::Ipv6Endpoint endpoint) {
  // A STUN-mapped endpoint is the one a NAT will actually let through: put it
  // at the front so it is always inside the probe-candidate budget.
  const auto it = std::find_if(endpoints_.begin(), endpoints_.end(), [&endpoint](const dojio::Ipv6Endpoint& existing) {
    return same_ipv6_endpoint(existing, endpoint);
  });
  if (it != endpoints_.end()) {
    endpoints_.erase(it);
  }
  endpoints_.insert(endpoints_.begin(), endpoint);
  if (endpoints_.size() > k_max_candidates) {
    endpoints_.pop_back();
  }
  detail::log(LogLevel::Debug, "magicsock: reflexive endpoint {}", endpoint_to_string(to_ip_endpoint(endpoint)));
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

void detail::MagicsockImpl::stun_round(std::chrono::steady_clock::time_point now) {
  if (closed_) {
    return;
  }
  // Responses to the previous round arrive while this one runs (each send
  // suspends the fiber), so judge the back-off on the count observed since then.
  const std::uint32_t responses_last_round = stun_round_responses_;
  stun_round_responses_ = 0;
  for (const auto& server : stun_servers_) {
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
  // Good behavior: do not hammer Tailscale's public STUN servers. Probe fast
  // only until a reflexive mapping is known, then refresh slowly (and much
  // more slowly while idle with no peers).
  std::chrono::nanoseconds stun_delay = options_.stun_interval;
  if (reflexive_known_) {
    stun_delay = peers_.empty() ? std::chrono::nanoseconds{std::chrono::minutes{5}}
                                : std::chrono::nanoseconds{std::chrono::seconds{60}};
    stun_failure_streak_ = 0;
  } else if (responses_last_round == 0U) {
    // No answer at all: UDP/STUN is blocked or the servers are unreachable.
    // Back off exponentially (1x, 2x, 4x ... 16x) instead of probing a public
    // STUN server every 5s forever.
    stun_failure_streak_ = std::min(stun_failure_streak_ + 1U, 5U);
    stun_delay = options_.stun_interval * (std::uint32_t{1} << (stun_failure_streak_ - 1U));
  } else {
    stun_failure_streak_ = 0;
  }
  next_stun_ = std::chrono::steady_clock::now() + stun_delay;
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
  stats_.stun_responses += 1U;
  stun_round_responses_ += 1U;
  reflexive_known_ = true;
  if (mapped->is_ipv6) {
    detail::log(LogLevel::Debug, "magicsock: STUN mapped endpoint {} (via {})", endpoint_to_string(mapped->ipv6),
                endpoint_to_string(server));
    add_reflexive_endpoint(mapped->ipv6);
  } else {
    detail::log(LogLevel::Debug, "magicsock: STUN mapped endpoint {} (via {})", endpoint_to_string(mapped->ipv4),
                endpoint_to_string(server));
    add_reflexive_endpoint(to_v6(mapped->ipv4));
  }
  notify_endpoints_changed();
}

// ---------------------------------------------------------------------------
// Magicsock Pimpl facade
// ---------------------------------------------------------------------------

Magicsock::Magicsock() noexcept = default;

Magicsock::Magicsock(NodePrivate node_key, MagicsockOptions options, std::pmr::memory_resource* resource) {
  std::pmr::polymorphic_allocator<detail::MagicsockImpl> allocator{resource};
  impl_ = dojio::BoxPtr<detail::MagicsockImpl>::make_with_allocator(allocator, std::move(node_key), std::move(options),
                                                                    resource);
}

Magicsock::Magicsock(Magicsock&&) noexcept = default;
Magicsock& Magicsock::operator=(Magicsock&&) noexcept = default;
Magicsock::~Magicsock() = default;

Result<void> Magicsock::start(dojio::effio::Switch& sw) {
  if (!impl_) {
    return tl::unexpected(make_error(ErrorOpcode::Closed, "magicsock moved-from"));
  }
  return impl_->start(sw);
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

NodePublic Magicsock::node_public() const noexcept { return impl_ ? impl_->node_public() : NodePublic{}; }

DiscoPublic Magicsock::disco_public() const noexcept { return impl_ ? impl_->disco_public() : DiscoPublic{}; }

DiscoPrivate Magicsock::disco_private() const noexcept { return impl_ ? impl_->disco_private() : DiscoPrivate{}; }

} // namespace tailpeer
