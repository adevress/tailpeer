#include <tailpeer/magicsock.hpp>

#include <algorithm>
#include <array>
#include <bit>
#include <cstring>
#include <string>
#include <utility>

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <dojio/operations.hpp>
#include <dojio/timer.hpp>

#include <tailpeer/stun.hpp>

#include "crypto.hpp"
#include "log.hpp"

namespace tailpeer {
namespace {

bool same_ipv6_endpoint(const dojio::Ipv6Endpoint& a, const dojio::Ipv6Endpoint& b) noexcept {
  return a.address == b.address && a.port == b.port;
}

/// Bound on the per-peer candidate endpoint list kept from CallMeMaybe.
constexpr std::size_t k_max_candidates = 32;

/// Upper bound on registered peers. A peer is only registered after an
/// authenticated handshake, but a cap still bounds memory against many valid
/// (or reconnecting) peers (H-04).
constexpr std::size_t k_max_peers = 4096;

/// Upper bounds for Disco path-discovery state (H-05): a replayed authentic
/// Disco packet with a spoofed source must not grow these without limit.
constexpr std::size_t k_max_endpoint_index = 4096;
constexpr std::size_t k_max_outstanding_probes = 4096;
constexpr std::size_t k_max_recent_pings = 128;

template <typename Container> bool contains_endpoint(const Container& container, const dojio::Ipv6Endpoint& endpoint) {
  return std::any_of(container.begin(), container.end(), [&endpoint](const dojio::Ipv6Endpoint& candidate) {
    return same_ipv6_endpoint(candidate, endpoint);
  });
}

bool is_ipv4_mapped(const dojio::Ipv6Endpoint& endpoint) noexcept {
  for (std::size_t i = 0; i < 10U; i += 1U) {
    if (endpoint.address[i] != 0U) {
      return false;
    }
  }
  return endpoint.address[10] == 0xFFU && endpoint.address[11] == 0xFFU;
}

/// Loopback endpoints must stay usable (loopback tests) but never take the
/// limited probe-candidate slots from real routable addresses.
bool is_loopback_endpoint(const dojio::Ipv6Endpoint& endpoint) noexcept {
  if (is_ipv4_mapped(endpoint)) {
    return endpoint.address[12] == 127U;
  }
  for (std::size_t i = 0; i < 15U; i += 1U) {
    if (endpoint.address[i] != 0U) {
      return false;
    }
  }
  return endpoint.address[15] == 1U;
}

std::uint16_t read_be16(std::span<const std::uint8_t> data, std::size_t offset) {
  return static_cast<std::uint16_t>((static_cast<std::uint16_t>(data[offset]) << 8U) |
                                    static_cast<std::uint16_t>(data[offset + 1U]));
}

std::uint32_t read_be32(std::span<const std::uint8_t> data, std::size_t offset) {
  return (static_cast<std::uint32_t>(data[offset]) << 24U) | (static_cast<std::uint32_t>(data[offset + 1U]) << 16U) |
         (static_cast<std::uint32_t>(data[offset + 2U]) << 8U) | static_cast<std::uint32_t>(data[offset + 3U]);
}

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
/// is not dropped by the kernel between two ReceiveFunc calls. Linux doubles the
/// requested value and clamps it to net.core.{r,w}mem_max; failures only affect
/// throughput and are ignored, as upstream does.
void grow_udp_socket_buffers(int fd) noexcept {
  constexpr int k_socket_buffer_size = 7 << 20;
  const int size = k_socket_buffer_size;
  (void)::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
  (void)::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
}

DiscoTxId random_tx_id() {
  DiscoTxId tx_id{};
  crypto::random_bytes(tx_id);
  return tx_id;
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

Magicsock::Magicsock(dojio::RingEngine& ring, NodePrivate node_key, MagicsockOptions options,
                     std::pmr::memory_resource* resource)
    : ring_(ring), resource_(resource), node_key_(node_key), disco_private_(disco_private_for_node(node_key)),
      options_(std::move(options)), stun_servers_(resource), recv_buf4_(resource), recv_buf6_(resource),
      peers_(resource), disco_index_(resource), endpoint_index_(resource), outstanding_(resource),
      recent_ping_ids_(resource), stun_pending_(resource), endpoints_(resource), advertised_(resource),
      send_free_(resource) {
  stun_servers_.reserve(options_.stun_servers.size());
  for (const auto& server : options_.stun_servers) {
    stun_servers_.push_back(server);
  }
}

Magicsock::~Magicsock() { close(); }

void Magicsock::start() {
  if (started_ || closed_) {
    return;
  }
  started_ = true;

  auto fd4 = dojio::create_socket(dojio::AddressFamily::Inet, dojio::SocketType::Dgram, dojio::SocketProtocol::Udp,
                                  dojio::SocketFlag::NonBlock | dojio::SocketFlag::CloExec);
  if (fd4) {
    grow_udp_socket_buffers(fd4->value());
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = 0;
    if (::bind(fd4->value(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0) {
      socklen_t len = sizeof(addr);
      if (::getsockname(fd4->value(), reinterpret_cast<sockaddr*>(&addr), &len) == 0) {
        port4_ = ntohs(addr.sin_port);
        fd4_ = *fd4;
      }
    }
    if (!fd4_) {
      ::close(fd4->value());
    }
  }

  auto fd6 = dojio::create_socket(dojio::AddressFamily::Inet6, dojio::SocketType::Dgram, dojio::SocketProtocol::Udp,
                                  dojio::SocketFlag::NonBlock | dojio::SocketFlag::CloExec);
  if (fd6) {
    grow_udp_socket_buffers(fd6->value());
    sockaddr_in6 addr{};
    addr.sin6_family = AF_INET6;
    addr.sin6_addr = in6addr_any;
    addr.sin6_port = 0;
    if (::bind(fd6->value(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0) {
      socklen_t len = sizeof(addr);
      if (::getsockname(fd6->value(), reinterpret_cast<sockaddr*>(&addr), &len) == 0) {
        port6_ = ntohs(addr.sin6_port);
        fd6_ = *fd6;
      }
    }
    if (!fd6_) {
      ::close(fd6->value());
    }
  }

  recv_buf4_ = PmrVector<std::uint8_t>(static_cast<std::size_t>(k_magicsock_udp_buffer_size), resource_);
  recv_buf6_ = PmrVector<std::uint8_t>(static_cast<std::size_t>(k_magicsock_udp_buffer_size), resource_);
  detail::log(LogLevel::Debug, "magicsock: UDP sockets bound, local v4 port {}, local v6 port {}",
              port4_ ? std::to_string(*port4_) : std::string("none"),
              port6_ ? std::to_string(*port6_) : std::string("none"));
  if (fd4_) {
    recv_loop_v4();
  }
  if (fd6_) {
    recv_loop_v6();
  }

  discover_local_endpoints();
  if (!stun_servers_.empty()) {
    for (const auto& server : stun_servers_) {
      detail::log(LogLevel::Debug, "magicsock: using STUN server {}", endpoint_to_string(server));
    }
    stun_round();
  }
}

void Magicsock::close() {
  if (closed_) {
    return;
  }
  closed_ = true;
  if (stun_timer_ != dojio::k_invalid_operation_id) {
    ring_.cancel(stun_timer_);
    stun_timer_ = dojio::k_invalid_operation_id;
  }
  // Closing the fd does not complete a pending io_uring recv (the ring pins the
  // file), so cancel the permanent receive loops explicitly.
  if (recv_op4_ != dojio::k_invalid_operation_id) {
    ring_.cancel(recv_op4_);
    recv_op4_ = dojio::k_invalid_operation_id;
  }
  if (recv_op6_ != dojio::k_invalid_operation_id) {
    ring_.cancel(recv_op6_);
    recv_op6_ = dojio::k_invalid_operation_id;
  }
  for (auto& [tx_id, probe] : outstanding_) {
    ring_.cancel(probe.timer);
  }
  outstanding_.clear();
  for (auto& [tx_id, probe] : stun_pending_) {
    ring_.cancel(probe.timer);
  }
  stun_pending_.clear();
  for (auto& [node, peer] : peers_) {
    if (peer.probe_timer != dojio::k_invalid_operation_id) {
      ring_.cancel(peer.probe_timer);
      peer.probe_timer = dojio::k_invalid_operation_id;
    }
    if (peer.heartbeat_timer != dojio::k_invalid_operation_id) {
      ring_.cancel(peer.heartbeat_timer);
      peer.heartbeat_timer = dojio::k_invalid_operation_id;
    }
  }
  if (fd4_) {
    ::close(fd4_.value());
    fd4_ = dojio::FileDescriptor{};
  }
  if (fd6_) {
    ::close(fd6_.value());
    fd6_ = dojio::FileDescriptor{};
  }
  on_packet_ = nullptr;
  derp_send_ = nullptr;
  // Drop the self-reference: pending completions still hold their own copies
  // and keep this instance alive until they have run and returned early on
  // closed_.
  self_.reset();
}

// ---------------------------------------------------------------------------
// Peers
// ---------------------------------------------------------------------------

void Magicsock::add_peer(NodePublic node, DiscoPublic disco) {
  const auto it = peers_.find(node);
  if (it != peers_.end()) {
    it->second.disco = disco;
    disco_index_[disco.bytes()] = node;
    return;
  }
  if (peers_.size() >= k_max_peers) {
    detail::log(LogLevel::Warn, "magicsock: peer table full ({}), rejecting {}", k_max_peers, node.to_string());
    return;
  }
  PeerState state(resource_);
  state.node = node;
  state.disco = disco;
  peers_.emplace(node, std::move(state));
  disco_index_[disco.bytes()] = node;
}

void Magicsock::remove_peer(const NodePublic& node) {
  const auto it = peers_.find(node);
  if (it == peers_.end()) {
    return;
  }
  if (it->second.probe_timer != dojio::k_invalid_operation_id) {
    ring_.cancel(it->second.probe_timer);
  }
  if (it->second.heartbeat_timer != dojio::k_invalid_operation_id) {
    ring_.cancel(it->second.heartbeat_timer);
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
      ring_.cancel(probe->second.timer);
      probe = outstanding_.erase(probe);
    } else {
      ++probe;
    }
  }
  peers_.erase(it);
}

bool Magicsock::has_peer(const NodePublic& node) const { return peers_.find(node) != peers_.end(); }

Magicsock::PeerState* Magicsock::find_peer(const NodePublic& peer) {
  const auto it = peers_.find(peer);
  return it != peers_.end() ? &it->second : nullptr;
}

const Magicsock::PeerState* Magicsock::find_peer(const NodePublic& peer) const {
  const auto it = peers_.find(peer);
  return it != peers_.end() ? &it->second : nullptr;
}

bool Magicsock::fresh(const PeerState& state) const noexcept {
  return std::chrono::steady_clock::now() - state.last_pong <= options_.heartbeat_timeout;
}

PeerPathState Magicsock::peer_state(const NodePublic& peer) const {
  const auto* state = find_peer(peer);
  return state != nullptr ? state->state : PeerPathState::NoPath;
}

bool Magicsock::has_direct_path(const NodePublic& peer) const {
  const auto* state = find_peer(peer);
  return state != nullptr && state->state == PeerPathState::DirectActive && fresh(*state);
}

std::optional<IpEndpoint> Magicsock::active_endpoint(const NodePublic& peer) const {
  const auto* state = find_peer(peer);
  return state != nullptr ? state->active : std::nullopt;
}

std::optional<std::uint16_t> Magicsock::udp4_port() const noexcept { return port4_; }
std::optional<std::uint16_t> Magicsock::udp6_port() const noexcept { return port6_; }

PmrVector<dojio::Ipv6Endpoint> Magicsock::endpoints() const { return endpoints_; }

// ---------------------------------------------------------------------------
// UDP receive loops and dispatch
// ---------------------------------------------------------------------------

void Magicsock::recv_loop_v4() {
  if (closed_ || !fd4_) {
    return;
  }
  recv_op4_ = ring_.submit(
      dojio::recv_from(fd4_, std::move(recv_buf4_)),
      [self = self_](dojio::RingEngine&, dojio::Result<dojio::RecvFromResult<PmrVector<std::uint8_t>>> result) {
        // self keeps this instance alive for the whole callback: never a
        // dangling `this` (DOJIO_USAGE_GUIDELINE.md rule #1).
        if (self->closed_) {
          return;
        }
        if (!result) {
          self->stats_.udp_recv_errors += 1U;
          self->recv_buf4_ =
              PmrVector<std::uint8_t>(static_cast<std::size_t>(k_magicsock_udp_buffer_size), self->resource_);
          self->recv_loop_v4();
          return;
        }
        const auto count = static_cast<std::size_t>(result->size);
        self->dispatch_udp(std::span<const std::uint8_t>(result->buffer.data(), count), result->peer);
        // Restore the full datagram capacity: dojio uses size() as the
        // recv length for regular vectors, so without this the next
        // recv_from would truncate to this datagram's size.
        self->recv_buf4_ = std::move(result->buffer);
        self->recv_buf4_.resize(static_cast<std::size_t>(k_magicsock_udp_buffer_size));
        self->recv_loop_v4();
      });
}

void Magicsock::recv_loop_v6() {
  if (closed_ || !fd6_) {
    return;
  }
  recv_op6_ = ring_.submit(
      dojio::recv_from(fd6_, std::move(recv_buf6_)),
      [self = self_](dojio::RingEngine&, dojio::Result<dojio::RecvFromResult<PmrVector<std::uint8_t>>> result) {
        // See recv_loop_v4: self must be checked before touching the state.
        if (self->closed_) {
          return;
        }
        if (!result) {
          self->stats_.udp_recv_errors += 1U;
          self->recv_buf6_ =
              PmrVector<std::uint8_t>(static_cast<std::size_t>(k_magicsock_udp_buffer_size), self->resource_);
          self->recv_loop_v6();
          return;
        }
        const auto count = static_cast<std::size_t>(result->size);
        self->dispatch_udp(std::span<const std::uint8_t>(result->buffer.data(), count), result->peer);
        // See recv_loop_v4: restore the full datagram capacity.
        self->recv_buf6_ = std::move(result->buffer);
        self->recv_buf6_.resize(static_cast<std::size_t>(k_magicsock_udp_buffer_size));
        self->recv_loop_v6();
      });
}

void Magicsock::dispatch_udp(std::span<const std::uint8_t> packet, IpEndpoint source) {
  stats_.udp_packets_received += 1U;
  if (starts_with_disco_magic(packet)) {
    handle_disco_udp(packet, source);
    return;
  }
  if (is_stun_binding_response(packet)) {
    handle_stun_packet(packet);
    return;
  }
  handle_data_udp(packet, source);
}

void Magicsock::handle_data_udp(std::span<const std::uint8_t> packet, IpEndpoint source) {
  stats_.data_packets_received += 1U;
  const auto it = endpoint_index_.find(to_v6(source));
  if (it == endpoint_index_.end()) {
    return; // unknown source: drop silently (like WireGuard's unknown receiver index)
  }
  if (on_packet_) {
    on_packet_(it->second, PmrVector<std::uint8_t>(packet.begin(), packet.end(), resource_));
  }
}

// ---------------------------------------------------------------------------
// Disco
// ---------------------------------------------------------------------------

void Magicsock::handle_disco_udp(std::span<const std::uint8_t> packet, IpEndpoint source) {
  if (packet.size() < 62U) {
    return;
  }
  KeyBytes sender_bytes{};
  std::copy(packet.begin() + 6, packet.begin() + 38, sender_bytes.begin());
  const auto node_it = disco_index_.find(sender_bytes);
  if (node_it == disco_index_.end()) {
    return; // disco from an unknown peer
  }
  const auto envelope = decode_disco_envelope(disco_private_, DiscoPublic{sender_bytes}, packet, resource_);
  if (!envelope) {
    return;
  }
  // The packet's source is a live endpoint of the sender.
  index_endpoint(to_v6(source), node_it->second);
  handle_disco_message(node_it->second, envelope->plaintext, source);
}

void Magicsock::handle_derp_packet(const NodePublic& peer, PmrVector<std::uint8_t> payload) {
  // Minimum Disco envelope length (magic 6 + sender key 32 + nonce 24): a
  // shorter DERP payload must never reach the sender-key read below (C-04).
  if (closed_ || payload.size() < 62U || !starts_with_disco_magic(payload)) {
    return;
  }
  const auto* state = find_peer(peer);
  if (state == nullptr) {
    return;
  }
  KeyBytes sender_bytes{};
  std::copy(payload.begin() + 6, payload.begin() + 38, sender_bytes.begin());
  if (DiscoPublic{sender_bytes} != state->disco) {
    return;
  }
  const auto envelope = decode_disco_envelope(disco_private_, state->disco, payload, resource_);
  if (!envelope) {
    return;
  }
  handle_disco_message(peer, envelope->plaintext, std::nullopt);
}

void Magicsock::handle_disco_message(const NodePublic& peer, std::span<const std::uint8_t> plaintext,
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

void Magicsock::on_disco_ping(const NodePublic& peer, const DiscoPing& ping, std::optional<IpEndpoint> udp_source) {
  stats_.disco_pings_received += 1U;
  detail::log(LogLevel::Debug, "magicsock: Disco Ping received from peer {}{}", peer.to_string(),
              udp_source ? fmt::format(" via {}", endpoint_to_string(*udp_source)) : std::string(" over DERP"));
  auto* state = find_peer(peer);
  if (state == nullptr) {
    return;
  }
  // Drop exact replays of a Ping (bounded recent-id ring): an attacker can only
  // replay authentic Pings, and each one otherwise triggers a Pong + a Ping and
  // a probe timer (H-05).
  const auto seen = std::find(recent_ping_ids_.begin(), recent_ping_ids_.end(), ping.tx_id);
  if (seen != recent_ping_ids_.end()) {
    return;
  }
  recent_ping_ids_.push_back(ping.tx_id);
  if (recent_ping_ids_.size() > k_max_recent_pings) {
    recent_ping_ids_.pop_front();
  }
  // A ping proves the sender's source endpoint reaches us: record it as a
  // candidate and punch back if we have no direct path yet.
  if (udp_source) {
    const dojio::Ipv6Endpoint source6 = to_v6(*udp_source);
    index_endpoint(source6, peer);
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
      send_ping(*state, source6);
      if (state->state == PeerPathState::NoPath) {
        start_probing(peer);
      }
    }
  }
  auto buffer = acquire_send_buffer();
  const dojio::Ipv6Endpoint reported = udp_source ? to_v6(*udp_source) : dojio::Ipv6Endpoint{};
  const auto encoded = encode_disco_pong_into(buffer, disco_private_, state->disco, ping.tx_id, reported);
  if (!encoded) {
    release_send_buffer(std::move(buffer));
    return;
  }
  stats_.disco_pongs_sent += 1U;
  if (udp_source) {
    send_udp(std::move(buffer), *udp_source);
  } else if (derp_send_) {
    derp_send_(peer, std::move(buffer));
  } else {
    release_send_buffer(std::move(buffer));
  }
}

void Magicsock::on_disco_pong(const NodePublic& peer, const DiscoPong& pong, std::optional<IpEndpoint> udp_source) {
  stats_.disco_pongs_received += 1U;
  detail::log(LogLevel::Debug, "magicsock: Disco Pong received from peer {}{}", peer.to_string(),
              udp_source ? fmt::format(" via {}", endpoint_to_string(*udp_source)) : std::string(" over DERP"));
  auto* state = find_peer(peer);
  if (state == nullptr) {
    return;
  }
  const auto probe_it = outstanding_.find(pong.tx_id);
  if (probe_it == outstanding_.end()) {
    // No matching outstanding probe: never touch the active path. A Pong's
    // tx_id is the only value bound to a challenge we sent, so an unsolicited
    // or replayed Pong (with a spoofed source) must not redirect traffic
    // (H-05).
    return;
  }
  {
    ring_.cancel(probe_it->second.timer);
    outstanding_.erase(probe_it);
    // Promote only on the observed UDP source: a Pong relayed over DERP carries
    // a peer-reported source that must never select the direct path (H-05).
    if (!udp_source) {
      return;
    }
    const IpEndpoint observed = *udp_source;
    if (!can_reach(observed) || is_unspecified(observed)) {
      return;
    }
    if (state->state == PeerPathState::DirectActive && fresh(*state)) {
      // The direct path is already healthy: a Pong from another probe endpoint
      // (every candidate of a round answers) must not make the path flap between
      // equivalent endpoints. Only a Pong on the active endpoint refreshes it;
      // endpoint roaming is handled by the heartbeat path below.
      if (state->active && *state->active == observed) {
        state->last_pong = std::chrono::steady_clock::now();
      }
      return;
    }
    promote(*state, observed);
  }
}

void Magicsock::on_disco_call_me_maybe(const NodePublic& peer, const DiscoCallMeMaybe& message) {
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
  } else {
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
  // Answer the first CallMeMaybe from this peer with our own endpoint set: it
  // lets the initiator (whose early CallMeMaybe may have arrived before we
  // registered the peer) complete the endpoint exchange after authentication.
  // A single reply per peer bounds the exchange (H-04).
  if (!state->call_me_maybe_replied && state->state != PeerPathState::DirectActive) {
    state->call_me_maybe_replied = true;
    send_call_me_maybe(peer);
  }
}

void Magicsock::send_call_me_maybe(const NodePublic& peer) {
  const auto* state = find_peer(peer);
  if (state == nullptr || !derp_send_) {
    return;
  }
  detail::log(LogLevel::Debug, "magicsock: CallMeMaybe -> peer {} with {} local endpoint(s)", peer.to_string(),
              endpoints_.size());
  auto buffer = acquire_send_buffer();
  const auto encoded = encode_disco_call_me_maybe_into(buffer, disco_private_, state->disco, endpoints_, resource_);
  if (!encoded) {
    release_send_buffer(std::move(buffer));
    return;
  }
  stats_.call_me_maybe_sent += 1U;
  derp_send_(peer, std::move(buffer));
}

void Magicsock::advertise_endpoints() {
  for (const auto& [node, state] : peers_) {
    (void)state;
    send_call_me_maybe(node);
  }
}

// ---------------------------------------------------------------------------
// Probing, promotion, heartbeat (the path state machine)
// ---------------------------------------------------------------------------

void Magicsock::start_probing(const NodePublic& peer) {
  auto* state = find_peer(peer);
  if (state == nullptr || closed_) {
    return;
  }
  if (state->probe_timer != dojio::k_invalid_operation_id) {
    ring_.cancel(state->probe_timer);
    state->probe_timer = dojio::k_invalid_operation_id;
  }
  state->state = PeerPathState::Probing;
  state->probe_rounds_left = options_.probe_rounds;
  detail::log(LogLevel::Debug, "magicsock: path to peer {} -> Probing ({} candidate endpoint(s), {} rounds)",
              peer.to_string(), state->candidates.size(), options_.probe_rounds);
  probe_round(peer);
}

void Magicsock::probe_round(const NodePublic& peer) {
  if (closed_) {
    return;
  }
  auto* state = find_peer(peer);
  if (state == nullptr || state->state != PeerPathState::Probing || state->probe_rounds_left == 0U) {
    return;
  }
  state->probe_rounds_left -= 1U;
  std::size_t sent = 0;
  for (const auto& candidate : state->candidates) {
    if (sent >= k_max_probe_candidates) {
      break;
    }
    const IpEndpoint target = to_ip_endpoint(candidate);
    if (!can_reach(target)) {
      detail::log(LogLevel::Debug, "magicsock: skipping candidate {} (no socket for its family)",
                  endpoint_to_string(target));
      continue;
    }
    detail::log(LogLevel::Debug, "magicsock: Disco Ping -> {} (round {}, peer {})", endpoint_to_string(target),
                state->probe_rounds_left + 1U, peer.to_string());
    send_ping(*state, candidate);
    sent += 1U;
  }
  if (state->probe_rounds_left > 0U) {
    state->probe_timer =
        ring_.submit(dojio::Timer{options_.probe_interval},
                     [self = self_, peer](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult> result) {
                       if (!result) {
                         return; // cancelled: a new probe round was started
                       }
                       if (self->closed_) {
                         return;
                       }
                       self->probe_round(peer);
                     });
    return;
  }
  // Probe window exhausted without a Pong: leave Probing so a late Disco Ping
  // from the peer can start a fresh round (and so we never claim a path we do
  // not have).
  if (state->state == PeerPathState::Probing) {
    state->state = PeerPathState::NoPath;
  }
}

void Magicsock::send_ping(PeerState& state, dojio::Ipv6Endpoint target) {
  if (outstanding_.size() >= k_max_outstanding_probes) {
    return; // bounded in-flight probe timers (H-05)
  }
  const DiscoTxId tx_id = random_tx_id();
  auto buffer = acquire_send_buffer();
  const auto encoded = encode_disco_ping_into(buffer, disco_private_, state.disco, node_public(), tx_id);
  if (!encoded) {
    release_send_buffer(std::move(buffer));
    return;
  }
  ProbeEntry entry{};
  entry.peer = state.node;
  entry.target = target;
  entry.timer = ring_.submit(dojio::Timer{options_.probe_timeout},
                             [self = self_, tx_id](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult>) {
                               if (self->closed_) {
                                 return;
                               }
                               self->outstanding_.erase(tx_id);
                             });
  outstanding_.emplace(tx_id, entry);
  stats_.disco_pings_sent += 1U;
  send_udp(std::move(buffer), to_ip_endpoint(target));
}

void Magicsock::promote(PeerState& state, IpEndpoint observed) {
  const bool promoted = state.state != PeerPathState::DirectActive;
  const bool roamed = state.active.has_value() && *state.active != observed;
  if (promoted || roamed) {
    detail::log(LogLevel::Debug, "magicsock: {} for peer {}: DirectActive via {}",
                promoted ? "hole punched" : "direct path roamed", state.node.to_string(), endpoint_to_string(observed));
  }
  state.state = PeerPathState::DirectActive;
  state.active = observed;
  state.last_pong = std::chrono::steady_clock::now();
  state.demoted_at = {};
  state.probe_rounds_left = 0U;
  if (state.probe_timer != dojio::k_invalid_operation_id) {
    ring_.cancel(state.probe_timer);
    state.probe_timer = dojio::k_invalid_operation_id;
  }
  index_endpoint(to_v6(observed), state.node);
  if (state.heartbeat_timer == dojio::k_invalid_operation_id) {
    state.heartbeat_timer =
        ring_.submit(dojio::Timer{options_.heartbeat_interval},
                     [self = self_, peer = state.node](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult> result) {
                       if (!result) {
                         return; // cancelled: the path was promoted or torn down
                       }
                       if (self->closed_) {
                         return;
                       }
                       self->heartbeat_tick(peer);
                     });
  }
}

void Magicsock::heartbeat_tick(const NodePublic& peer) {
  if (closed_) {
    return;
  }
  auto* state = find_peer(peer);
  if (state == nullptr) {
    return;
  }
  // This timer has fired; a later promote() must be able to arm a new one.
  state->heartbeat_timer = dojio::k_invalid_operation_id;
  if (state->state == PeerPathState::DirectActive && !fresh(*state)) {
    // Silence beyond the heartbeat timeout: demote; DERP takes the traffic.
    state->state = PeerPathState::Degraded;
    state->demoted_at = std::chrono::steady_clock::now();
    detail::log(LogLevel::Warn, "magicsock: direct path to peer {} went silent, falling back to DERP",
                peer.to_string());
  } else if (state->state == PeerPathState::Degraded &&
             std::chrono::steady_clock::now() - state->demoted_at > options_.heartbeat_timeout) {
    // Still no pong: drop the path entirely and punch again.
    state->state = PeerPathState::NoPath;
    state->active.reset();
    detail::log(LogLevel::Warn, "magicsock: direct path to peer {} lost, punching again", peer.to_string());
    // Re-advertise endpoints so the peer punches back onto the new mapping.
    send_call_me_maybe(peer);
    start_probing(peer);
    return;
  }
  if ((state->state == PeerPathState::DirectActive || state->state == PeerPathState::Degraded) && state->active) {
    // Heartbeat: a Disco Ping on the direct path; the Pong refreshes last_pong.
    // Degraded peers keep pinging too, so a transient blip recovers immediately
    // instead of waiting for the full heartbeat timeout to reach NoPath.
    send_ping(*state, to_v6(*state->active));
  }
  state->heartbeat_timer =
      ring_.submit(dojio::Timer{options_.heartbeat_interval},
                   [self = self_, peer](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult> result) {
                     if (!result) {
                       return; // cancelled
                     }
                     if (self->closed_) {
                       return;
                     }
                     self->heartbeat_tick(peer);
                   });
}

// ---------------------------------------------------------------------------
// Sending
// ---------------------------------------------------------------------------

dojio::FileDescriptor Magicsock::socket_for(const IpEndpoint& target) const {
  if (std::holds_alternative<dojio::Ipv4Endpoint>(target)) {
    return fd4_;
  }
  return fd6_;
}

bool Magicsock::can_reach(const IpEndpoint& target) const noexcept { return static_cast<bool>(socket_for(target)); }

void Magicsock::index_endpoint(dojio::Ipv6Endpoint endpoint, const NodePublic& node) {
  const auto it = endpoint_index_.find(endpoint);
  if (it != endpoint_index_.end()) {
    it->second = node;
    return;
  }
  if (endpoint_index_.size() >= k_max_endpoint_index) {
    return; // bounded: a spoofed source cannot grow the index without limit
  }
  endpoint_index_.emplace(endpoint, node);
}

void Magicsock::send_udp(PmrVector<std::uint8_t> packet, IpEndpoint target) {
  const dojio::FileDescriptor fd = socket_for(target);
  if (!fd) {
    return;
  }
  stats_.udp_packets_sent += 1U;
  ring_.submit(dojio::send_to(fd, std::move(packet), target),
               [self = self_](dojio::RingEngine&, dojio::Result<dojio::SendToResult<PmrVector<std::uint8_t>>> result) {
                 if (self->closed_) {
                   return;
                 }
                 if (result) {
                   self->release_send_buffer(std::move(result->buffer));
                   return;
                 }
                 self->stats_.udp_send_errors += 1U;
                 if (self->stats_.udp_send_errors == 1U) {
                   detail::log(LogLevel::Warn, "magicsock: direct UDP send failed: {}",
                               dojio::detail::describe(result.error()));
                 }
               });
}

void Magicsock::send_packet(const NodePublic& peer, PmrVector<std::uint8_t> payload) {
  if (closed_) {
    return;
  }
  auto* state = find_peer(peer);
  if (state != nullptr && state->state == PeerPathState::DirectActive && fresh(*state) && state->active) {
    // Primary path: direct UDP hole-punched endpoint.
    stats_.direct_sends += 1U;
    if (stats_.direct_sends == 1U) {
      detail::log(LogLevel::Info, "magicsock: tunnel data now flowing over the direct UDP path to {}",
                  endpoint_to_string(*state->active));
    }
    send_udp(std::move(payload), *state->active);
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
  if (derp_send_) {
    derp_send_(peer, std::move(payload));
  }
}

void Magicsock::send_control(const NodePublic& peer, PmrVector<std::uint8_t> payload) {
  if (closed_) {
    return;
  }
  auto* state = find_peer(peer);
  if (state != nullptr && state->state == PeerPathState::DirectActive && fresh(*state) && state->active) {
    send_udp(std::move(payload), *state->active);
    return;
  }
  // Control/handshake frames may always use DERP, even when the data-plane
  // fallback is disabled: they bootstrap the direct path (H-04). The fallback
  // counters deliberately stay untouched so they still describe data traffic.
  if (derp_send_) {
    derp_send_(peer, std::move(payload));
  }
}

PmrVector<std::uint8_t> Magicsock::acquire_send_buffer() {
  if (!send_free_.empty()) {
    PmrVector<std::uint8_t> buffer = std::move(send_free_.back());
    send_free_.pop_back();
    buffer.clear();
    return buffer;
  }
  return PmrVector<std::uint8_t>(resource_);
}

void Magicsock::release_send_buffer(PmrVector<std::uint8_t> buffer) {
  buffer.clear();
  if (send_free_.size() < k_max_send_buffers) {
    send_free_.push_back(std::move(buffer));
  }
}

// ---------------------------------------------------------------------------
// Endpoint gathering and STUN
// ---------------------------------------------------------------------------

void Magicsock::discover_local_endpoints() {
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

void Magicsock::add_endpoint(dojio::Ipv6Endpoint endpoint) {
  if (contains_endpoint(endpoints_, endpoint)) {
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

void Magicsock::add_reflexive_endpoint(dojio::Ipv6Endpoint endpoint) {
  // A STUN-mapped endpoint is the one a NAT will actually let through: put it
  // at the front so it is always inside the probe-candidate budget.
  const auto it = std::find_if(endpoints_.begin(), endpoints_.end(), [&endpoint](const dojio::Ipv6Endpoint& existing) {
    return same_ipv6_endpoint(existing, endpoint);
  });
  if (it != endpoints_.end()) {
    endpoints_.erase(it);
  }
  endpoints_.insert(endpoints_.begin(), endpoint);
  detail::log(LogLevel::Debug, "magicsock: reflexive endpoint {}", endpoint_to_string(to_ip_endpoint(endpoint)));
}

void Magicsock::notify_endpoints_changed() {
  bool same = endpoints_.size() == advertised_.size();
  for (std::size_t i = 0; same && i < endpoints_.size(); i += 1U) {
    same = endpoints_[i].address == advertised_[i].address && endpoints_[i].port == advertised_[i].port;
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
  for (auto& entry : peers_) {
    if (entry.second.state == PeerPathState::NoPath) {
      start_probing(entry.first);
    }
  }
}

void Magicsock::stun_round() {
  if (closed_) {
    return;
  }
  // Responses to the previous round arrive asynchronously (on the ring) while
  // this one runs, so judge the back-off on the count observed since then.
  const std::uint32_t responses_last_round = stun_round_responses_;
  stun_round_responses_ = 0;
  for (const auto& server : stun_servers_) {
    detail::log(LogLevel::Debug, "magicsock: STUN binding request -> {}", endpoint_to_string(server));
    const auto request = make_stun_binding_request();
    // The encoded request moves straight into the send operation; its buffer is
    // recycled into the free list when the send completes.
    auto buffer = encode_stun_binding_request(request, "tailpeer", resource_);
    StunProbe probe{};
    probe.server = server;
    probe.timer =
        ring_.submit(dojio::Timer{options_.stun_timeout},
                     [self = self_, tx_id = request.tx_id](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult>) {
                       if (self->closed_) {
                         return;
                       }
                       self->stun_pending_.erase(tx_id);
                     });
    stun_pending_.emplace(request.tx_id, probe);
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
  stun_timer_ = ring_.submit(dojio::Timer{stun_delay},
                             [self = self_](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult> result) {
                               if (!result) {
                                 return; // cancelled
                               }
                               if (self->closed_) {
                                 return;
                               }
                               self->stun_round();
                             });
}

void Magicsock::handle_stun_packet(std::span<const std::uint8_t> packet) {
  StunTxId tx_id{};
  std::copy(packet.begin() + 8, packet.begin() + 20, tx_id.begin());
  const auto it = stun_pending_.find(tx_id);
  if (it == stun_pending_.end()) {
    return;
  }
  ring_.cancel(it->second.timer);
  stun_pending_.erase(it);
  const auto mapped = parse_stun_binding_response(packet, tx_id);
  if (!mapped) {
    return;
  }
  stats_.stun_responses += 1U;
  stun_round_responses_ += 1U;
  reflexive_known_ = true;
  if (mapped->is_ipv6) {
    detail::log(LogLevel::Debug, "magicsock: STUN mapped endpoint {}", endpoint_to_string(mapped->ipv6));
    add_reflexive_endpoint(mapped->ipv6);
  } else {
    detail::log(LogLevel::Debug, "magicsock: STUN mapped endpoint {}", endpoint_to_string(mapped->ipv4));
    add_reflexive_endpoint(to_v6(mapped->ipv4));
  }
  notify_endpoints_changed();
}

} // namespace tailpeer
