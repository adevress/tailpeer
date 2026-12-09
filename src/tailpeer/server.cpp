#include <tailpeer/server.hpp>

#include <algorithm>
#include <chrono>
#include <functional>
#include <memory>
#include <random>
#include <utility>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <dojio/dojio_memory.hpp>
#include <dojio/operations.hpp>
#include <fmt/format.h>

#include <tailpeer/magicsock.hpp>
#include <tailpeer/meow.hpp>
#include <tailpeer/stun.hpp>

#include "derp_fetch.hpp"
#include "derp_node_util.hpp"
#include "host_resolve.hpp"
#include "log.hpp"
#include "region_select.hpp"
#include "relay.hpp"
#include "tunnel.hpp"

namespace tailpeer {

namespace detail {

namespace {

std::uint16_t read_be16(std::span<const std::uint8_t> data, std::size_t offset) {
  return static_cast<std::uint16_t>((static_cast<std::uint16_t>(data[offset]) << 8U) |
                                    static_cast<std::uint16_t>(data[offset + 1U]));
}

std::uint32_t read_be32(std::span<const std::uint8_t> data, std::size_t offset) {
  return (static_cast<std::uint32_t>(data[offset]) << 24U) | (static_cast<std::uint32_t>(data[offset + 1U]) << 16U) |
         (static_cast<std::uint32_t>(data[offset + 2U]) << 8U) | static_cast<std::uint32_t>(data[offset + 3U]);
}

/// DERP node port used by the Tailscale map when DERPPort is absent.
constexpr std::uint16_t k_default_derp_port = 443;

/// Upper bound on concurrently registered client sessions (H-04): a stranger
/// that can reach the relay must not be able to grow the session table without
/// bound.
constexpr std::size_t k_max_sessions = 1024U;

/// True when a destination port falls in one of the configured ranges.
bool port_in_ranges(std::uint16_t port, std::span<const PortRange> ranges) noexcept {
  for (const auto& range : ranges) {
    if (port >= range.first && port <= range.last) {
      return true;
    }
  }
  return false;
}

RelayNode relay_node_for(const DerpNode& node, bool allow_plaintext_relay) {
  RelayNode out;
  out.host = node_transport_host(node);
  out.port = node.derp_port > 0 ? static_cast<std::uint16_t>(node.derp_port) : k_default_derp_port;
  // Tailcat uses HostName as the TLS SNI / certificate server name; CertName
  // is a separate optional certificate pin, not the SNI.
  out.tls_name = node.host_name.empty() ? out.host : node.host_name;
  // Plaintext mode is only reachable through the explicit local option, never
  // through an attacker-controlled address or DERP map (H-01).
  out.insecure_for_tests = allow_plaintext_relay;
  return out;
}

DerpRegion address_region(const DerpRegion& region, std::pmr::memory_resource* resource) {
  DerpRegion out(resource);
  out.region_id = region.region_id;
  out.region_code = region.region_code;
  out.region_name = region.region_name;
  for (const auto& node : region.nodes) {
    if (node.stun_only) {
      continue;
    }
    // Tailcat's ConnInfo.Addr() elides fields that ParseAddr restores
    // (node RegionID and Name when HostName is present). Keeping them off the
    // wire makes the address byte-identical to the Go implementation.
    DerpNode copy = node;
    copy.region_id = 0;
    if (!copy.host_name.empty()) {
      copy.name.clear();
    }
    out.nodes.push_back(std::move(copy));
  }
  if (out.nodes.empty()) {
    out.nodes.push_back(DerpNode{});
  }
  return out;
}

} // namespace

/// A minimal RFC 5389 STUN responder on one UDP port: answers binding requests
/// with XOR-MAPPED-ADDRESS = the observed source. Runs entirely on the ring.
/// It backs the `tailpeer tool stun` diagnostic and local test fixtures; tunnel
/// servers use the STUN endpoints advertised by their DERP region.
class StunResponder {
public:
  StunResponder(dojio::RingEngine& ring, std::pmr::memory_resource* resource)
      : ring_(ring), resource_(resource), recv_buf_(resource), alive_(dojio::SharedValue<bool>::make(resource, true)) {}

  ~StunResponder() { close(); }

  Result<void> start(std::uint16_t port) {
    const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
      return tl::unexpected(make_error(ErrorOpcode::IoFailure, "stun socket() failed", errno));
    }
    int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_ANY);
    address.sin_port = htons(port);
    if (::bind(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
      const int saved = errno;
      ::close(fd);
      return tl::unexpected(make_error(ErrorOpcode::IoFailure, "stun bind() failed", saved));
    }
    socklen_t length = sizeof(address);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&address), &length) == 0) {
      port_ = ntohs(address.sin_port);
    } else {
      port_ = port;
    }
    fd_ = dojio::FileDescriptor{fd};
    recv_buf_ = PmrVector<std::uint8_t>(2048U, resource_);
    recv_loop();
    return {};
  }

  void close() {
    if (closed_) {
      return;
    }
    closed_ = true;
    *alive_ = false;
    if (recv_op_ != dojio::k_invalid_operation_id) {
      ring_.cancel(recv_op_);
      recv_op_ = dojio::k_invalid_operation_id;
    }
    if (fd_) {
      ::close(fd_.value());
      fd_ = dojio::FileDescriptor{};
    }
  }

  [[nodiscard]] std::uint16_t port() const noexcept { return port_; }

private:
  void recv_loop() {
    if (closed_ || !fd_) {
      return;
    }
    recv_op_ = ring_.submit(
        dojio::recv_from(fd_, std::move(recv_buf_)),
        [this, alive = alive_](dojio::RingEngine&,
                               dojio::Result<dojio::RecvFromResult<PmrVector<std::uint8_t>>> result) {
          // Check the lifetime token first: `this` may already be gone when a
          // queued completion runs after the server has been destroyed.
          if (!*alive || closed_) {
            return;
          }
          if (!result) {
            recv_buf_ = PmrVector<std::uint8_t>(2048U, resource_);
            recv_loop();
            return;
          }
          const auto count = static_cast<std::size_t>(result->size);
          const auto packet = std::span<const std::uint8_t>(result->buffer.data(), count);
          if (count >= 20U && read_be16(packet, 0) == k_stun_binding_request &&
              read_be32(packet, 4) == k_stun_magic_cookie) {
            auto response = encode_stun_binding_response(packet, result->peer, resource_);
            ring_.submit(dojio::send_to(fd_, std::move(response), result->peer),
                         [](dojio::RingEngine&, dojio::Result<dojio::SendToResult<PmrVector<std::uint8_t>>>) {});
          }
          recv_buf_ = std::move(result->buffer);
          recv_buf_.resize(2048U);
          recv_loop();
        });
  }

  dojio::RingEngine& ring_;
  std::pmr::memory_resource* resource_;
  dojio::FileDescriptor fd_;
  PmrVector<std::uint8_t> recv_buf_;
  dojio::OperationId recv_op_{};
  std::uint16_t port_ = 0;
  bool closed_ = false;
  dojio::SharedValue<bool> alive_;
};

/// State shared (via dojio::SharedValue, per misc/DOJIO_USAGE_GUIDELINE.md
/// rules #1/#2: value captures only, never references or std::shared_ptr) by
/// the drain_tcp polling loop across its dojio::Timer submissions.
struct ServerDrainState {
  ServerImpl* self = nullptr;
  std::chrono::steady_clock::time_point deadline{};
  std::function<void(dojio::RingEngine&, Result<void>)> callback;
  dojio::SharedValue<bool> alive;
};

/// One drain_tcp poll iteration; resubmits itself through a direct lambda.
void drain_tcp_tick(dojio::SharedValue<ServerDrainState> state);

class ServerImpl {
public:
  friend void drain_tcp_tick(dojio::SharedValue<ServerDrainState> state);

  ServerImpl(dojio::RingEngine& ring, ServerOptions options, std::pmr::memory_resource* resource)
      : ring_(ring), resource_(resource), options_(std::move(options)), listeners_(resource), sessions_(resource) {
    alive_ = dojio::SharedValue<bool>::make(resource, true);
  }

  ~ServerImpl() { close(); }

  Result<void> init() {
    if (options_.key.is_zero()) {
      key_ = NodePrivate::generate();
    } else {
      key_ = options_.key;
    }
    if (options_.disable_preshared_key) {
      psk_ = PresharedKey{};
    } else if (options_.preshared_key.is_zero()) {
      psk_ = PresharedKey::generate();
    } else {
      psk_ = options_.preshared_key;
    }
    if (options_.derp_map_url.empty()) {
      options_.derp_map_url = std::string(k_default_derp_map_url);
    }
    return {};
  }

  void set_allow_client(std::function<bool(const NodePublic&)> allow_fn) { allow_client_ = std::move(allow_fn); }

  void set_on_tcp(std::function<void(dojio::RingEngine&, std::uint16_t, TcpStream)> handler) {
    on_tcp_ = std::move(handler);
  }

  void set_on_udp(std::function<void(dojio::RingEngine&, std::uint16_t, UdpFlow)> handler) {
    on_udp_ = std::move(handler);
  }

  void set_on_tcp_forward(std::function<void(dojio::RingEngine&, IpEndpoint, TcpStream)> handler) {
    on_tcp_forward_ = std::move(handler);
  }

  void set_on_udp_forward(std::function<void(dojio::RingEngine&, IpEndpoint, UdpFlow)> handler) {
    on_udp_forward_ = std::move(handler);
  }

  void start(std::function<void(dojio::RingEngine&, Result<Addr>)> callback) {
    if (started_) {
      if (addr_.empty()) {
        callback(ring_, tl::unexpected(make_error(ErrorOpcode::Closed, "server closed")));
      } else {
        callback(ring_, addr_);
      }
      return;
    }
    started_ = true;
    start_callback_ = std::move(callback);
    resolve_region();
  }

  Result<Listener> listen_tcp(std::uint16_t port) {
    auto listener = dojio::SharedValue<TunnelListener>::make(resource_, ring_, port, resource_);
    listener->set_close_handler([this, port, alive = alive_]() {
      // A listener handle may outlive the server: never touch listeners_ once
      // the server is gone (C-03 #6).
      if (*alive) {
        listeners_.erase(port);
      }
    });
    listeners_[port] = listener;
    log(LogLevel::Debug, "server: listening on tunnel TCP port {}", port);
    for (auto& [key, session] : sessions_) {
      session->register_listener(port, listener);
    }
    auto handle = listener; // SharedValue copy shares the listener
    return Listener{std::move(handle)};
  }

  Result<Listener> listen_udp(std::uint16_t port) {
    auto listener = dojio::SharedValue<TunnelListener>::make(resource_, ring_, port, resource_);
    listener->set_close_handler([this, port, alive = alive_]() {
      // See listen_tcp: guard against a listener outliving the server (C-03 #6).
      if (*alive) {
        listeners_.erase(port);
      }
    });
    listeners_[port] = listener;
    log(LogLevel::Debug, "server: listening on tunnel UDP port {}", port);
    for (auto& [key, session] : sessions_) {
      session->register_listener(port, listener);
    }
    auto handle = listener; // SharedValue copy shares the listener
    return Listener{std::move(handle)};
  }

  bool disconnect_client(const NodePublic& client_key) {
    const auto it = sessions_.find(client_key);
    if (it == sessions_.end()) {
      return false;
    }
    it->second->close();
    sessions_.erase(it);
    if (magicsock_) {
      magicsock_->remove_peer(client_key);
    }
    return true;
  }

  void drain_tcp(std::chrono::nanoseconds timeout, std::function<void(dojio::RingEngine&, Result<void>)> callback) {
    if (active_streams() == 0) {
      callback(ring_, Result<void>{});
      return;
    }
    auto deadline = std::chrono::steady_clock::now() + timeout;
    auto state = dojio::SharedValue<ServerDrainState>::make(resource_, this, deadline, std::move(callback), alive_);
    drain_tcp_tick(state);
  }

  [[nodiscard]] Addr tailcat_addr() const { return addr_; }
  [[nodiscard]] dojio::Ipv6Endpoint local_ula_addr() const noexcept { return tc_addr_for_key(key_.public_key()); }
  [[nodiscard]] NodePublic public_key() const noexcept { return key_.public_key(); }
  [[nodiscard]] dojio::RingEngine& ring() const noexcept { return ring_; }
  [[nodiscard]] PeerPathState peer_path_state(const NodePublic& client_key) const {
    return magicsock_ ? magicsock_->peer_state(client_key) : PeerPathState::NoPath;
  }
  [[nodiscard]] MagicsockStats magicsock_stats() const { return magicsock_ ? magicsock_->stats() : MagicsockStats{}; }

  void close() {
    if (closed_) {
      return;
    }
    closed_ = true;
    *alive_ = false;
    cancel_relay_reconnect();
    cancel_relay_connect_timeout();
    PmrVector<std::shared_ptr<TunnelSession>> sessions(resource_);
    sessions.reserve(sessions_.size());
    for (auto& [key, session] : sessions_) {
      sessions.push_back(session);
    }
    sessions_.clear();
    for (auto& session : sessions) {
      session->close();
    }
    PmrVector<dojio::SharedValue<TunnelListener>> listeners(resource_);
    listeners.reserve(listeners_.size());
    for (auto& [port, listener] : listeners_) {
      listeners.push_back(listener);
    }
    listeners_.clear();
    for (auto& listener : listeners) {
      listener->close();
    }
    if (relay_) {
      relay_->close();
      relay_.reset();
    }
    if (pending_relay_) {
      pending_relay_->close();
      pending_relay_.reset();
    }
    if (magicsock_) {
      magicsock_->close();
      magicsock_.reset();
    }
  }

private:
  void resolve_region() {
    auto alive = alive_;
    if (options_.region.has_value()) {
      on_region(Result<DerpRegion>{copy_region(*options_.region, resource_)});
      return;
    }
    if (options_.derp_map.has_value()) {
      select_region(
          ring_, *options_.derp_map, options_.region_id,
          [this, alive](Result<DerpRegion> region) {
            if (*alive) {
              on_region(std::move(region));
            }
          },
          resource_);
      return;
    }
    DerpMapFetchOptions fetch;
    fetch.url = options_.derp_map_url;
    fetch.for_server = true;
    fetch_derp_map(
        ring_, std::move(fetch),
        [this, alive](Result<DerpMap> map) {
          if (!*alive) {
            return;
          }
          if (!map) {
            fail_start(std::move(map.error()));
            return;
          }
          select_region(
              ring_, std::move(*map), options_.region_id,
              [this, alive](Result<DerpRegion> region) {
                if (*alive) {
                  on_region(std::move(region));
                }
              },
              resource_);
        },
        resource_);
  }

  void on_region(Result<DerpRegion> region) {
    if (!region) {
      fail_start(std::move(region.error()));
      return;
    }
    region_ = copy_region(*region, resource_);
    if (options_.region_id <= 0) {
      // Match tailcat Expand: shuffle the relay nodes once for an auto-selected
      // region, before they are encoded into the tailcat address.
      shuffle_region_nodes(region_);
    }
    build_addr(region_);

    auto alive = alive_;
    resolve_stun_servers(
        ring_, region_,
        [this, alive](std::vector<IpEndpoint> stun_servers) {
          if (!*alive || closed_) {
            return;
          }
          MagicsockOptions ms_options;
          ms_options.disable_derp_fallback = options_.disable_derp_fallback;
          ms_options.stun_servers = std::move(stun_servers);
          start_region(std::move(ms_options));
        },
        resource_);
  }

  void start_region(MagicsockOptions ms_options) {
    magicsock_ = Magicsock::create(ring_, key_, ms_options, resource_);
    magicsock_->set_derp_send_handler([this](NodePublic peer, PmrVector<std::uint8_t> payload) {
      if (relay_) {
        relay_->send_packet(peer, std::move(payload));
      }
    });
    magicsock_->set_packet_handler([this](NodePublic peer, PmrVector<std::uint8_t> payload) {
      const auto it = sessions_.find(peer);
      if (it != sessions_.end()) {
        it->second->handle_payload(std::move(payload));
      }
    });
    magicsock_->start();

    log(LogLevel::Debug, "server: DERP region {} ({}), {} STUN server(s)", region_.region_id, region_.region_code,
        ms_options.stun_servers.size());
    connect_relay();
  }

  void build_addr(const DerpRegion& region) {
    ConnInfo info;
    info.server_public = key_.public_key();
    info.server_disco_public = key_.disco_public_key();
    info.preshared_key = psk_;
    info.hybrid = options_.hybrid;
    info.region.push_back(address_region(region, resource_));
    info.region_id = 0;
    addr_ = Addr{info.to_addr()};
  }

  void connect_relay() {
    relay_candidates_.clear();
    for (const auto& node : region_.nodes) {
      if (node.stun_only) {
        continue;
      }
      const auto relay = relay_node_for(node, options_.allow_plaintext_relay);
      if (relay.host.empty()) {
        continue;
      }
      relay_candidates_.push_back(relay);
    }
    if (relay_candidates_.empty()) {
      fail_start(make_error(ErrorOpcode::InvalidAddress, "selected DERP region has no relay node"));
      return;
    }
    relay_candidate_index_ = 0;
    try_next_relay();
  }

  void try_next_relay() {
    if (!*alive_) {
      return;
    }
    if (relay_candidate_index_ >= relay_candidates_.size()) {
      const auto error = make_error(ErrorOpcode::IoFailure,
                                    fmt::format("cannot connect to any DERP relay in region {}", region_.region_id));
      if (start_notified_) {
        log(LogLevel::Warn, "server: {}", error.message);
        schedule_relay_reconnect();
      } else {
        fail_start(std::move(error));
      }
      return;
    }
    const RelayNode node = relay_candidates_[relay_candidate_index_++];
    auto relay = std::make_shared<DerpRelayClient>(ring_, key_, node, resource_);
    pending_relay_ = relay;
    arm_relay_connect_timeout(relay);
    auto alive = alive_;
    relay->set_packet_handler([this, alive](const NodePublic& source, PmrVector<std::uint8_t> payload) {
      if (!*alive || closed_) {
        return;
      }
      on_relay_packet(source, std::move(payload));
    });
    relay->set_peer_gone_handler([this, alive](const NodePublic& peer, PeerGoneReason reason) {
      if (!*alive || closed_) {
        return;
      }
      if (reason == PeerGoneReason::NotHere) {
        // The relay has no forward path to this peer yet (it has not logged in
        // or is reconnecting). Nothing was ever established, so nothing to
        // tear down; it is also rate-limited on the relay side.
        log(LogLevel::Debug, "server: relay has no path to peer {} yet (PeerGone NotHere)", peer.to_string());
        return;
      }
      log(LogLevel::Debug, "server: relay reports peer {} gone", peer.to_string());
      // Symmetric with the client's `drop_session_if_no_direct_path`: a session
      // whose direct UDP path is healthy survives a DERP flap, but on the relay
      // path both ends must recreate the session together (or the AEAD counter
      // and stream-id spaces desynchronise).
      if (magicsock_ && magicsock_->peer_state(peer) == PeerPathState::DirectActive) {
        return;
      }
      const auto it = sessions_.find(peer);
      if (it != sessions_.end()) {
        it->second->close();
        sessions_.erase(it);
      }
      if (magicsock_) {
        magicsock_->remove_peer(peer);
      }
    });
    relay->set_close_handler([this, alive](std::shared_ptr<DerpRelayClient> closed) {
      if (!*alive) {
        return;
      }
      if (closed == pending_relay_) {
        pending_relay_.reset();
        cancel_relay_connect_timeout();
      }
      if (closed != relay_) {
        return;
      }
      log(LogLevel::Warn, "server: DERP relay connection closed");
      relay_.reset();
      close_non_direct_sessions();
      schedule_relay_reconnect();
    });
    log(LogLevel::Debug, "server: connecting outbound to DERP relay {}:{} ({})", node.host, node.port, node.tls_name);
    relay->connect(
        [this, relay, alive](std::shared_ptr<DerpRelayClient>) {
          if (!*alive || closed_) {
            relay->close();
            return;
          }
          pending_relay_.reset();
          cancel_relay_connect_timeout();
          relay_ = relay;
          reconnect_attempt_ = 0;
          cancel_relay_reconnect();
          log(LogLevel::Info, "server: DERP relay session ready (region {})", region_.region_id);
          notify_started();
        },
        [this, relay, alive](TailpeerError error) {
          if (!*alive || closed_) {
            return;
          }
          if (pending_relay_ == relay) {
            pending_relay_.reset();
            cancel_relay_connect_timeout();
          }
          log(LogLevel::Warn, "server: DERP relay attempt failed: {}", error.message);
          try_next_relay();
        });
  }

  /// Bounds a single relay connect + TLS + HTTP-upgrade attempt. Without it a
  /// blackholed node stalls startup/failover on the kernel's ~127s SYN timeout
  /// (or indefinitely if the TCP connection is accepted but TLS stalls).
  void arm_relay_connect_timeout(const std::shared_ptr<DerpRelayClient>& relay) {
    cancel_relay_connect_timeout();
    auto alive = alive_;
    // The timer callback captures the relay by raw pointer plus its SharedValue
    // liveness flag (never a std::shared_ptr), per DOJIO_USAGE_GUIDELINE.md
    // rules #1/#2; pending_relay_ keeps the object alive until the timer is
    // cancelled or fires.
    DerpRelayClient* relay_ptr = relay.get();
    auto relay_alive = relay->alive_flag();
    relay_connect_timer_ = ring_.submit(
        dojio::Timer{std::chrono::seconds{10}},
        [this, alive, relay_ptr, relay_alive](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult> result) {
          if (!result) {
            return; // cancelled: the attempt completed or was superseded
          }
          relay_connect_timer_ = dojio::k_invalid_operation_id;
          if (!*alive || closed_ || !*relay_alive || pending_relay_.get() != relay_ptr) {
            return;
          }
          log(LogLevel::Warn, "server: DERP relay connect timed out; trying the next node");
          relay_ptr->close();
          pending_relay_.reset();
          try_next_relay();
        });
  }

  void cancel_relay_connect_timeout() {
    if (relay_connect_timer_ != dojio::k_invalid_operation_id) {
      ring_.cancel(relay_connect_timer_);
      relay_connect_timer_ = dojio::k_invalid_operation_id;
    }
  }

  /// Closes sessions that do not have a healthy direct UDP path. Sessions on
  /// the direct path keep working across a transient DERP reconnect.
  void close_non_direct_sessions() {
    PmrVector<std::shared_ptr<TunnelSession>> doomed(resource_);
    for (auto it = sessions_.begin(); it != sessions_.end();) {
      const bool direct = magicsock_ && magicsock_->peer_state(it->first) == PeerPathState::DirectActive;
      if (direct) {
        ++it;
        continue;
      }
      doomed.push_back(it->second);
      if (magicsock_) {
        magicsock_->remove_peer(it->first);
      }
      it = sessions_.erase(it);
    }
    for (auto& session : doomed) {
      session->close();
    }
  }

  void schedule_relay_reconnect() {
    if (closed_ || !*alive_ || reconnect_timer_ != dojio::k_invalid_operation_id) {
      return;
    }
    const std::uint32_t shift = reconnect_attempt_ < 5U ? reconnect_attempt_ : 5U;
    const auto delay = std::chrono::seconds{std::uint32_t{1} << shift};
    reconnect_attempt_ += 1;
    log(LogLevel::Info, "server: reconnecting to the DERP relay in {}s", delay.count());
    auto alive = alive_;
    reconnect_timer_ = ring_.submit(dojio::Timer{delay},
                                    [this, alive](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult> result) {
                                      if (!result) {
                                        return; // cancelled by a successful relay connect
                                      }
                                      reconnect_timer_ = dojio::k_invalid_operation_id;
                                      if (*alive && !closed_) {
                                        connect_relay();
                                      }
                                    });
  }

  void cancel_relay_reconnect() {
    if (reconnect_timer_ != dojio::k_invalid_operation_id) {
      ring_.cancel(reconnect_timer_);
      reconnect_timer_ = dojio::k_invalid_operation_id;
    }
  }

  void notify_started() {
    if (start_notified_) {
      return;
    }
    start_notified_ = true;
    if (start_callback_) {
      auto callback = std::move(start_callback_);
      start_callback_ = nullptr;
      callback(ring_, addr_);
    }
  }

  void fail_start(TailpeerError error) {
    if (start_notified_) {
      log(LogLevel::Error, "server: {}", error.message);
      return;
    }
    start_notified_ = true;
    if (start_callback_) {
      auto callback = std::move(start_callback_);
      start_callback_ = nullptr;
      callback(ring_, tl::unexpected(std::move(error)));
    }
  }

  void on_relay_packet(const NodePublic& source, PmrVector<std::uint8_t> payload) {
    if (payload.size() >= 6U && std::equal(std::begin(k_disco_magic), std::end(k_disco_magic), payload.begin())) {
      if (magicsock_) {
        magicsock_->handle_derp_packet(source, std::move(payload));
      }
      return;
    }
    if (is_meow_packet(payload)) {
      on_meow(source, payload);
      return;
    }
    const auto it = sessions_.find(source);
    if (it != sessions_.end()) {
      it->second->handle_payload(std::move(payload));
      return;
    }
    log(LogLevel::Debug, "server: dropping packet from unregistered peer {}", source.to_string());
  }

  void on_meow(const NodePublic& source, std::span<const std::uint8_t> payload) {
    const auto meow = parse_meow_ping(payload);
    if (!meow) {
      log(LogLevel::Warn, "server: malformed MeowPing from {}", source.to_string());
      return;
    }
    if (meow->node_public != source) {
      log(LogLevel::Warn, "server: MeowPing key mismatch (relay source {}, claimed {})", source.to_string(),
          meow->node_public.to_string());
      return;
    }
    if (allow_client_ && !allow_client_(source)) {
      log(LogLevel::Warn, "server: rejecting client {} (not allowed)", source.to_string());
      return;
    }
    const auto existing = sessions_.find(source);
    if (existing != sessions_.end()) {
      send_meowed(source);
      return;
    }
    if (sessions_.size() >= k_max_sessions) {
      log(LogLevel::Warn, "server: refusing MeowPing from {}: session table full ({})", source.to_string(),
          k_max_sessions);
      return;
    }
    log(LogLevel::Debug, "server: MeowPing from client {} (disco {}), registering for hole punching",
        source.to_string(), meow->disco_public.to_string());
    auto session = std::make_shared<TunnelSession>(ring_, std::make_shared<MagicsockTransport>(magicsock_, source),
                                                   key_, source, psk_, resource_);
    session->set_handlers(
        [this](std::uint16_t port, TcpStream stream) {
          // Enforce the configured TCP port ranges before dispatching (H-08).
          if (!options_.served_tcp_ports.empty() && !port_in_ranges(port, options_.served_tcp_ports)) {
            log(LogLevel::Warn, "server: rejecting TCP stream on unserved port {}", port);
            stream.close();
            return;
          }
          if (on_tcp_) {
            on_tcp_(ring_, port, std::move(stream));
          } else {
            stream.close();
          }
        },
        [this](std::uint16_t port, UdpFlow flow) {
          // Enforce the configured UDP port ranges before dispatching (H-08).
          if (!options_.served_udp_ports.empty() && !port_in_ranges(port, options_.served_udp_ports)) {
            log(LogLevel::Warn, "server: rejecting UDP flow on unserved port {}", port);
            flow.close();
            return;
          }
          if (on_udp_) {
            on_udp_(ring_, port, std::move(flow));
          } else {
            flow.close();
          }
        },
        [this](IpEndpoint endpoint, TcpStream stream) {
          if (on_tcp_forward_) {
            on_tcp_forward_(ring_, endpoint, std::move(stream));
          } else {
            stream.close();
          }
        },
        [this](IpEndpoint endpoint, UdpFlow flow) {
          if (on_udp_forward_) {
            on_udp_forward_(ring_, endpoint, std::move(flow));
          } else {
            flow.close();
          }
        });
    for (auto& [port, listener] : listeners_) {
      session->register_listener(port, listener);
    }
    // Defer peer registration and CallMeMaybe until the peer has completed the
    // authenticated Noise handshake: an unauthenticated MeowPing must not make
    // magicsock allocate peer state or disclose our endpoints (H-04).
    const auto disco = meow->disco_public;
    auto alive = alive_;
    session->set_on_established([this, source, disco, alive]() {
      if (!*alive || closed_) {
        return;
      }
      if (magicsock_) {
        magicsock_->add_peer(source, disco);
        magicsock_->send_call_me_maybe(source);
      }
    });
    sessions_[source] = session;
    send_meowed(source);
    // Authenticate proactively over DERP before touching magicsock (H-04).
    session->start();
  }

  void send_meowed(const NodePublic& client) {
    if (!relay_) {
      log(LogLevel::Debug, "server: cannot send meowed, relay is gone");
      return;
    }
    log(LogLevel::Debug, "server: sending meowed to {}", client.to_string());
    relay_->send_packet(client, encode_meowed(resource_));
  }

  void close_sessions() {
    PmrVector<std::shared_ptr<TunnelSession>> sessions(resource_);
    sessions.reserve(sessions_.size());
    for (auto& [key, session] : sessions_) {
      sessions.push_back(session);
    }
    sessions_.clear();
    for (auto& session : sessions) {
      session->close();
    }
  }

  std::size_t active_streams() const {
    std::size_t count = 0;
    for (const auto& [key, session] : sessions_) {
      count += session->active_streams();
    }
    return count;
  }

  dojio::RingEngine& ring_;
  std::pmr::memory_resource* resource_;
  ServerOptions options_;
  NodePrivate key_;
  PresharedKey psk_;
  Addr addr_{};
  DerpRegion region_{resource_};
  std::vector<RelayNode> relay_candidates_;
  std::size_t relay_candidate_index_ = 0;
  bool closed_ = false;
  bool started_ = false;
  bool start_notified_ = false;
  dojio::SharedValue<bool> alive_;
  std::function<void(dojio::RingEngine&, Result<Addr>)> start_callback_;
  std::function<bool(const NodePublic&)> allow_client_;
  std::function<void(dojio::RingEngine&, std::uint16_t, TcpStream)> on_tcp_;
  std::function<void(dojio::RingEngine&, std::uint16_t, UdpFlow)> on_udp_;
  std::function<void(dojio::RingEngine&, IpEndpoint, TcpStream)> on_tcp_forward_;
  std::function<void(dojio::RingEngine&, IpEndpoint, UdpFlow)> on_udp_forward_;
  PmrMap<std::uint16_t, dojio::SharedValue<TunnelListener>> listeners_;
  PmrMap<NodePublic, std::shared_ptr<TunnelSession>> sessions_;
  std::shared_ptr<DerpRelayClient> relay_;
  std::shared_ptr<DerpRelayClient> pending_relay_;
  dojio::OperationId relay_connect_timer_ = dojio::k_invalid_operation_id;
  dojio::OperationId reconnect_timer_{};
  std::uint32_t reconnect_attempt_ = 0;
  MagicsockPtr magicsock_;
};

/// One drain_tcp poll iteration. The dojio::Timer completion resubmits through
/// this free function directly (no std::function self-reference), per
/// DOJIO_USAGE_GUIDELINE.md rules #1/#4; the loop state travels in a
/// SharedValue captured by value, per rule #2.
void drain_tcp_tick(dojio::SharedValue<ServerDrainState> state) {
  auto& s = *state;
  if (!*s.alive) {
    return;
  }
  if (s.self->active_streams() == 0) {
    s.callback(s.self->ring_, Result<void>{});
    return;
  }
  if (std::chrono::steady_clock::now() >= s.deadline) {
    s.callback(s.self->ring_, tl::unexpected(make_error(ErrorOpcode::Timeout, "drain_tcp timed out")));
    return;
  }
  s.self->ring_.submit(dojio::Timer{std::chrono::milliseconds{10}},
                       [state](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult> result) {
                         if (!result) {
                           return; // cancelled
                         }
                         drain_tcp_tick(state);
                       });
}

} // namespace detail

Result<std::unique_ptr<Server>> Server::create(dojio::RingEngine& ring, ServerOptions options,
                                               std::pmr::memory_resource* resource) {
  auto impl = std::make_unique<detail::ServerImpl>(ring, std::move(options), resource);
  auto initialized = impl->init();
  if (!initialized) {
    return tl::unexpected(initialized.error());
  }
  return std::unique_ptr<Server>(new Server(std::move(impl)));
}

Server::Server(std::unique_ptr<detail::ServerImpl> impl) : impl_(std::move(impl)) {}
Server::~Server() = default;
Server::Server(Server&&) noexcept = default;
Server& Server::operator=(Server&&) noexcept = default;

void Server::set_allow_client(std::function<bool(const NodePublic&)> allow_fn) {
  impl_->set_allow_client(std::move(allow_fn));
}
void Server::set_on_tcp(std::function<void(dojio::RingEngine&, std::uint16_t, TcpStream)> handler) {
  impl_->set_on_tcp(std::move(handler));
}
void Server::set_on_udp(std::function<void(dojio::RingEngine&, std::uint16_t, UdpFlow)> handler) {
  impl_->set_on_udp(std::move(handler));
}
void Server::set_on_tcp_forward(std::function<void(dojio::RingEngine&, IpEndpoint, TcpStream)> handler) {
  impl_->set_on_tcp_forward(std::move(handler));
}
void Server::set_on_udp_forward(std::function<void(dojio::RingEngine&, IpEndpoint, UdpFlow)> handler) {
  impl_->set_on_udp_forward(std::move(handler));
}
void Server::start_impl(std::function<void(dojio::RingEngine&, Result<Addr>)> callback) {
  impl_->start(std::move(callback));
}
Result<Listener> Server::listen_tcp(std::uint16_t port) { return impl_->listen_tcp(port); }
Result<Listener> Server::listen_udp(std::uint16_t port) { return impl_->listen_udp(port); }
bool Server::disconnect_client(const NodePublic& client_key) { return impl_->disconnect_client(client_key); }
void Server::drain_tcp_impl(std::chrono::nanoseconds timeout,
                            std::function<void(dojio::RingEngine&, Result<void>)> callback) {
  impl_->drain_tcp(timeout, std::move(callback));
}
Addr Server::tailcat_addr() const { return impl_->tailcat_addr(); }
dojio::Ipv6Endpoint Server::local_ula_addr() const noexcept { return impl_->local_ula_addr(); }
NodePublic Server::public_key() const noexcept { return impl_->public_key(); }
dojio::RingEngine& Server::ring() const noexcept { return impl_->ring(); }
PeerPathState Server::peer_path_state(const NodePublic& client_key) const { return impl_->peer_path_state(client_key); }
MagicsockStats Server::magicsock_stats() const { return impl_->magicsock_stats(); }
void Server::close() { impl_->close(); }

Result<std::unique_ptr<StunServer>> StunServer::create(dojio::RingEngine& ring, std::uint16_t port,
                                                       std::pmr::memory_resource* resource) {
  auto responder = std::make_shared<detail::StunResponder>(ring, resource);
  auto started = responder->start(port);
  if (!started) {
    return tl::unexpected(started.error());
  }
  return std::unique_ptr<StunServer>(new StunServer(std::move(responder)));
}

StunServer::StunServer(std::shared_ptr<detail::StunResponder> impl) : impl_(std::move(impl)) {}
StunServer::~StunServer() { close(); }
StunServer::StunServer(StunServer&&) noexcept = default;
StunServer& StunServer::operator=(StunServer&&) noexcept = default;
void StunServer::close() {
  if (impl_) {
    impl_->close();
  }
}
std::uint16_t StunServer::port() const noexcept { return impl_ ? impl_->port() : 0; }

} // namespace tailpeer
