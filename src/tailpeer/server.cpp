#include <tailpeer/server.hpp>

#include <algorithm>
#include <arpa/inet.h>
#include <chrono>
#include <memory>
#include <netinet/in.h>
#include <optional>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include <utility>

#include <dojio/fiber.hpp>
#include <dojio/operations.hpp>
#include <fmt/format.h>

#include <tailpeer/meow.hpp>
#include <tailpeer/stun.hpp>

#include "derp_fetch.hpp"
#include "host_resolve.hpp"
#include "log.hpp"
#include "net_util.hpp"
#include "peer_common.hpp"
#include "region_select.hpp"
#include "relay.hpp"
#include "tunnel.hpp"

namespace tailpeer {

namespace detail {

DerpRegion address_region(const DerpRegion& region, std::pmr::memory_resource* resource) {
  DerpRegion out(resource);
  out.region_id = region.region_id;
  out.region_code = region.region_code;
  out.region_name = region.region_name;
  for (const auto& node : region.nodes) {
    if (node.stun_only) {
      continue;
    }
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

/// Minimal RFC 5389 STUN responder backed by a fiber recv loop.
class StunResponder {
public:
  explicit StunResponder(std::pmr::memory_resource* resource) : resource_(resource) {}
  ~StunResponder() {
    close();
    if (fd_.value() >= 0) {
      ::close(fd_.value());
      fd_ = dojio::FileDescriptor{};
    }
  }

  Result<void> start(dojio::SharedValue<StunResponder> self, dojio::effio::Switch& sw, std::uint16_t port) {
    auto created = make_socket(dojio::AddressFamily::Inet, dojio::SocketType::Dgram, dojio::SocketProtocol::Udp);
    if (!created) {
      return tl::unexpected(created.error());
    }
    fd_ = *created;
    const int one = 1;
    ::setsockopt(fd_.value(), SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    auto bound = bind_ipv4_any(fd_, port);
    if (!bound) {
      return tl::unexpected(bound.error());
    }
    port_ = *bound;
    sw.fork([self]() mutable { self->recv_loop(); });
    return {};
  }

  void close() {
    if (closed_) {
      return;
    }
    closed_ = true;
  }

  [[nodiscard]] std::uint16_t port() const noexcept { return port_; }
  [[nodiscard]] bool closed() const noexcept { return closed_; }

private:
  void recv_loop() {
    while (!closed_) {
      PmrVector<std::uint8_t> buffer(k_magicsock_udp_buffer_size, resource_);
      auto recvd = dojio::effio::recv_from(fd_, std::move(buffer));
      if (!recvd) {
        if (closed_ || dojio::effio::check_cancelled()) {
          return;
        }
        continue;
      }
      const auto count = static_cast<std::size_t>(recvd->size);
      const auto packet = std::span<const std::uint8_t>(recvd->buffer.data(), count);
      if (count >= 20U && (static_cast<std::uint16_t>((packet[0] << 8U) | packet[1])) == k_stun_binding_request &&
          ((static_cast<std::uint32_t>(packet[4]) << 24U) | (static_cast<std::uint32_t>(packet[5]) << 16U) |
           (static_cast<std::uint32_t>(packet[6]) << 8U) | static_cast<std::uint32_t>(packet[7])) ==
              k_stun_magic_cookie) {
        auto response = encode_stun_binding_response(packet, recvd->peer, resource_);
        static_cast<void>(dojio::effio::send_to(fd_, std::move(response), recvd->peer));
      }
    }
  }

  std::pmr::memory_resource* resource_;
  dojio::FileDescriptor fd_{};
  std::uint16_t port_ = 0;
  bool closed_ = false;
};

class ServerImpl {
public:
  ServerImpl(ServerOptions options, std::pmr::memory_resource* resource)
      : resource_(resource), options_(std::move(options)), region_(resource), sessions_(resource),
        session_activity_(resource), transports_(resource), tcp_listeners_(resource), udp_listeners_(resource),
        allowed_(resource) {}

  ~ServerImpl() { close(); }

  Result<void> init() {
    if (options_.key.is_zero()) {
      key_ = NodePrivate::generate();
    } else {
      key_ = options_.key;
    }
    if (options_.preshared_key.is_zero()) {
      psk_ = PresharedKey::generate();
    } else {
      psk_ = options_.preshared_key;
    }
    if (options_.derp_map_url.empty()) {
      options_.derp_map_url = std::string(k_default_derp_map_url);
    }
    return {};
  }

  void run_runtime(dojio::SharedValue<ServerImpl> self) {
    dojio::effio::Switch::run([self](dojio::effio::Switch& inner) mutable {
      auto& impl = *self;
      impl.inner_switch_ = &inner;
      auto setup = impl.setup(inner);
      if (impl.closed_) {
        setup = tl::unexpected(make_error(ErrorOpcode::Closed, "server closed"));
      }
      impl.setup_done_ = true;
      if (!setup) {
        impl.setup_result_ = tl::unexpected(setup.error());
        impl.setup_event_.notify();
        inner.cancel();
        return;
      }
      impl.setup_result_ = Result<void>{};
      impl.setup_event_.notify();
      impl.fork_loops(inner, self);
    });
    inner_switch_ = nullptr;
  }

  Result<void> setup(dojio::effio::Switch& sw) {
    Result<DerpRegion> selected = tl::unexpected(make_error(ErrorOpcode::InvalidAddress, "no DERP region"));
    std::optional<DerpMap> loaded_map;
    const DerpMap* map_for_stun = nullptr;
    if (options_.region.has_value()) {
      selected = copy_region(*options_.region, resource_);
    } else if (options_.derp_map.has_value()) {
      map_for_stun = &*options_.derp_map;
      selected = select_region(*options_.derp_map, options_.region_id, resource_);
    } else {
      DerpMapFetchOptions fetch;
      fetch.url = options_.derp_map_url;
      fetch.for_server = true;
      fetch.resource = resource_;
      auto map = fetch_derp_map(fetch);
      if (!map) {
        return tl::unexpected(map.error());
      }
      loaded_map = std::move(*map);
      map_for_stun = &*loaded_map;
      selected = select_region(*loaded_map, options_.region_id, resource_);
    }
    if (!selected) {
      return tl::unexpected(selected.error());
    }
    region_ = std::move(*selected);
    if (options_.region_id <= 0) {
      shuffle_region_nodes(region_);
    }
    build_addr(region_);

    auto stun = resolve_stun_servers_with_map(region_, map_for_stun, resource_);
    if (!stun) {
      return tl::unexpected(stun.error());
    }
    MagicsockOptions ms_options;
    ms_options.disable_derp_fallback = options_.disable_derp_fallback;
    ms_options.udp_nat_gateway = options_.udp_nat_gateway;
    ms_options.stun_servers = std::move(*stun);
    magicsock_ = Magicsock(key_, ms_options, resource_);
    auto started = magicsock_.start(sw);
    if (!started) {
      return tl::unexpected(started.error());
    }
    auto relay = detail::connect_relay(region_, key_, "server", resource_, sw);
    if (!relay) {
      return tl::unexpected(relay.error());
    }
    relay_ = std::move(*relay);
    return {};
  }

  void fork_loops(dojio::effio::Switch& sw, const dojio::SharedValue<ServerImpl>& self) {
    sw.fork([self]() mutable { static_cast<ServerImpl&>(*self).relay_event_loop(); });
    sw.fork([self]() mutable { static_cast<ServerImpl&>(*self).magicsock_data_loop(); });
    sw.fork([self]() mutable { static_cast<ServerImpl&>(*self).magicsock_derp_loop(); });
    sw.fork([self]() mutable { static_cast<ServerImpl&>(*self).timer_loop(); });
  }

  void relay_event_loop() {
    while (!closed_) {
      if (!relay_) {
        if (!reconnect_relay()) {
          return;
        }
        continue;
      }
      auto event = relay_->next_event();
      if (!event) {
        if (closed_) {
          return;
        }
        schedule_relay_reconnect((relay_ ? &*relay_ : nullptr), "DERP relay closed");
        continue;
      }
      handle_relay_event(std::move(*event));
    }
  }

  void schedule_relay_reconnect(const void* expected_relay, std::string_view reason) {
    if (closed_) {
      return;
    }
    if (expected_relay != nullptr && (relay_ ? &*relay_ : nullptr) != expected_relay) {
      return;
    }
    log(LogLevel::Warn, "server: {}; scheduling relay reconnect", reason);
    relay_.reset();
    close_non_direct_sessions();
    const std::uint32_t shift = reconnect_attempt_ < 5U ? reconnect_attempt_ : 5U;
    const auto delay = std::chrono::seconds{std::uint32_t{1} << shift};
    reconnect_attempt_ += 1U;
    reconnect_not_before_ = std::chrono::steady_clock::now() + delay;
  }

  bool reconnect_relay() {
    if (closed_ || inner_switch_ == nullptr) {
      return false;
    }
    const auto now = std::chrono::steady_clock::now();
    if (now < reconnect_not_before_) {
      auto slept = dojio::effio::sleep(reconnect_not_before_ - now);
      if (!slept || closed_ || dojio::effio::check_cancelled()) {
        return false;
      }
    }
    log(LogLevel::Info, "server: reconnecting to the DERP relay");
    auto relay = detail::connect_relay(region_, key_, "server", resource_, *inner_switch_);
    if (!relay) {
      schedule_relay_reconnect(nullptr, relay.error().message);
      return true;
    }
    relay_ = std::move(*relay);
    reconnect_attempt_ = 0;
    reconnect_not_before_ = {};
    log(LogLevel::Info, "server: DERP relay reconnected (region {})", region_.region_id);
    return true;
  }

  void handle_relay_event(RelayEvent event) {
    if (closed_) {
      return;
    }
    switch (event.type) {
    case RelayEvent::Type::Packet:
      on_relay_packet(event.source, std::move(event.payload));
      return;
    case RelayEvent::Type::PeerGone: {
      if (event.reason == PeerGoneReason::NotHere) {
        log(LogLevel::Debug, "server: relay has no path to peer {} yet", event.peer.to_string());
        return;
      }
      if (magicsock_ && magicsock_.peer_state(event.peer) == PeerPathState::DirectActive) {
        return;
      }
      disconnect_client(event.peer);
      return;
    }
    case RelayEvent::Type::Closed:
      schedule_relay_reconnect((relay_ ? &*relay_ : nullptr),
                               event.error.message.empty() ? "DERP relay connection closed" : event.error.message);
      return;
    }
  }

  void on_relay_packet(const NodePublic& source, PmrVector<std::uint8_t> payload) {
    if (is_disco_payload(payload)) {
      if (magicsock_) {
        magicsock_.handle_derp_packet(source, std::move(payload));
      }
      return;
    }
    if (is_meow_packet(payload)) {
      on_meow(source, payload);
      return;
    }
    const auto it = sessions_.find(source);
    if (it != sessions_.end()) {
      session_activity_[source] = std::chrono::steady_clock::now();
      it->second->handle_payload(std::move(payload));
      return;
    }
    log(LogLevel::Debug, "server: dropping packet from unregistered peer {}", source.to_string());
  }

  [[nodiscard]] bool is_allowed(const NodePublic& key) const {
    if (!has_policy_) {
      return true;
    }
    const auto it = allowed_.find(key);
    return it != allowed_.end() && it->second;
  }

  static constexpr std::size_t k_max_sessions = 256U;
  static constexpr auto k_session_idle_timeout = std::chrono::minutes{5};

  void on_meow(const NodePublic& source, std::span<const std::uint8_t> payload) {
    const auto meow = parse_meow_ping(payload);
    if (!meow) {
      log(LogLevel::Warn, "server: malformed MeowPing from {}", source.to_string());
      return;
    }
    if (meow->node_public != source) {
      log(LogLevel::Warn, "server: MeowPing key mismatch from {}", source.to_string());
      return;
    }
    if (!is_allowed(source)) {
      log(LogLevel::Warn, "server: rejecting client {} (not allowed)", source.to_string());
      return;
    }
    if (sessions_.find(source) != sessions_.end()) {
      session_activity_[source] = std::chrono::steady_clock::now();
      send_meowed(source);
      return;
    }
    if (sessions_.size() >= k_max_sessions) {
      // Mitigate unauthenticated MeowPing slot exhaustion: evict the oldest
      // unauthenticated session before rejecting a new peer.
      std::optional<NodePublic> victim;
      auto oldest_activity = std::chrono::steady_clock::time_point::max();
      for (const auto& [peer_key, existing_session] : sessions_) {
        if (existing_session->authenticated()) {
          continue;
        }
        const auto act = session_activity_.find(peer_key);
        const auto ts = act != session_activity_.end() ? act->second : std::chrono::steady_clock::time_point::min();
        if (ts < oldest_activity) {
          oldest_activity = ts;
          victim = peer_key;
        }
      }
      if (victim.has_value()) {
        log(LogLevel::Debug, "server: evicting unauthenticated session {} to admit {}", victim->to_string(),
            source.to_string());
        disconnect_client(*victim);
      } else {
        log(LogLevel::Warn, "server: session limit {} reached (all authenticated), rejecting client {}", k_max_sessions,
            source.to_string());
        return;
      }
    }
    log(LogLevel::Debug, "server: MeowPing from client {}, registering", source.to_string());
    std::pmr::polymorphic_allocator<MagicsockTransport> transport_alloc{resource_};
    auto transport = dojio::BoxPtr<MagicsockTransport>::make_with_allocator(transport_alloc, magicsock_, source);
    std::pmr::polymorphic_allocator<TunnelSession> session_alloc{resource_};
    auto session =
        dojio::BoxPtr<TunnelSession>::make_with_allocator(session_alloc, *transport, key_, source, psk_, resource_);
    for (const auto& [port, listener] : tcp_listeners_) {
      session->register_tcp_listener(port, listener);
    }
    for (const auto& [port, listener] : udp_listeners_) {
      session->register_udp_listener(port, listener);
    }
    transports_.insert_or_assign(source, std::move(transport));
    sessions_.insert_or_assign(source, std::move(session));
    session_activity_[source] = std::chrono::steady_clock::now();
    if (magicsock_) {
      magicsock_.add_peer(source, meow->disco_public);
      magicsock_.send_call_me_maybe(source);
    }
    send_meowed(source);
  }

  void send_meowed(const NodePublic& client) {
    if (relay_) {
      relay_->send_packet(client, encode_meowed(resource_));
    }
  }

  void magicsock_data_loop() {
    while (!closed_) {
      auto packet = magicsock_.recv_data();
      if (!packet) {
        break;
      }
      const auto it = sessions_.find(packet->peer);
      if (it != sessions_.end()) {
        session_activity_[packet->peer] = std::chrono::steady_clock::now();
        it->second->handle_payload(std::move(packet->payload));
      }
    }
  }

  void magicsock_derp_loop() {
    while (!closed_) {
      auto outbound = magicsock_.recv_derp_outbound();
      if (!outbound) {
        break;
      }
      if (relay_) {
        relay_->send_packet(outbound->peer, std::move(outbound->payload));
      }
    }
  }

  void timer_loop() {
    while (!closed_) {
      auto slept = dojio::effio::sleep(std::chrono::milliseconds{20});
      if (!slept || closed_ || dojio::effio::check_cancelled()) {
        break;
      }
      PmrVector<NodePublic> keys(resource_);
      keys.reserve(sessions_.size());
      for (const auto& [key, session] : sessions_) {
        (void)session;
        keys.push_back(key);
      }
      const auto now = std::chrono::steady_clock::now();
      for (const auto& key : keys) {
        const auto activity = session_activity_.find(key);
        if (activity == session_activity_.end() || now - activity->second > k_session_idle_timeout) {
          disconnect_client(key);
          continue;
        }
        const auto it = sessions_.find(key);
        if (it != sessions_.end()) {
          it->second->tick();
        }
      }
    }
  }

  void close_non_direct_sessions() {
    for (auto it = sessions_.begin(); it != sessions_.end();) {
      const bool direct = magicsock_ && magicsock_.peer_state(it->first) == PeerPathState::DirectActive;
      if (direct) {
        ++it;
        continue;
      }
      it->second->close();
      if (magicsock_) {
        magicsock_.remove_peer(it->first);
      }
      transports_.erase(it->first);
      session_activity_.erase(it->first);
      it = sessions_.erase(it);
    }
  }

  void build_addr(const DerpRegion& region) {
    ConnInfo info(resource_);
    info.server_public = key_.public_key();
    info.server_disco_public = key_.disco_public_key();
    info.preshared_key = psk_;
    info.hybrid = options_.hybrid;
    info.region.push_back(address_region(region, resource_));
    info.region_id = 0;
    addr_ = Addr{info.to_addr()};
  }

  [[nodiscard]] Result<Listener> listen(std::uint16_t port, bool udp) {
    if (closed_) {
      return tl::unexpected(make_error(ErrorOpcode::Closed, "server closed"));
    }
    auto listener = dojio::SharedValue<TunnelListener>::make_with_allocator(resource_, port, resource_);
    if (udp) {
      if (const auto existing = udp_listeners_.find(port); existing != udp_listeners_.end()) {
        existing->second->close();
      }
      udp_listeners_[port] = listener;
      for (auto& [key, session] : sessions_) {
        session->register_udp_listener(port, listener);
      }
    } else {
      if (const auto existing = tcp_listeners_.find(port); existing != tcp_listeners_.end()) {
        existing->second->close();
      }
      tcp_listeners_[port] = listener;
      for (auto& [key, session] : sessions_) {
        session->register_tcp_listener(port, listener);
      }
    }
    log(LogLevel::Debug, "server: listening on tunnel {} port {}", udp ? "UDP" : "TCP", port);
    return Listener(dojio::SharedValue<ListenerState>(std::move(listener)));
  }

  bool disconnect_client(const NodePublic& client_key) {
    const auto it = sessions_.find(client_key);
    if (it == sessions_.end()) {
      return false;
    }
    it->second->close();
    sessions_.erase(it);
    transports_.erase(client_key);
    session_activity_.erase(client_key);
    if (magicsock_) {
      magicsock_.remove_peer(client_key);
    }
    return true;
  }

  [[nodiscard]] std::size_t active_streams() const {
    std::size_t count = 0;
    for (const auto& [key, session] : sessions_) {
      count += session->active_streams();
    }
    return count;
  }

  Result<void> drain_tcp(std::chrono::nanoseconds timeout) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (active_streams() > 0U) {
      if (closed_ || dojio::effio::check_cancelled()) {
        return tl::unexpected(make_error(ErrorOpcode::Cancelled, "drain_tcp cancelled"));
      }
      if (std::chrono::steady_clock::now() >= deadline) {
        return tl::unexpected(make_error(ErrorOpcode::Timeout, "drain_tcp timed out"));
      }
      if (!dojio::effio::sleep(std::chrono::milliseconds{10})) {
        return tl::unexpected(make_error(ErrorOpcode::Cancelled, "drain_tcp cancelled"));
      }
    }
    return {};
  }

  void allow_client(const NodePublic& key, bool allowed) {
    has_policy_ = true;
    allowed_[key] = allowed;
  }

  void allow_all_clients() {
    has_policy_ = false;
    allowed_.clear();
  }

  [[nodiscard]] PeerPathState peer_path_state(const NodePublic& client_key) const {
    return magicsock_ ? magicsock_.peer_state(client_key) : PeerPathState::NoPath;
  }

  [[nodiscard]] MagicsockStats magicsock_stats() const { return magicsock_ ? magicsock_.stats() : MagicsockStats{}; }

  [[nodiscard]] Addr tailcat_addr_value() const { return addr_; }
  [[nodiscard]] dojio::Ipv6Endpoint local_ula_value() const noexcept { return tc_addr_for_key(key_.public_key()); }
  [[nodiscard]] NodePublic public_key_value() const noexcept { return key_.public_key(); }

  void close() {
    if (closed_) {
      return;
    }
    closed_ = true;
    for (auto& [port, listener] : tcp_listeners_) {
      listener->close();
    }
    tcp_listeners_.clear();
    for (auto& [port, listener] : udp_listeners_) {
      listener->close();
    }
    udp_listeners_.clear();
    for (auto& [key, session] : sessions_) {
      session->close();
    }
    sessions_.clear();
    session_activity_.clear();
    transports_.clear();
    if (magicsock_) {
      magicsock_.close();
    }
    if (relay_) {
      relay_->close();
    }
    setup_event_.notify();
    if (inner_switch_ != nullptr) {
      inner_switch_->cancel();
    }
  }

  std::pmr::memory_resource* resource_;
  ServerOptions options_;
  NodePrivate key_{};
  PresharedKey psk_{};
  DerpRegion region_;
  Addr addr_{};
  Magicsock magicsock_;
  std::optional<DerpRelayClient> relay_;
  PmrMap<NodePublic, dojio::BoxPtr<TunnelSession>> sessions_;
  PmrMap<NodePublic, std::chrono::steady_clock::time_point> session_activity_;
  PmrMap<NodePublic, dojio::BoxPtr<MagicsockTransport>> transports_;
  PmrMap<std::uint16_t, dojio::SharedValue<TunnelListener>> tcp_listeners_;
  PmrMap<std::uint16_t, dojio::SharedValue<TunnelListener>> udp_listeners_;
  PmrMap<NodePublic, bool> allowed_;
  bool has_policy_ = false;

  dojio::effio::Switch* inner_switch_ = nullptr;
  std::uint32_t reconnect_attempt_ = 0;
  std::chrono::steady_clock::time_point reconnect_not_before_{};
  FiberEvent setup_event_{};
  bool setup_done_ = false;
  std::optional<Result<void>> setup_result_{};
  bool closed_ = false;
};

} // namespace detail

Result<StunServer> StunServer::start(dojio::effio::Switch& sw, std::uint16_t port,
                                     std::pmr::memory_resource* resource) {
  auto impl = dojio::SharedValue<detail::StunResponder>::make_with_allocator(resource, resource);
  auto started = impl->start(impl, sw, port);
  if (!started) {
    return tl::unexpected(started.error());
  }
  return StunServer(std::move(impl));
}

StunServer::StunServer(dojio::SharedValue<detail::StunResponder> impl) : impl_(std::move(impl)) {}
StunServer::~StunServer() { close(); }
StunServer::StunServer(StunServer&&) noexcept = default;
StunServer& StunServer::operator=(StunServer&&) noexcept = default;
void StunServer::close() {
  if (impl_) {
    impl_->close();
  }
}
std::uint16_t StunServer::port() const noexcept { return impl_ ? impl_->port() : 0; }

Result<Server> Server::start(dojio::effio::Switch& sw, ServerOptions options, std::pmr::memory_resource* resource) {
  auto impl = dojio::SharedValue<detail::ServerImpl>::make_with_allocator(resource, std::move(options), resource);
  auto init = impl->init();
  if (!init) {
    return tl::unexpected(init.error());
  }
  auto self = impl;
  sw.fork([self]() mutable { self->run_runtime(self); });

  if (auto waited = detail::wait_until(impl->setup_event_, [&impl] { return impl->setup_done_; }); !waited) {
    impl->close();
    return tl::unexpected(waited.error());
  }
  if (!impl->setup_result_.has_value() || !impl->setup_result_->has_value()) {
    return tl::unexpected(impl->setup_result_.has_value() ? impl->setup_result_->error()
                                                          : make_error(ErrorOpcode::Closed, "server setup failed"));
  }
  return Server(std::move(impl));
}

Server::Server(dojio::SharedValue<detail::ServerImpl> impl) : impl_(std::move(impl)) {}
Server::~Server() {
  if (impl_) {
    impl_->close();
  }
}
Server::Server(Server&&) noexcept = default;
Server& Server::operator=(Server&&) noexcept = default;

void Server::allow_client(const NodePublic& key, bool allowed) {
  if (impl_) {
    impl_->allow_client(key, allowed);
  }
}
void Server::allow_all_clients() {
  if (impl_) {
    impl_->allow_all_clients();
  }
}
Result<Listener> Server::listen_tcp(std::uint16_t port) {
  if (!impl_) {
    return tl::unexpected(make_error(ErrorOpcode::Closed, "server handle is empty"));
  }
  return impl_->listen(port, false);
}
Result<Listener> Server::listen_udp(std::uint16_t port) {
  if (!impl_) {
    return tl::unexpected(make_error(ErrorOpcode::Closed, "server handle is empty"));
  }
  return impl_->listen(port, true);
}
bool Server::disconnect_client(const NodePublic& client_key) { return impl_ && impl_->disconnect_client(client_key); }
Result<void> Server::drain_tcp(std::chrono::nanoseconds timeout) {
  if (!impl_) {
    return tl::unexpected(make_error(ErrorOpcode::Closed, "server handle is empty"));
  }
  return impl_->drain_tcp(timeout);
}
Addr Server::tailcat_addr() const { return impl_ ? impl_->tailcat_addr_value() : Addr{}; }
dojio::Ipv6Endpoint Server::local_ula_addr() const noexcept {
  return impl_ ? impl_->local_ula_value() : dojio::Ipv6Endpoint{};
}
NodePublic Server::public_key() const noexcept { return impl_ ? impl_->public_key_value() : NodePublic{}; }
PeerPathState Server::peer_path_state(const NodePublic& client_key) const {
  return impl_ ? impl_->peer_path_state(client_key) : PeerPathState::NoPath;
}
MagicsockStats Server::magicsock_stats() const { return impl_ ? impl_->magicsock_stats() : MagicsockStats{}; }
void Server::close() {
  if (impl_) {
    impl_->close();
  }
}

} // namespace tailpeer
