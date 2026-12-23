#include <tailpeer/client.hpp>

#include <algorithm>
#include <chrono>
#include <memory>
#include <optional>
#include <string>
#include <utility>

#include <dojio/fiber.hpp>
#include <fmt/format.h>

#include <tailpeer/meow.hpp>

#include "derp_fetch.hpp"
#include "derp_node_util.hpp"
#include "host_resolve.hpp"
#include "log.hpp"
#include "net_util.hpp"
#include "peer_common.hpp"
#include "region_select.hpp"
#include "relay.hpp"
#include "tunnel.hpp"

namespace tailpeer {

namespace detail {

constexpr auto k_setup_timeout = std::chrono::seconds{20};

bool is_loopback_host(std::string_view host) noexcept {
  if (host == "localhost" || host == "::1" || host == "[::1]") {
    return true;
  }
  if (const auto v4 = dojio::Ipv4Endpoint::parse(host, 0U)) {
    return ((v4->address >> 24U) & 0xFFU) == 127U;
  }
  if (const auto v6 = dojio::Ipv6Endpoint::parse(host, 0U)) {
    for (std::size_t i = 0; i < 15U; i += 1U) {
      if (v6->address[i] != 0U) {
        return false;
      }
    }
    return v6->address[15] == 1U;
  }
  return false;
}

class ClientImpl {
public:
  ClientImpl(ClientOptions options, std::pmr::memory_resource* resource)
      : resource_(resource), options_(std::move(options)), info_(resource), region_(resource), setup_event_{} {}

  ~ClientImpl() { close(); }

  Result<void> init() {
    auto parsed = options_.server.parse(resource_);
    if (!parsed) {
      return tl::unexpected(parsed.error());
    }
    info_ = *parsed;
    server_key_ = info_.server_public;
    psk_ = info_.preshared_key;
    if (server_key_.is_zero()) {
      return tl::unexpected(make_error(ErrorOpcode::InvalidAddress, "tailcat address has a zero server public key"));
    }
    if (info_.server_disco_public.is_zero()) {
      return tl::unexpected(
          make_error(ErrorOpcode::InvalidAddress,
                     "legacy tailcat address lacks a separate disco key; regenerate it with an updated server"));
    }
    if (psk_.is_zero()) {
      return tl::unexpected(make_error(ErrorOpcode::InvalidAddress, "tailcat address lacks a preshared key"));
    }
    if (!options_.allow_insecure_for_tests) {
      for (const auto& reg : info_.region) {
        for (const auto& node : reg.nodes) {
          if (node.insecure_for_tests && !is_loopback_host(node_transport_host(node))) {
            return tl::unexpected(
                make_error(ErrorOpcode::InvalidAddress,
                           "refusing plaintext insecure_for_tests relay on non-loopback host from address"));
          }
        }
      }
    }
    if (options_.key.is_zero()) {
      key_ = NodePrivate::generate();
    } else {
      key_ = options_.key;
    }
    if (options_.derp_map_url.empty()) {
      options_.derp_map_url = std::string(k_default_derp_map_url);
    }
    if (!info_.region.empty()) {
      region_ = copy_region(info_.region.front(), resource_);
    } else if (info_.region_id < -1) {
      return tl::unexpected(make_error(ErrorOpcode::InvalidAddress, "tailcat address has an invalid DERP RegionID"));
    }
    return {};
  }

  /// Runs setup in the runtime fiber, then keeps the child loops alive until
  /// cancelled. The caller fiber waits on setup_event_.
  void run_runtime(dojio::SharedValue<ClientImpl> self) {
    dojio::effio::Switch::run([self](dojio::effio::Switch& inner) mutable {
      auto& impl = *self;
      impl.inner_switch_ = &inner;
      auto setup = impl.setup(self, inner);
      if (impl.closed_) {
        setup = tl::unexpected(make_error(ErrorOpcode::Closed, "client closed"));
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

  Result<void> setup(const dojio::SharedValue<ClientImpl>& self, dojio::effio::Switch& sw) {
    std::optional<DerpMap> loaded_map;
    const DerpMap* map_for_stun = nullptr;
    if (options_.derp_map.has_value() && region_.region_id == 0 && region_.nodes.empty()) {
      map_for_stun = &*options_.derp_map;
      auto selected = select_region(*options_.derp_map, info_.region_id, resource_);
      if (!selected) {
        return tl::unexpected(selected.error());
      }
      region_ = std::move(*selected);
    } else if (region_.region_id == 0 && region_.nodes.empty()) {
      DerpMapFetchOptions fetch;
      fetch.url = options_.derp_map_url;
      fetch.for_server = false;
      fetch.resource = resource_;
      auto map = fetch_derp_map(fetch);
      if (!map) {
        return tl::unexpected(map.error());
      }
      loaded_map = std::move(*map);
      map_for_stun = &*loaded_map;
      auto selected = select_region(*loaded_map, info_.region_id, resource_);
      if (!selected) {
        return tl::unexpected(selected.error());
      }
      region_ = std::move(*selected);
    } else if (options_.derp_map.has_value()) {
      map_for_stun = &*options_.derp_map;
    }
    if (info_.region.empty() && info_.region_id <= 0) {
      shuffle_region_nodes(region_);
    }

    auto stun = resolve_stun_servers_with_map(region_, map_for_stun, resource_);
    if (!stun) {
      return tl::unexpected(stun.error());
    }
    MagicsockOptions ms_options;
    ms_options.disable_derp_fallback = options_.disable_derp_fallback;
    ms_options.udp_nat_gateway = options_.udp_nat_gateway;
    ms_options.stun_servers = std::move(*stun);
    magicsock_ = Magicsock(key_, ms_options, resource_);
    auto ms_started = magicsock_.start(sw);
    if (!ms_started) {
      return tl::unexpected(ms_started.error());
    }
    magicsock_.add_peer(server_key_, info_.server_disco_public);

    auto relay = detail::connect_relay(region_, key_, "client", resource_, sw);
    if (!relay) {
      return tl::unexpected(relay.error());
    }
    relay_ = std::move(*relay);
    relay_generation_ += 1U;
    ensure_session();

    // Meow handshake, with 1s retransmission until the deadline.
    const auto deadline = std::chrono::steady_clock::now() + k_setup_timeout;
    send_meow_ping();
    for (;;) {
      if (closed_) {
        return tl::unexpected(make_error(ErrorOpcode::Closed, "client closed"));
      }
      const auto now = std::chrono::steady_clock::now();
      if (now >= deadline) {
        return tl::unexpected(make_error(ErrorOpcode::Timeout, "timed out during Meow handshake"));
      }
      const auto wait = std::min<std::chrono::nanoseconds>(std::chrono::seconds{1}, deadline - now);
      auto event = dojio::effio::with_timeout(wait, [self] { return self->relay_->next_event(); });
      if (!event) {
        if (closed_ || dojio::effio::check_cancelled()) {
          return tl::unexpected(make_error(ErrorOpcode::Cancelled, "client setup cancelled"));
        }
        send_meow_ping();
        continue;
      }
      if (!*event) {
        return tl::unexpected((*event).error());
      }
      RelayEvent relay_event = std::move(**event);
      if (relay_event.type == RelayEvent::Type::Closed) {
        return tl::unexpected(relay_event.error.opcode == ErrorOpcode::InvalidArgument
                                  ? make_error(ErrorOpcode::IoFailure, "DERP relay connection closed")
                                  : relay_event.error);
      }
      if (relay_event.type == RelayEvent::Type::Packet && relay_event.source == server_key_) {
        if (is_disco_payload(relay_event.payload)) {
          if (magicsock_) {
            magicsock_.handle_derp_packet(server_key_, std::move(relay_event.payload));
          }
          continue;
        }
        if (is_meowed_packet(relay_event.payload)) {
          break;
        }
      }
    }
    ready_ = true;
    meowing_ = false;
    magicsock_.send_call_me_maybe(server_key_);
    if (session_) {
      session_->start_handshake();
    }
    return {};
  }

  void fork_loops(dojio::effio::Switch& sw, const dojio::SharedValue<ClientImpl>& self) {
    sw.fork([self]() mutable { static_cast<ClientImpl&>(*self).relay_event_loop(); });
    sw.fork([self]() mutable { static_cast<ClientImpl&>(*self).magicsock_data_loop(); });
    sw.fork([self]() mutable { static_cast<ClientImpl&>(*self).magicsock_derp_loop(); });
    sw.fork([self]() mutable { static_cast<ClientImpl&>(*self).timer_loop(); });
  }

  void relay_event_loop() {
    while (!closed_) {
      if (!relay_) {
        if (!reconnect_relay()) {
          return;
        }
        continue;
      }
      const std::uint64_t gen = relay_generation_;
      auto event = relay_->next_event();
      if (!event) {
        if (closed_) {
          return;
        }
        schedule_relay_reconnect(gen, "DERP relay closed");
        continue;
      }
      handle_relay_event(std::move(*event), gen);
    }
  }

  void schedule_relay_reconnect(std::uint64_t expected_generation, std::string_view reason) {
    if (closed_) {
      return;
    }
    if (expected_generation != 0U && relay_generation_ != expected_generation) {
      return;
    }
    log(LogLevel::Warn, "client: {}; scheduling relay reconnect", reason);
    relay_.reset();
    drop_session_if_no_direct_path();
    ready_ = false;
    meowing_ = false;
    fail_ping(make_error(ErrorOpcode::ConnectionReset, "DERP relay connection closed"));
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
    log(LogLevel::Info, "client: reconnecting to the DERP relay");
    auto relay = detail::connect_relay(region_, key_, "client", resource_, *inner_switch_);
    if (!relay) {
      schedule_relay_reconnect(0U, relay.error().message);
      return true;
    }
    relay_ = std::move(*relay);
    relay_generation_ += 1U;
    reconnect_attempt_ = 0;
    reconnect_not_before_ = {};
    meowing_ = true;
    send_meow_ping();
    return true;
  }

  void handle_relay_event(RelayEvent event, std::uint64_t generation) {
    if (closed_) {
      return;
    }
    switch (event.type) {
    case RelayEvent::Type::Packet:
      if (event.source != server_key_) {
        return;
      }
      if (is_disco_payload(event.payload)) {
        if (magicsock_) {
          magicsock_.handle_derp_packet(server_key_, std::move(event.payload));
        }
        return;
      }
      if (is_meowed_packet(event.payload)) {
        on_meowed();
        return;
      }
      if (session_) {
        session_->handle_payload(std::move(event.payload));
      }
      return;
    case RelayEvent::Type::PeerGone:
      if (event.peer != server_key_) {
        return;
      }
      if (event.reason == PeerGoneReason::NotHere) {
        log(LogLevel::Debug, "client: relay has no path to the server yet (PeerGone NotHere)");
        return;
      }
      log(LogLevel::Warn, "client: relay reports the server peer gone");
      drop_session_if_no_direct_path();
      ready_ = false;
      meowing_ = true;
      fail_ping(make_error(ErrorOpcode::ConnectionReset, "server peer left the DERP relay"));
      send_meow_ping();
      return;
    case RelayEvent::Type::Closed:
      schedule_relay_reconnect(generation,
                               event.error.message.empty() ? "DERP relay connection closed" : event.error.message);
      return;
    }
  }

  void magicsock_data_loop() {
    while (!closed_) {
      auto packet = magicsock_.recv_data();
      if (!packet) {
        break;
      }
      if (packet->peer == server_key_ && session_) {
        session_->handle_payload(std::move(packet->payload));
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
    auto last_meow = std::chrono::steady_clock::now();
    while (!closed_) {
      auto slept = dojio::effio::sleep(std::chrono::milliseconds{20});
      if (!slept || closed_ || dojio::effio::check_cancelled()) {
        break;
      }
      const auto now = std::chrono::steady_clock::now();
      if (session_) {
        session_->tick();
      }
      if (meowing_ && relay_ && now - last_meow >= std::chrono::seconds{1}) {
        send_meow_ping();
        last_meow = now;
      }
    }
  }

  void send_meow_ping() {
    if (relay_ && relay_->ready()) {
      relay_->send_packet(server_key_, encode_meow_ping(key_.public_key(), key_.disco_public_key(), resource_));
    }
  }

  void ensure_session() {
    if (session_) {
      return;
    }
    transport_.emplace(magicsock_, server_key_);
    std::pmr::polymorphic_allocator<TunnelSession> alloc{resource_};
    session_ =
        dojio::BoxPtr<TunnelSession>::make_with_allocator(alloc, *transport_, key_, server_key_, psk_, resource_);
  }

  void drop_session_if_no_direct_path() {
    if (!magicsock_ || magicsock_.peer_state(server_key_) != PeerPathState::DirectActive) {
      if (session_) {
        session_->close();
      }
      session_.reset();
      transport_.reset();
    }
  }

  void on_meowed() {
    if (!ready_) {
      ensure_session();
      ready_ = true;
      meowing_ = false;
      if (magicsock_) {
        magicsock_.send_call_me_maybe(server_key_);
      }
      if (session_ && !session_->handshake_complete()) {
        session_->start_handshake();
      }
      ready_event_.notify();
    }
    if (ping_pending_) {
      ping_pending_ = false;
      ping_result_ = std::chrono::steady_clock::now() - ping_started_;
      ping_event_.notify();
    }
  }

  void fail_ping(TailpeerError error) {
    if (ping_pending_) {
      ping_pending_ = false;
      ping_error_ = std::move(error);
      ping_failed_ = true;
      ping_event_.notify();
    }
  }

  Result<void> wait_ready(const dojio::SharedValue<ClientImpl>& self, std::chrono::nanoseconds timeout) {
    if (closed_) {
      return tl::unexpected(make_error(ErrorOpcode::Closed, "client closed"));
    }
    if (ready_) {
      return {};
    }
    auto timed = dojio::effio::with_timeout(
        timeout, [self] { return wait_until(self->ready_event_, [self] { return self->ready_ || self->closed_; }); });
    if (!timed) {
      return tl::unexpected(make_error(ErrorOpcode::Timeout, "client not ready"));
    }
    if (!*timed) {
      return tl::unexpected((*timed).error());
    }
    if (closed_) {
      return tl::unexpected(make_error(ErrorOpcode::Closed, "client closed"));
    }
    if (!ready_) {
      return tl::unexpected(make_error(ErrorOpcode::Timeout, "client not ready"));
    }
    return {};
  }

  Result<PingResult> ping(const dojio::SharedValue<ClientImpl>& self, std::chrono::nanoseconds timeout) {
    auto prepared = wait_ready(self, timeout);
    if (!prepared) {
      return tl::unexpected(prepared.error());
    }
    if (ping_pending_) {
      return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "a ping is already in flight"));
    }
    ping_pending_ = true;
    ping_failed_ = false;
    ping_started_ = std::chrono::steady_clock::now();
    const std::uint64_t seen = ping_event_.generation();
    send_meow_ping();
    auto waited = dojio::effio::with_timeout(timeout, [self, seen] { return self->ping_event_.wait_since(seen); });
    if (!waited) {
      ping_pending_ = false;
      return tl::unexpected(make_error(ErrorOpcode::Timeout, "ping timed out"));
    }
    if (!*waited) {
      ping_pending_ = false;
      return tl::unexpected((*waited).error());
    }
    if (ping_failed_) {
      return tl::unexpected(ping_error_);
    }
    return PingResult{ping_result_};
  }

  Result<DiscoPingResult> disco_ping(const dojio::SharedValue<ClientImpl>& self, std::chrono::nanoseconds timeout) {
    auto prepared = wait_ready(self, timeout);
    if (!prepared) {
      return tl::unexpected(prepared.error());
    }
    if (!magicsock_) {
      return tl::unexpected(make_error(ErrorOpcode::Closed, "magicsock unavailable"));
    }
    auto result = magicsock_.disco_ping(server_key_, timeout);
    if (!result) {
      return tl::unexpected(result.error());
    }
    DiscoPingResult out;
    out.latency = result->latency;
    out.direct_endpoint = result->direct_endpoint;
    out.derp_region_id = region_.region_id;
    out.derp_region_code = region_.region_code;
    return out;
  }

  Result<TcpStream> dial_tcp_port(const dojio::SharedValue<ClientImpl>& self, std::uint16_t port,
                                  std::chrono::nanoseconds timeout) {
    auto prepared = wait_ready(self, timeout);
    if (!prepared) {
      return tl::unexpected(prepared.error());
    }
    if (!session_) {
      return tl::unexpected(make_error(ErrorOpcode::Closed, "tunnel session unavailable"));
    }
    return session_->open_tcp(port);
  }

  Result<TcpStream> dial_tcp(const dojio::SharedValue<ClientImpl>& self, IpEndpoint dst,
                             std::chrono::nanoseconds timeout) {
    auto prepared = wait_ready(self, timeout);
    if (!prepared) {
      return tl::unexpected(prepared.error());
    }
    if (!session_) {
      return tl::unexpected(make_error(ErrorOpcode::Closed, "tunnel session unavailable"));
    }
    return session_->open_tcp_forward(dst);
  }

  Result<UdpFlow> dial_udp_port(const dojio::SharedValue<ClientImpl>& self, std::uint16_t port) {
    auto prepared = wait_ready(self, std::chrono::seconds{10});
    if (!prepared) {
      return tl::unexpected(prepared.error());
    }
    if (!session_) {
      return tl::unexpected(make_error(ErrorOpcode::Closed, "tunnel session unavailable"));
    }
    return session_->open_udp(port);
  }

  Result<UdpFlow> dial_udp(const dojio::SharedValue<ClientImpl>& self, IpEndpoint dst) {
    auto prepared = wait_ready(self, std::chrono::seconds{10});
    if (!prepared) {
      return tl::unexpected(prepared.error());
    }
    if (!session_) {
      return tl::unexpected(make_error(ErrorOpcode::Closed, "tunnel session unavailable"));
    }
    return session_->open_udp_forward(dst);
  }

  Result<void> drain_tcp(std::chrono::nanoseconds timeout) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (session_ && session_->active_streams() > 0U) {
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

  [[nodiscard]] PeerPathState server_path_state() const {
    return magicsock_ ? magicsock_.peer_state(server_key_) : PeerPathState::NoPath;
  }

  [[nodiscard]] std::optional<IpEndpoint> server_direct_endpoint() const {
    return magicsock_ ? magicsock_.active_endpoint(server_key_) : std::nullopt;
  }

  [[nodiscard]] MagicsockStats magicsock_stats() const { return magicsock_ ? magicsock_.stats() : MagicsockStats{}; }

  [[nodiscard]] NodePublic public_key() const noexcept { return key_.public_key(); }
  [[nodiscard]] bool ready() const noexcept { return ready_; }

  void close() {
    if (closed_) {
      return;
    }
    closed_ = true;
    ready_ = false;
    if (session_) {
      session_->close();
    }
    session_.reset();
    transport_.reset();
    if (magicsock_) {
      magicsock_.close();
    }
    if (relay_) {
      relay_->close();
    }
    setup_event_.notify();
    ready_event_.notify();
    ping_event_.notify();
    if (inner_switch_ != nullptr) {
      inner_switch_->cancel();
    }
  }

  std::pmr::memory_resource* resource_;
  ClientOptions options_;
  ConnInfo info_;
  DerpRegion region_;
  NodePrivate key_{};
  NodePublic server_key_{};
  PresharedKey psk_{};
  Magicsock magicsock_;
  std::optional<DerpRelayClient> relay_;
  std::optional<MagicsockTransport> transport_;
  dojio::BoxPtr<TunnelSession> session_;
  std::uint64_t relay_generation_ = 0;

  dojio::effio::Switch* inner_switch_ = nullptr;
  std::uint32_t reconnect_attempt_ = 0;
  std::chrono::steady_clock::time_point reconnect_not_before_{};
  FiberEvent setup_event_{};
  bool setup_done_ = false;
  std::optional<Result<void>> setup_result_{};
  FiberEvent ready_event_{};
  FiberEvent ping_event_{};

  bool closed_ = false;
  bool ready_ = false;
  bool meowing_ = false;
  bool ping_pending_ = false;
  bool ping_failed_ = false;
  std::chrono::steady_clock::time_point ping_started_{};
  std::chrono::nanoseconds ping_result_{};
  TailpeerError ping_error_{};
};

} // namespace detail

Result<Client> Client::connect(dojio::effio::Switch& sw, ClientOptions options, std::pmr::memory_resource* resource) {
  auto impl = dojio::SharedValue<detail::ClientImpl>::make_with_allocator(resource, std::move(options), resource);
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
                                                          : make_error(ErrorOpcode::Closed, "client setup failed"));
  }
  return Client(std::move(impl));
}

Client::Client(dojio::SharedValue<detail::ClientImpl> impl) : impl_(std::move(impl)) {}
Client::~Client() {
  if (impl_) {
    impl_->close();
  }
}
Client::Client(Client&&) noexcept = default;
Client& Client::operator=(Client&&) noexcept = default;

Result<PingResult> Client::ping(std::chrono::nanoseconds timeout) {
  if (!impl_) {
    return tl::unexpected(make_error(ErrorOpcode::Closed, "client handle is empty"));
  }
  return impl_->ping(impl_, timeout);
}
Result<DiscoPingResult> Client::disco_ping(std::chrono::nanoseconds timeout) {
  if (!impl_) {
    return tl::unexpected(make_error(ErrorOpcode::Closed, "client handle is empty"));
  }
  return impl_->disco_ping(impl_, timeout);
}
Result<TcpStream> Client::dial_tcp_port(std::uint16_t port, std::chrono::nanoseconds timeout) {
  if (!impl_) {
    return tl::unexpected(make_error(ErrorOpcode::Closed, "client handle is empty"));
  }
  return impl_->dial_tcp_port(impl_, port, timeout);
}
Result<TcpStream> Client::dial_tcp(IpEndpoint dst, std::chrono::nanoseconds timeout) {
  if (!impl_) {
    return tl::unexpected(make_error(ErrorOpcode::Closed, "client handle is empty"));
  }
  return impl_->dial_tcp(impl_, std::move(dst), timeout);
}
Result<UdpFlow> Client::dial_udp_port(std::uint16_t port) {
  if (!impl_) {
    return tl::unexpected(make_error(ErrorOpcode::Closed, "client handle is empty"));
  }
  return impl_->dial_udp_port(impl_, port);
}
Result<UdpFlow> Client::dial_udp(IpEndpoint dst) {
  if (!impl_) {
    return tl::unexpected(make_error(ErrorOpcode::Closed, "client handle is empty"));
  }
  return impl_->dial_udp(impl_, std::move(dst));
}
Result<void> Client::drain_tcp(std::chrono::nanoseconds timeout) {
  if (!impl_) {
    return tl::unexpected(make_error(ErrorOpcode::Closed, "client handle is empty"));
  }
  return impl_->drain_tcp(timeout);
}
NodePublic Client::public_key() const noexcept { return impl_ ? impl_->public_key() : NodePublic{}; }
bool Client::ready() const noexcept { return impl_ && impl_->ready(); }
PeerPathState Client::server_path_state() const { return impl_ ? impl_->server_path_state() : PeerPathState::NoPath; }
std::optional<IpEndpoint> Client::server_direct_endpoint() const {
  return impl_ ? impl_->server_direct_endpoint() : std::nullopt;
}
MagicsockStats Client::magicsock_stats() const { return impl_ ? impl_->magicsock_stats() : MagicsockStats{}; }
void Client::close() {
  if (impl_) {
    impl_->close();
  }
}

} // namespace tailpeer
