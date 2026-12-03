#include <tailpeer/client.hpp>

#include <algorithm>
#include <chrono>
#include <functional>
#include <memory>
#include <utility>

#include <dojio/socket.hpp>
#include <fmt/format.h>

#include <tailpeer/magicsock.hpp>
#include <tailpeer/meow.hpp>

#include "log.hpp"
#include "tunnel.hpp"

namespace tailpeer {

namespace detail {

namespace {

bool is_disco_packet(const PmrVector<std::uint8_t>& payload) noexcept {
  return payload.size() >= 6U && std::equal(std::begin(k_disco_magic), std::end(k_disco_magic), payload.begin());
}

bool is_loopback(const dojio::Ipv4Endpoint& endpoint) noexcept { return (endpoint.address >> 24U) == 127U; }

Result<dojio::Ipv4Endpoint> endpoint_for(const ConnInfo& info) {
  if (info.region.empty() || info.region.front().nodes.empty()) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidAddress, "tailcat address has no DERP node"));
  }
  const DerpNode& node = info.region.front().nodes.front();
  std::string host = node.host_name;
  if (host.empty()) {
    host = node.ipv4;
  }
  if (host.empty()) {
    host = "127.0.0.1";
  }
  if (host == "localhost") {
    host = "127.0.0.1";
  }
  if (node.derp_port <= 0) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidAddress, "DERP node has no port"));
  }
  auto endpoint = dojio::Ipv4Endpoint::parse(host, static_cast<std::uint16_t>(node.derp_port));
  if (!endpoint) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidAddress, "DERP node host is not an IPv4 address"));
  }
  return *endpoint;
}

} // namespace

class ClientImpl {
public:
  ClientImpl(dojio::RingEngine& ring, ClientOptions options, std::pmr::memory_resource* resource)
      : ring_(ring), resource_(resource), options_(std::move(options)), waiters_(resource) {}

  ~ClientImpl() { close(); }

  Result<void> init() {
    auto parsed = options_.server.parse();
    if (!parsed) {
      return tl::unexpected(parsed.error());
    }
    info_ = *parsed;
    server_key_ = info_.server_public;
    psk_ = info_.preshared_key;
    if (options_.key.is_zero()) {
      key_ = NodePrivate::generate();
    } else {
      key_ = options_.key;
    }
    auto endpoint = endpoint_for(info_);
    if (!endpoint) {
      return tl::unexpected(endpoint.error());
    }
    endpoint_ = *endpoint;
    log(LogLevel::Debug, "client: tailcat address parsed, server node key {}, DERP relay {}", server_key_.to_string(),
        endpoint_to_string(endpoint_));
    if (is_loopback(endpoint_)) {
      log(LogLevel::Warn,
          "client: the tailcat address advertises loopback DERP relay {}; it is only reachable from the "
          "server host itself",
          endpoint_to_string(endpoint_));
    }

    // Magicsock: the direct UDP path selector. DERP stays the control channel
    // and the fallback relay; data goes direct once hole punching succeeds.
    MagicsockOptions ms_options;
    ms_options.disable_derp_fallback = options_.disable_derp_fallback;
    ms_options.stun_servers = stun_servers_from_derp_map(info_.region);
    magicsock_ = Magicsock::create(ring_, key_, ms_options, resource_);
    magicsock_->set_derp_send_handler([this](NodePublic, PmrVector<std::uint8_t> payload) {
      if (derp_conn_) {
        derp_conn_->send_packet(std::move(payload));
      }
    });
    magicsock_->set_packet_handler([this](NodePublic, PmrVector<std::uint8_t> payload) {
      if (session_) {
        session_->handle_payload(std::move(payload));
      }
    });
    magicsock_->add_peer(server_key_, info_.server_disco_public);
    magicsock_->start();
    return {};
  }

  void ensure_connected(std::function<void(Result<void>)> callback) {
    if (closed_) {
      callback(tl::unexpected(make_error(ErrorOpcode::Closed, "client closed")));
      return;
    }
    if (session_) {
      callback(Result<void>{});
      return;
    }
    waiters_.push_back(std::move(callback));
    if (connecting_) {
      return;
    }
    connecting_ = true;
    log(LogLevel::Debug, "client: opening DERP control channel to {} for tunnel setup", endpoint_to_string(endpoint_));
    derp_client_ = std::make_shared<DerpClient>(ring_, key_, server_key_, psk_, resource_);
    derp_client_->connect(
        endpoint_, [this](std::shared_ptr<DerpConnection> connection) { on_ready(std::move(connection)); },
        [this](TailpeerError error) { on_connect_error(std::move(error)); });
  }

  void on_ready(std::shared_ptr<DerpConnection> connection) {
    derp_conn_ = connection;
    auto session = std::make_shared<TunnelSession>(ring_, std::make_shared<MagicsockTransport>(magicsock_, server_key_),
                                                   key_.public_key(), server_key_, psk_, resource_);
    session->set_handlers(
        [](std::uint16_t, TcpStream stream) { stream.close(); }, [](std::uint16_t, UdpFlow flow) { flow.close(); },
        [](IpEndpoint, TcpStream stream) { stream.close(); }, [](IpEndpoint, UdpFlow flow) { flow.close(); });
    connection->set_packet_handler([this, session](std::shared_ptr<DerpConnection>, PmrVector<std::uint8_t> payload) {
      // DERP payloads: Disco (TS💬) packets go to magicsock (CallMeMaybe etc.);
      // everything else is tunnel data (delivered via the DERP fallback path).
      if (is_disco_packet(payload)) {
        if (magicsock_) {
          magicsock_->handle_derp_packet(server_key_, std::move(payload));
        }
        return;
      }
      session->handle_payload(std::move(payload));
    });
    connection->set_meowed_handler([this](std::shared_ptr<DerpConnection>) {
      // Meow handshake done: advertise our endpoints so the server starts
      // hole punching (Disco Ping/Pong over direct UDP).
      log(LogLevel::Debug, "client: Meow handshake complete, advertising local endpoints (CallMeMaybe)");
      if (magicsock_) {
        magicsock_->send_call_me_maybe(server_key_);
      }
      if (ping_callback_) {
        auto callback = std::move(ping_callback_);
        ping_callback_ = nullptr;
        const auto latency = std::chrono::steady_clock::now() - ping_start_;
        callback(ring_, PingResult{latency});
      }
    });
    connection->set_close_handler([this](std::shared_ptr<DerpConnection>) {
      log(LogLevel::Warn, "client: DERP relay connection closed");
      session_.reset();
      derp_conn_.reset();
      connecting_ = false;
      if (!closed_) {
        fail_waiters(make_error(ErrorOpcode::ConnectionReset, "DERP connection closed"));
      }
    });
    session_ = session;
    connecting_ = false;
    log(LogLevel::Debug, "client: DERP session ready, sending MeowPing to register with the server");
    // Register with the server (MeowPing) so it learns our NodePublic +
    // DiscoPublic and answers our CallMeMaybe with its own.
    connection->send_packet(encode_meow_ping(key_.public_key(), key_.disco_public_key(), resource_));
    auto waiters = std::move(waiters_);
    waiters_.clear();
    for (auto& waiter : waiters) {
      waiter(Result<void>{});
    }
  }

  void on_connect_error(TailpeerError error) {
    connecting_ = false;
    derp_client_.reset();
    auto described = describe_connect_failure(std::move(error));
    // The enriched error is returned to the caller (which reports it); log it
    // only in --verbose so it is not printed twice.
    log(LogLevel::Debug, "client: tunnel setup failed: {}", described.message);
    fail_waiters(std::move(described));
  }

  /// Turns a bare connect failure into an actionable diagnostic: which relay
  /// was tried, why it failed, and how to fix a loopback/self-advertised relay.
  [[nodiscard]] TailpeerError describe_connect_failure(TailpeerError error) const {
    const std::string relay = endpoint_to_string(endpoint_);
    std::string message =
        fmt::format("cannot reach the DERP relay advertised by this tailcat address: {}", error.message);
    if (is_loopback(endpoint_)) {
      message +=
          fmt::format(". {} is a loopback address, so only the server host itself can connect to it and the tunnel "
                      "can never bootstrap from another machine. Fix: run the server on a host with a reachable "
                      "IPv4 address (ServerOptions::advertise_host overrides the address the server auto-detects; "
                      "the server CLI always auto-detects it and binds the relay on all interfaces).",
                      relay);
    } else {
      message +=
          fmt::format(". Check that the server is running, that its DERP relay listens on {}{}, and that no firewall "
                      "blocks TCP to it",
                      relay, error.sys_errno != 0 ? fmt::format(" (errno {})", error.sys_errno) : std::string{});
    }
    return make_error(error.opcode, std::move(message), error.sys_errno);
  }

  void fail_waiters(TailpeerError error) {
    auto waiters = std::move(waiters_);
    waiters_.clear();
    for (auto& waiter : waiters) {
      waiter(tl::unexpected(error));
    }
  }

  void ping(std::function<void(dojio::RingEngine&, Result<PingResult>)> callback) {
    ensure_connected([this, callback = std::move(callback)](Result<void> connected) mutable {
      if (!connected) {
        callback(ring_, tl::unexpected(connected.error()));
        return;
      }
      if (!derp_conn_) {
        callback(ring_, tl::unexpected(make_error(ErrorOpcode::Closed, "DERP connection closed")));
        return;
      }
      ping_callback_ = std::move(callback);
      ping_start_ = std::chrono::steady_clock::now();
      derp_conn_->send_packet(encode_meow_ping(key_.public_key(), key_.disco_public_key(), resource_));
    });
  }

  void disco_ping(std::chrono::nanoseconds timeout,
                  std::function<void(dojio::RingEngine&, Result<DiscoPingResult>)> callback) {
    (void)timeout;
    ping([callback = std::move(callback)](dojio::RingEngine& ring, Result<PingResult> result) mutable {
      if (!result) {
        callback(ring, tl::unexpected(result.error()));
        return;
      }
      DiscoPingResult disco;
      disco.latency = result->latency;
      callback(ring, disco);
    });
  }

  void dial_tcp_port(std::uint16_t port, std::function<void(dojio::RingEngine&, Result<TcpStream>)> callback) {
    ensure_connected([this, port, callback = std::move(callback)](Result<void> connected) mutable {
      if (!connected) {
        callback(ring_, tl::unexpected(connected.error()));
        return;
      }
      log(LogLevel::Debug, "client: requesting tunnel TCP stream to remote port {}", port);
      auto stream = session_->open_tcp(port);
      if (!stream) {
        callback(ring_, tl::unexpected(stream.error()));
        return;
      }
      callback(ring_, std::move(*stream));
    });
  }

  void dial_tcp(IpEndpoint dst, std::function<void(dojio::RingEngine&, Result<TcpStream>)> callback) {
    ensure_connected([this, dst = std::move(dst), callback = std::move(callback)](Result<void> connected) mutable {
      if (!connected) {
        callback(ring_, tl::unexpected(connected.error()));
        return;
      }
      auto stream = session_->open_tcp_forward(dst);
      if (!stream) {
        callback(ring_, tl::unexpected(stream.error()));
        return;
      }
      callback(ring_, std::move(*stream));
    });
  }

  void dial_udp_port(std::uint16_t port, std::function<void(dojio::RingEngine&, Result<UdpFlow>)> callback) {
    ensure_connected([this, port, callback = std::move(callback)](Result<void> connected) mutable {
      if (!connected) {
        callback(ring_, tl::unexpected(connected.error()));
        return;
      }
      auto flow = session_->open_udp(port);
      if (!flow) {
        callback(ring_, tl::unexpected(flow.error()));
        return;
      }
      callback(ring_, std::move(*flow));
    });
  }

  void dial_udp(IpEndpoint dst, std::function<void(dojio::RingEngine&, Result<UdpFlow>)> callback) {
    ensure_connected([this, dst = std::move(dst), callback = std::move(callback)](Result<void> connected) mutable {
      if (!connected) {
        callback(ring_, tl::unexpected(connected.error()));
        return;
      }
      auto flow = session_->open_udp_forward(dst);
      if (!flow) {
        callback(ring_, tl::unexpected(flow.error()));
        return;
      }
      callback(ring_, std::move(*flow));
    });
  }

  void drain_tcp(std::chrono::nanoseconds timeout, std::function<void(dojio::RingEngine&, Result<void>)> callback) {
    if (!session_ || session_->active_streams() == 0) {
      callback(ring_, Result<void>{});
      return;
    }
    auto deadline = std::chrono::steady_clock::now() + timeout;
    auto tick = std::make_shared<std::function<void()>>();
    auto alive = alive_;
    *tick = [this, deadline, callback, tick, alive]() {
      if (!*alive) {
        return;
      }
      if (!session_ || session_->active_streams() == 0) {
        callback(ring_, Result<void>{});
        return;
      }
      if (std::chrono::steady_clock::now() >= deadline) {
        callback(ring_, tl::unexpected(make_error(ErrorOpcode::Timeout, "drain_tcp timed out")));
        return;
      }
      ring_.submit(dojio::Timer{std::chrono::milliseconds{10}},
                   [tick](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult>) { (*tick)(); });
    };
    (*tick)();
  }

  [[nodiscard]] NodePublic public_key() const noexcept { return key_.public_key(); }
  [[nodiscard]] dojio::RingEngine& ring() const noexcept { return ring_; }
  [[nodiscard]] PeerPathState server_path_state() const {
    return magicsock_ ? magicsock_->peer_state(server_key_) : PeerPathState::NoPath;
  }
  [[nodiscard]] std::optional<IpEndpoint> server_direct_endpoint() const {
    return magicsock_ ? magicsock_->active_endpoint(server_key_) : std::nullopt;
  }
  [[nodiscard]] MagicsockStats magicsock_stats() const { return magicsock_ ? magicsock_->stats() : MagicsockStats{}; }

  void close() {
    if (closed_) {
      return;
    }
    closed_ = true;
    *alive_ = false;
    if (session_) {
      session_->close();
      session_.reset();
    }
    if (derp_client_) {
      derp_client_->close();
      derp_client_.reset();
    }
    derp_conn_.reset();
    if (magicsock_) {
      magicsock_->close();
      magicsock_.reset();
    }
    fail_waiters(make_error(ErrorOpcode::Closed, "client closed"));
  }

private:
  dojio::RingEngine& ring_;
  std::pmr::memory_resource* resource_;
  ClientOptions options_;
  ConnInfo info_;
  NodePrivate key_;
  NodePublic server_key_;
  PresharedKey psk_;
  dojio::Ipv4Endpoint endpoint_{};
  std::shared_ptr<DerpClient> derp_client_;
  std::shared_ptr<DerpConnection> derp_conn_;
  std::shared_ptr<TunnelSession> session_;
  MagicsockPtr magicsock_;
  bool connecting_ = false;
  bool closed_ = false;
  std::shared_ptr<bool> alive_ = std::make_shared<bool>(true);
  PmrVector<std::function<void(Result<void>)>> waiters_;
  std::function<void(dojio::RingEngine&, Result<PingResult>)> ping_callback_;
  std::chrono::steady_clock::time_point ping_start_{};
};

} // namespace detail

Result<std::unique_ptr<Client>> Client::create(dojio::RingEngine& ring, ClientOptions options,
                                               std::pmr::memory_resource* resource) {
  auto impl = std::make_unique<detail::ClientImpl>(ring, std::move(options), resource);
  auto initialized = impl->init();
  if (!initialized) {
    return tl::unexpected(initialized.error());
  }
  return std::unique_ptr<Client>(new Client(std::move(impl)));
}

Client::Client(std::unique_ptr<detail::ClientImpl> impl) : impl_(std::move(impl)) {}
Client::~Client() = default;
Client::Client(Client&&) noexcept = default;
Client& Client::operator=(Client&&) noexcept = default;

void Client::ping_impl(std::function<void(dojio::RingEngine&, Result<PingResult>)> callback) {
  impl_->ping(std::move(callback));
}
void Client::disco_ping_impl(std::chrono::nanoseconds timeout,
                             std::function<void(dojio::RingEngine&, Result<DiscoPingResult>)> callback) {
  impl_->disco_ping(timeout, std::move(callback));
}
void Client::dial_tcp_port_impl(std::uint16_t port,
                                std::function<void(dojio::RingEngine&, Result<TcpStream>)> callback) {
  impl_->dial_tcp_port(port, std::move(callback));
}
void Client::dial_tcp_impl(IpEndpoint dst, std::function<void(dojio::RingEngine&, Result<TcpStream>)> callback) {
  impl_->dial_tcp(std::move(dst), std::move(callback));
}
void Client::dial_udp_port_impl(std::uint16_t port, std::function<void(dojio::RingEngine&, Result<UdpFlow>)> callback) {
  impl_->dial_udp_port(port, std::move(callback));
}
void Client::dial_udp_impl(IpEndpoint dst, std::function<void(dojio::RingEngine&, Result<UdpFlow>)> callback) {
  impl_->dial_udp(std::move(dst), std::move(callback));
}
void Client::drain_tcp_impl(std::chrono::nanoseconds timeout,
                            std::function<void(dojio::RingEngine&, Result<void>)> callback) {
  impl_->drain_tcp(timeout, std::move(callback));
}
NodePublic Client::public_key() const noexcept { return impl_->public_key(); }
dojio::RingEngine& Client::ring() const noexcept { return impl_->ring(); }
PeerPathState Client::server_path_state() const { return impl_->server_path_state(); }
std::optional<IpEndpoint> Client::server_direct_endpoint() const { return impl_->server_direct_endpoint(); }
MagicsockStats Client::magicsock_stats() const { return impl_->magicsock_stats(); }
void Client::close() { impl_->close(); }

} // namespace tailpeer
