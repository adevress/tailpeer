#include <tailpeer/client.hpp>

#include <algorithm>
#include <chrono>
#include <functional>
#include <memory>
#include <utility>
#include <vector>

#include <dojio/socket.hpp>

#include "tunnel.hpp"

namespace tailpeer {

namespace detail {

namespace {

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
  ClientImpl(dojio::RingEngine& ring, ClientOptions options)
      : ring_(ring), options_(std::move(options)) {}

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
    derp_client_ = std::make_shared<DerpClient>(ring_, key_, server_key_, psk_);
    derp_client_->connect(
        endpoint_,
        [this](std::shared_ptr<DerpConnection> connection) { on_ready(std::move(connection)); },
        [this](TailpeerError error) { on_connect_error(std::move(error)); });
  }

  void on_ready(std::shared_ptr<DerpConnection> connection) {
    derp_conn_ = connection;
    auto session = std::make_shared<TunnelSession>(ring_, connection, key_.public_key(), server_key_, psk_);
    session->set_handlers(
        [](std::uint16_t, TcpStream stream) { stream.close(); },
        [](std::uint16_t, UdpFlow flow) { flow.close(); },
        [](IpEndpoint, TcpStream stream) { stream.close(); },
        [](IpEndpoint, UdpFlow flow) { flow.close(); });
    connection->set_packet_handler([session](std::shared_ptr<DerpConnection>, std::vector<std::uint8_t> payload) {
      session->handle_payload(std::move(payload));
    });
    connection->set_meowed_handler([this](std::shared_ptr<DerpConnection>) {
      if (ping_callback_) {
        auto callback = std::move(ping_callback_);
        ping_callback_ = nullptr;
        const auto latency = std::chrono::steady_clock::now() - ping_start_;
        callback(ring_, PingResult{latency});
      }
    });
    connection->set_close_handler([this](std::shared_ptr<DerpConnection>) {
      session_.reset();
      derp_conn_.reset();
      connecting_ = false;
      if (!closed_) {
        fail_waiters(make_error(ErrorOpcode::ConnectionReset, "DERP connection closed"));
      }
    });
    session_ = session;
    connecting_ = false;
    auto waiters = std::move(waiters_);
    waiters_.clear();
    for (auto& waiter : waiters) {
      waiter(Result<void>{});
    }
  }

  void on_connect_error(TailpeerError error) {
    connecting_ = false;
    derp_client_.reset();
    fail_waiters(std::move(error));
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
      derp_conn_->send_packet(encode_meow_ping(key_.public_key(), key_.disco_public_key()));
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

  void dial_tcp_port(std::uint16_t port,
                     std::function<void(dojio::RingEngine&, Result<TcpStream>)> callback) {
    ensure_connected([this, port, callback = std::move(callback)](Result<void> connected) mutable {
      if (!connected) {
        callback(ring_, tl::unexpected(connected.error()));
        return;
      }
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

  void dial_udp_port(std::uint16_t port,
                     std::function<void(dojio::RingEngine&, Result<UdpFlow>)> callback) {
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

  void drain_tcp(std::chrono::nanoseconds timeout,
                 std::function<void(dojio::RingEngine&, Result<void>)> callback) {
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
    fail_waiters(make_error(ErrorOpcode::Closed, "client closed"));
  }

private:
  dojio::RingEngine& ring_;
  ClientOptions options_;
  ConnInfo info_;
  NodePrivate key_;
  NodePublic server_key_;
  PresharedKey psk_;
  dojio::Ipv4Endpoint endpoint_{};
  std::shared_ptr<DerpClient> derp_client_;
  std::shared_ptr<DerpConnection> derp_conn_;
  std::shared_ptr<TunnelSession> session_;
  bool connecting_ = false;
  bool closed_ = false;
  std::shared_ptr<bool> alive_ = std::make_shared<bool>(true);
  std::vector<std::function<void(Result<void>)>> waiters_;
  std::function<void(dojio::RingEngine&, Result<PingResult>)> ping_callback_;
  std::chrono::steady_clock::time_point ping_start_{};
};

} // namespace detail

Result<std::unique_ptr<Client>> Client::create(dojio::RingEngine& ring, ClientOptions options) {
  auto impl = std::make_unique<detail::ClientImpl>(ring, std::move(options));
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
void Client::dial_tcp_impl(IpEndpoint dst,
                           std::function<void(dojio::RingEngine&, Result<TcpStream>)> callback) {
  impl_->dial_tcp(std::move(dst), std::move(callback));
}
void Client::dial_udp_port_impl(std::uint16_t port,
                                std::function<void(dojio::RingEngine&, Result<UdpFlow>)> callback) {
  impl_->dial_udp_port(port, std::move(callback));
}
void Client::dial_udp_impl(IpEndpoint dst,
                           std::function<void(dojio::RingEngine&, Result<UdpFlow>)> callback) {
  impl_->dial_udp(std::move(dst), std::move(callback));
}
void Client::drain_tcp_impl(std::chrono::nanoseconds timeout,
                            std::function<void(dojio::RingEngine&, Result<void>)> callback) {
  impl_->drain_tcp(timeout, std::move(callback));
}
NodePublic Client::public_key() const noexcept { return impl_->public_key(); }
dojio::RingEngine& Client::ring() const noexcept { return impl_->ring(); }
void Client::close() { impl_->close(); }

} // namespace tailpeer
