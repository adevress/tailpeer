#include <tailpeer/server.hpp>

#include <algorithm>
#include <chrono>
#include <functional>
#include <map>
#include <memory>
#include <utility>
#include <vector>

#include "tunnel.hpp"

namespace tailpeer {

namespace detail {

class ServerImpl {
public:
  ServerImpl(dojio::RingEngine& ring, ServerOptions options)
      : ring_(ring), options_(std::move(options)) {}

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

    derp_ = std::make_shared<DerpServer>(ring_, key_, psk_);
    auto started = derp_->start(
        options_.derp_port,
        [this](std::shared_ptr<DerpConnection> connection) { on_derp_connection(std::move(connection)); },
        [](TailpeerError error) { (void)error; });
    if (!started) {
      return tl::unexpected(started.error());
    }
    build_addr();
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
    callback(ring_, addr_);
  }

  Result<Listener> listen_tcp(std::uint16_t port) {
    auto listener = std::make_shared<TunnelListener>(ring_, port);
    listener->set_close_handler([this, port]() { listeners_.erase(port); });
    listeners_[port] = listener;
    for (auto& [key, session] : sessions_) {
      session->register_listener(port, listener);
    }
    return Listener{listener};
  }

  Result<Listener> listen_udp(std::uint16_t port) {
    auto listener = std::make_shared<TunnelListener>(ring_, port);
    listener->set_close_handler([this, port]() { listeners_.erase(port); });
    listeners_[port] = listener;
    for (auto& [key, session] : sessions_) {
      session->register_listener(port, listener);
    }
    return Listener{listener};
  }

  bool disconnect_client(const NodePublic& client_key) {
    const auto it = sessions_.find(client_key);
    if (it == sessions_.end()) {
      return false;
    }
    it->second->close();
    sessions_.erase(it);
    return true;
  }

  void drain_tcp(std::chrono::nanoseconds timeout,
                 std::function<void(dojio::RingEngine&, Result<void>)> callback) {
    if (active_streams() == 0) {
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
      if (active_streams() == 0) {
        callback(ring_, Result<void>{});
        return;
      }
      if (std::chrono::steady_clock::now() >= deadline) {
        callback(ring_, tl::unexpected(make_error(ErrorOpcode::Timeout, "drain_tcp timed out")));
        return;
      }
      ring_.submit(dojio::Timer{std::chrono::milliseconds{10}}, [tick](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult>) {
        (*tick)();
      });
    };
    (*tick)();
  }

  [[nodiscard]] Addr tailcat_addr() const { return addr_; }
  [[nodiscard]] dojio::Ipv6Endpoint local_ula_addr() const noexcept { return tc_addr_for_key(key_.public_key()); }
  [[nodiscard]] NodePublic public_key() const noexcept { return key_.public_key(); }
  [[nodiscard]] dojio::RingEngine& ring() const noexcept { return ring_; }

  void close() {
    if (closed_) {
      return;
    }
    closed_ = true;
    *alive_ = false;
    std::vector<std::shared_ptr<TunnelSession>> sessions;
    sessions.reserve(sessions_.size());
    for (auto& [key, session] : sessions_) {
      sessions.push_back(session);
    }
    sessions_.clear();
    for (auto& session : sessions) {
      session->close();
    }
    std::vector<std::shared_ptr<TunnelListener>> listeners;
    listeners.reserve(listeners_.size());
    for (auto& [port, listener] : listeners_) {
      listeners.push_back(listener);
    }
    listeners_.clear();
    for (auto& listener : listeners) {
      listener->close();
    }
    if (derp_) {
      derp_->close();
      derp_.reset();
    }
  }

private:
  void build_addr() {
    ConnInfo info;
    info.server_public = key_.public_key();
    info.server_disco_public = key_.disco_public_key();
    info.preshared_key = psk_;
    info.hybrid = options_.hybrid;

    DerpRegion region;
    if (options_.region.has_value()) {
      region = *options_.region;
      if (region.region_id == 0) {
        region.region_id = options_.region_id != 0 ? options_.region_id : 1;
      }
      if (region.region_code.empty()) {
        region.region_code = "local";
      }
      if (region.region_name.empty()) {
        region.region_name = "Local";
      }
      if (region.nodes.empty()) {
        region.nodes.push_back(DerpNode{});
      }
      for (auto& node : region.nodes) {
        if (node.name.empty()) {
          node.name = "local";
        }
        if (node.region_id == 0) {
          node.region_id = region.region_id;
        }
        if (node.host_name.empty()) {
          node.host_name = options_.advertise_host;
        }
        if (node.derp_port == 0) {
          node.derp_port = static_cast<std::int32_t>(derp_->port());
        }
        node.insecure_for_tests = true;
      }
    } else {
      region.region_id = options_.region_id != 0 ? options_.region_id : 1;
      region.region_code = "local";
      region.region_name = "Local";
      DerpNode node;
      node.name = "local";
      node.region_id = region.region_id;
      node.host_name = options_.advertise_host;
      node.derp_port = static_cast<std::int32_t>(derp_->port());
      node.insecure_for_tests = true;
      region.nodes.push_back(std::move(node));
    }
    info.region.push_back(std::move(region));
    info.region_id = options_.region_id;
    addr_ = Addr{info.to_addr()};
  }

  void on_derp_connection(std::shared_ptr<DerpConnection> connection) {
    connection->set_ready_handler([this](std::shared_ptr<DerpConnection> conn, NodePublic client_key) {
      if (allow_client_ && !allow_client_(client_key)) {
        conn->close();
        return;
      }
      auto session = std::make_shared<TunnelSession>(ring_, conn, key_.public_key(), client_key, psk_);
      session->set_handlers(
          [this](std::uint16_t port, TcpStream stream) {
            if (on_tcp_) {
              on_tcp_(ring_, port, std::move(stream));
            } else {
              stream.close();
            }
          },
          [this](std::uint16_t port, UdpFlow flow) {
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
      conn->set_packet_handler([session](std::shared_ptr<DerpConnection>, std::vector<std::uint8_t> payload) {
        session->handle_payload(std::move(payload));
      });
      conn->set_close_handler([this, client_key](std::shared_ptr<DerpConnection>) {
        const auto it = sessions_.find(client_key);
        if (it != sessions_.end()) {
          it->second->close();
          sessions_.erase(it);
        }
      });
      sessions_[client_key] = session;
    });
  }

  std::size_t active_streams() const {
    std::size_t count = 0;
    for (const auto& [key, session] : sessions_) {
      count += session->active_streams();
    }
    return count;
  }

  dojio::RingEngine& ring_;
  ServerOptions options_;
  NodePrivate key_;
  PresharedKey psk_;
  std::shared_ptr<DerpServer> derp_;
  Addr addr_{};
  bool closed_ = false;
  std::shared_ptr<bool> alive_ = std::make_shared<bool>(true);
  std::function<bool(const NodePublic&)> allow_client_;
  std::function<void(dojio::RingEngine&, std::uint16_t, TcpStream)> on_tcp_;
  std::function<void(dojio::RingEngine&, std::uint16_t, UdpFlow)> on_udp_;
  std::function<void(dojio::RingEngine&, IpEndpoint, TcpStream)> on_tcp_forward_;
  std::function<void(dojio::RingEngine&, IpEndpoint, UdpFlow)> on_udp_forward_;
  std::map<std::uint16_t, std::shared_ptr<TunnelListener>> listeners_;
  std::map<NodePublic, std::shared_ptr<TunnelSession>> sessions_;
};

} // namespace detail

Result<std::unique_ptr<Server>> Server::create(dojio::RingEngine& ring, ServerOptions options) {
  auto impl = std::make_unique<detail::ServerImpl>(ring, std::move(options));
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
void Server::close() { impl_->close(); }

} // namespace tailpeer
