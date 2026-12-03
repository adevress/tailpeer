#include <tailpeer/server.hpp>

#include <algorithm>
#include <chrono>
#include <functional>
#include <memory>
#include <utility>

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <dojio/operations.hpp>
#include <fmt/format.h>

#include <tailpeer/magicsock.hpp>
#include <tailpeer/meow.hpp>
#include <tailpeer/stun.hpp>

#include "log.hpp"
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

bool is_private_ipv4(std::uint32_t address) noexcept {
  const std::uint32_t first = (address >> 24U) & 0xFFU;
  const std::uint32_t second = (address >> 16U) & 0xFFU;
  if (first == 10U || first == 127U || first == 0U) {
    return true;
  }
  if (first == 172U && second >= 16U && second <= 31U) {
    return true;
  }
  if (first == 192U && second == 168U) {
    return true;
  }
  // 169.254.0.0/16 link-local and 100.64.0.0/10 CGNAT (carrier NAT, overlays).
  if (first == 169U && second == 254U) {
    return true;
  }
  return first == 100U && second >= 64U && second <= 127U;
}

std::string format_ipv4(std::uint32_t address) {
  return fmt::format("{}.{}.{}.{}", (address >> 24U) & 0xFFU, (address >> 16U) & 0xFFU, (address >> 8U) & 0xFFU,
                     address & 0xFFU);
}

/// Picks the address advertised in the tailcat address: the first globally
/// routable IPv4 of this host, falling back to a private one. Returns an empty
/// string when the host has no usable address.
std::string detect_advertise_host() {
  ifaddrs* interfaces = nullptr;
  if (::getifaddrs(&interfaces) != 0) {
    return {};
  }
  std::string global_choice;
  std::string private_choice;
  for (ifaddrs* it = interfaces; it != nullptr; it = it->ifa_next) {
    if (it->ifa_addr == nullptr || it->ifa_addr->sa_family != AF_INET) {
      continue;
    }
    const auto* address = reinterpret_cast<const sockaddr_in*>(it->ifa_addr);
    const std::uint32_t host_address = ntohl(address->sin_addr.s_addr);
    if (host_address == 0U) {
      continue;
    }
    if (is_private_ipv4(host_address)) {
      if (private_choice.empty()) {
        private_choice = format_ipv4(host_address);
      }
      continue;
    }
    if (global_choice.empty()) {
      global_choice = format_ipv4(host_address);
    }
  }
  ::freeifaddrs(interfaces);
  return !global_choice.empty() ? global_choice : private_choice;
}

/// Resolves ServerOptions::derp_bind_host to a host-order IPv4 address;
/// empty (or "0.0.0.0"/"*") means all interfaces.
Result<std::uint32_t> resolve_bind_address(const std::string& host) {
  if (host.empty() || host == "0.0.0.0" || host == "*") {
    return 0U;
  }
  const auto parsed = dojio::Ipv4Endpoint::parse(host, 0);
  if (!parsed) {
    return tl::unexpected(
        make_error(ErrorOpcode::InvalidAddress,
                   fmt::format("DERP bind host '{}' is not an IPv4 address (use 0.0.0.0 for all interfaces)", host)));
  }
  return parsed->address;
}

} // namespace

/// A minimal RFC 5389 STUN responder on one UDP port: answers binding requests
/// with XOR-MAPPED-ADDRESS = the observed source. Runs entirely on the ring.
class StunResponder : public std::enable_shared_from_this<StunResponder> {
public:
  StunResponder(dojio::RingEngine& ring, std::pmr::memory_resource* resource)
      : ring_(ring), resource_(resource), recv_buf_(resource) {}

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
        [self = shared_from_this()](dojio::RingEngine&,
                                    dojio::Result<dojio::RecvFromResult<PmrVector<std::uint8_t>>> result) {
          if (self->closed_) {
            return;
          }
          if (!result) {
            self->recv_buf_ = PmrVector<std::uint8_t>(2048U, self->resource_);
            self->recv_loop();
            return;
          }
          const auto count = static_cast<std::size_t>(result->size);
          const auto packet = std::span<const std::uint8_t>(result->buffer.data(), count);
          if (count >= 20U && read_be16(packet, 0) == k_stun_binding_request &&
              read_be32(packet, 4) == k_stun_magic_cookie) {
            auto response = encode_stun_binding_response(packet, result->peer, self->resource_);
            self->ring_.submit(dojio::send_to(self->fd_, std::move(response), result->peer),
                               [](dojio::RingEngine&, dojio::Result<dojio::SendToResult<PmrVector<std::uint8_t>>>) {});
          }
          self->recv_buf_ = std::move(result->buffer);
          self->recv_buf_.resize(2048U);
          self->recv_loop();
        });
  }

  dojio::RingEngine& ring_;
  std::pmr::memory_resource* resource_;
  dojio::FileDescriptor fd_;
  PmrVector<std::uint8_t> recv_buf_;
  dojio::OperationId recv_op_{};
  std::uint16_t port_ = 0;
  bool closed_ = false;
};

class ServerImpl {
public:
  ServerImpl(dojio::RingEngine& ring, ServerOptions options, std::pmr::memory_resource* resource)
      : ring_(ring), resource_(resource), options_(std::move(options)), listeners_(resource), sessions_(resource),
        conns_(resource) {}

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

    if (options_.advertise_host.empty()) {
      options_.advertise_host = detect_advertise_host();
      if (options_.advertise_host.empty()) {
        options_.advertise_host = "127.0.0.1";
      }
      log(LogLevel::Debug, "server: advertise_host not set, auto-detected {}", options_.advertise_host);
    }
    const auto bind_address = resolve_bind_address(options_.derp_bind_host);
    if (!bind_address) {
      return tl::unexpected(bind_address.error());
    }

    derp_ = std::make_shared<DerpServer>(ring_, key_, psk_, resource_);
    auto started = derp_->start(
        *bind_address, options_.derp_port,
        [this](std::shared_ptr<DerpConnection> connection) { on_derp_connection(std::move(connection)); },
        [](TailpeerError error) { (void)error; });
    if (!started) {
      return tl::unexpected(started.error());
    }
    log(LogLevel::Debug, "server: DERP relay listening on {}:{}",
        options_.derp_bind_host.empty() ? std::string("0.0.0.0") : options_.derp_bind_host, derp_->port());

    // Optional built-in STUN responder (advertised in the tailcat address).
    if (options_.stun_port != 0 || options_.enable_stun) {
      stun_ = std::make_shared<StunResponder>(ring_, resource_);
      auto started_stun = stun_->start(options_.stun_port);
      if (!started_stun) {
        return tl::unexpected(started_stun.error());
      }
      log(LogLevel::Debug, "server: STUN responder listening on 0.0.0.0:{}", stun_->port());
    }

    // Magicsock: the direct UDP path selector. DERP stays the control channel
    // and the fallback relay; data goes direct once hole punching succeeds.
    MagicsockOptions ms_options;
    ms_options.disable_derp_fallback = options_.disable_derp_fallback;
    PmrVector<DerpRegion> regions(resource_);
    if (options_.region) {
      regions.push_back(*options_.region);
    }
    ms_options.stun_servers = stun_servers_from_derp_map(regions);
    // Discover our own reflexive endpoint through our STUN responder: a server
    // behind NAT must advertise its mapped address, not just its private
    // interface addresses. Harmless when hairpin NAT is unavailable (timeout).
    if (stun_) {
      const auto advertised_stun = dojio::Ipv4Endpoint::parse(options_.advertise_host, stun_->port());
      if (advertised_stun) {
        ms_options.stun_servers.push_back(*advertised_stun);
        log(LogLevel::Debug, "server: magicsock STUN server {} (self, for reflexive endpoint discovery)",
            endpoint_to_string(*advertised_stun));
      }
    }
    for (const auto& server : options_.stun_servers) {
      const auto colon = server.rfind(':');
      if (colon == std::string::npos) {
        continue;
      }
      const auto port = static_cast<std::uint16_t>(std::stoul(server.substr(colon + 1)));
      const auto host = server.substr(0, colon);
      const auto v4 = dojio::Ipv4Endpoint::parse(host, port);
      if (v4) {
        ms_options.stun_servers.push_back(*v4);
        continue;
      }
      const auto v6 = dojio::Ipv6Endpoint::parse(host, port);
      if (v6) {
        ms_options.stun_servers.push_back(*v6);
      }
    }
    magicsock_ = Magicsock::create(ring_, key_, ms_options, resource_);
    magicsock_->set_derp_send_handler([this](NodePublic peer, PmrVector<std::uint8_t> payload) {
      const auto it = conns_.find(peer);
      if (it != conns_.end() && it->second) {
        it->second->send_packet(std::move(payload));
      }
    });
    magicsock_->set_packet_handler([this](NodePublic peer, PmrVector<std::uint8_t> payload) {
      const auto it = sessions_.find(peer);
      if (it != sessions_.end()) {
        it->second->handle_payload(std::move(payload));
      }
    });
    magicsock_->start();

    build_addr();
    log(LogLevel::Info, "server: ready, tailcat address {}", addr_.str());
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

  void start(std::function<void(dojio::RingEngine&, Result<Addr>)> callback) { callback(ring_, addr_); }

  Result<Listener> listen_tcp(std::uint16_t port) {
    auto listener = std::make_shared<TunnelListener>(ring_, port, resource_);
    listener->set_close_handler([this, port]() { listeners_.erase(port); });
    listeners_[port] = listener;
    log(LogLevel::Debug, "server: listening on tunnel TCP port {}", port);
    for (auto& [key, session] : sessions_) {
      session->register_listener(port, listener);
    }
    return Listener{listener};
  }

  Result<Listener> listen_udp(std::uint16_t port) {
    auto listener = std::make_shared<TunnelListener>(ring_, port, resource_);
    listener->set_close_handler([this, port]() { listeners_.erase(port); });
    listeners_[port] = listener;
    log(LogLevel::Debug, "server: listening on tunnel UDP port {}", port);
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

  void drain_tcp(std::chrono::nanoseconds timeout, std::function<void(dojio::RingEngine&, Result<void>)> callback) {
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
      ring_.submit(dojio::Timer{std::chrono::milliseconds{10}},
                   [tick](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult>) { (*tick)(); });
    };
    (*tick)();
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
    PmrVector<std::shared_ptr<TunnelSession>> sessions(resource_);
    sessions.reserve(sessions_.size());
    for (auto& [key, session] : sessions_) {
      sessions.push_back(session);
    }
    sessions_.clear();
    for (auto& session : sessions) {
      session->close();
    }
    PmrVector<std::shared_ptr<TunnelListener>> listeners(resource_);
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
    if (stun_) {
      stun_->close();
      stun_.reset();
    }
    if (magicsock_) {
      magicsock_->close();
      magicsock_.reset();
    }
  }

private:
  void build_addr() {
    ConnInfo info;
    info.server_public = key_.public_key();
    info.server_disco_public = key_.disco_public_key();
    info.preshared_key = psk_;
    info.hybrid = options_.hybrid;

    // The STUN responder binds an ephemeral port when enable_stun is set, so
    // advertise the port it actually got.
    const auto stun_port = stun_ ? stun_->port() : options_.stun_port;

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
        if (stun_port != 0) {
          node.stun_port = static_cast<std::int32_t>(stun_port);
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
      if (stun_port != 0) {
        node.stun_port = static_cast<std::int32_t>(stun_port);
      }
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
        log(LogLevel::Warn, "server: rejecting client {} (not allowed)", client_key.to_string());
        conn->close();
        return;
      }
      log(LogLevel::Debug, "server: DERP session established with client {}", client_key.to_string());
      conns_[client_key] = conn;
      auto session =
          std::make_shared<TunnelSession>(ring_, std::make_shared<MagicsockTransport>(magicsock_, client_key),
                                          key_.public_key(), client_key, psk_, resource_);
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
      // DERP payloads: Disco (TS💬) packets go to magicsock (CallMeMaybe etc.);
      // everything else is tunnel data (delivered via the DERP fallback path).
      conn->set_packet_handler([this, session, client_key](std::shared_ptr<DerpConnection>,
                                                           PmrVector<std::uint8_t> payload) {
        if (payload.size() >= 6U && std::equal(std::begin(k_disco_magic), std::end(k_disco_magic), payload.begin())) {
          if (magicsock_) {
            magicsock_->handle_derp_packet(client_key, std::move(payload));
          }
          return;
        }
        session->handle_payload(std::move(payload));
      });
      // The MeowPing carries the client's NodePublic + DiscoPublic: register the
      // peer in magicsock and advertise our endpoints via CallMeMaybe (DERP).
      conn->set_meow_handler([this](std::shared_ptr<DerpConnection>, MeowPing meow) {
        log(LogLevel::Debug, "server: MeowPing from client {} (disco {}), registering for hole punching",
            meow.node_public.to_string(), meow.disco_public.to_string());
        if (magicsock_) {
          magicsock_->add_peer(meow.node_public, meow.disco_public);
          magicsock_->send_call_me_maybe(meow.node_public);
        }
      });
      conn->set_close_handler([this, client_key](std::shared_ptr<DerpConnection>) {
        log(LogLevel::Debug, "server: DERP session with client {} closed", client_key.to_string());
        conns_.erase(client_key);
        if (magicsock_) {
          magicsock_->remove_peer(client_key);
        }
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
  std::pmr::memory_resource* resource_;
  ServerOptions options_;
  NodePrivate key_;
  PresharedKey psk_;
  std::shared_ptr<DerpServer> derp_;
  std::shared_ptr<StunResponder> stun_;
  Addr addr_{};
  bool closed_ = false;
  std::shared_ptr<bool> alive_ = std::make_shared<bool>(true);
  std::function<bool(const NodePublic&)> allow_client_;
  std::function<void(dojio::RingEngine&, std::uint16_t, TcpStream)> on_tcp_;
  std::function<void(dojio::RingEngine&, std::uint16_t, UdpFlow)> on_udp_;
  std::function<void(dojio::RingEngine&, IpEndpoint, TcpStream)> on_tcp_forward_;
  std::function<void(dojio::RingEngine&, IpEndpoint, UdpFlow)> on_udp_forward_;
  PmrMap<std::uint16_t, std::shared_ptr<TunnelListener>> listeners_;
  PmrMap<NodePublic, std::shared_ptr<TunnelSession>> sessions_;
  PmrMap<NodePublic, std::shared_ptr<DerpConnection>> conns_;
  MagicsockPtr magicsock_;
};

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
