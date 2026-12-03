#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <memory_resource>
#include <optional>
#include <string>
#include <vector>

#include <dojio/ring_engine.hpp>
#include <tailpeer/addr.hpp>
#include <tailpeer/error.hpp>
#include <tailpeer/filter.hpp>
#include <tailpeer/magicsock.hpp>
#include <tailpeer/netstack.hpp>
#include <tailpeer/pmr.hpp>
#include <tailpeer/stream.hpp>

namespace tailpeer {

struct ServerOptions {
  NodePrivate key{};
  PresharedKey preshared_key{};
  bool disable_preshared_key = false;
  bool hybrid = false;
  std::optional<DerpRegion> region{};
  std::int64_t region_id = 0;
  std::string derp_map_url{};
  /// Host advertised in the tailcat address for the DERP relay (and STUN).
  /// Empty (default) auto-detects a non-loopback IPv4 address of this host so
  /// that remote peers can bootstrap the tunnel; "127.0.0.1" keeps the server
  /// local-only (tests, loopback demos).
  std::string advertise_host{};
  /// Local address the DERP relay TCP listener binds to. Empty (default) binds
  /// all interfaces (0.0.0.0) so that remote peers can reach the relay;
  /// "127.0.0.1" restricts it to this host.
  std::string derp_bind_host{};
  std::uint16_t derp_port = 0; ///< 0 = choose an ephemeral port
  /// When non-zero, also serve STUN (RFC 5389 binding) on this UDP port and
  /// advertise it in the tailcat address, so NAT'd clients can discover their
  /// reflexive endpoint (like tailcat's derper). 0 = disabled.
  std::uint16_t stun_port = 0;
  /// When true, serve STUN on an ephemeral UDP port (unless stun_port is set)
  /// and advertise that port in the tailcat address. Needed for hole punching
  /// through NAT: peers learn their externally mapped endpoint from it.
  bool enable_stun = false;
  /// Extra STUN servers ("host:port") this server's own magicsock should query
  /// to learn its reflexive address (e.g. an outside STUN responder).
  std::vector<std::string> stun_servers{};
  std::chrono::nanoseconds udp_idle_timeout = k_default_udp_idle_timeout;
  PmrVector<PortRange> served_tcp_ports{};
  PmrVector<PortRange> served_udp_ports{};
  /// Test hook: never relay tunnel data via DERP; the direct UDP path (hole
  /// punching) is the only data path. Control traffic still uses DERP.
  bool disable_derp_fallback = false;
};

namespace detail {
class ServerImpl;
class StunResponder;
} // namespace detail

/// Handle to a standalone RFC 5389 STUN responder bound on 0.0.0.0:port,
/// running on the ring (used by `tailpeer tool stun` and by Server when
/// ServerOptions::stun_port is set).
class StunServer {
public:
  static Result<std::unique_ptr<StunServer>> create(dojio::RingEngine& ring, std::uint16_t port,
                                                    std::pmr::memory_resource* resource = default_resource());
  ~StunServer();
  StunServer(StunServer&&) noexcept;
  StunServer& operator=(StunServer&&) noexcept;
  StunServer(const StunServer&) = delete;
  StunServer& operator=(const StunServer&) = delete;

  void close();
  [[nodiscard]] std::uint16_t port() const noexcept;

private:
  explicit StunServer(std::shared_ptr<detail::StunResponder> impl);
  std::shared_ptr<detail::StunResponder> impl_;
};

class Server {
public:
  static Result<std::unique_ptr<Server>> create(dojio::RingEngine& ring, ServerOptions options = {},
                                                std::pmr::memory_resource* resource = default_resource());
  ~Server();
  Server(Server&&) noexcept;
  Server& operator=(Server&&) noexcept;
  Server(const Server&) = delete;
  Server& operator=(const Server&) = delete;

  void set_allow_client(std::function<bool(const NodePublic&)> allow_fn);
  void set_on_tcp(std::function<void(dojio::RingEngine&, std::uint16_t, TcpStream)> handler);
  void set_on_udp(std::function<void(dojio::RingEngine&, std::uint16_t, UdpFlow)> handler);
  void set_on_tcp_forward(std::function<void(dojio::RingEngine&, IpEndpoint, TcpStream)> handler);
  void set_on_udp_forward(std::function<void(dojio::RingEngine&, IpEndpoint, UdpFlow)> handler);

  template <typename Callback> void start(Callback callback) {
    start_impl(std::function<void(dojio::RingEngine&, Result<Addr>)>(std::move(callback)));
  }

  Result<Listener> listen_tcp(std::uint16_t port);
  Result<Listener> listen_udp(std::uint16_t port);
  bool disconnect_client(const NodePublic& client_key);

  template <typename Callback> void drain_tcp(std::chrono::nanoseconds timeout, Callback callback) {
    drain_tcp_impl(timeout, std::function<void(dojio::RingEngine&, Result<void>)>(std::move(callback)));
  }

  [[nodiscard]] Addr tailcat_addr() const;
  [[nodiscard]] dojio::Ipv6Endpoint local_ula_addr() const noexcept;
  [[nodiscard]] NodePublic public_key() const noexcept;
  [[nodiscard]] dojio::RingEngine& ring() const noexcept;
  /// Path state of a client's direct UDP path (hole punching status).
  [[nodiscard]] PeerPathState peer_path_state(const NodePublic& client_key) const;
  /// Magicsock counters (direct vs DERP traffic, disco, STUN).
  [[nodiscard]] MagicsockStats magicsock_stats() const;
  void close();

private:
  explicit Server(std::unique_ptr<detail::ServerImpl> impl);

  void start_impl(std::function<void(dojio::RingEngine&, Result<Addr>)> callback);
  void drain_tcp_impl(std::chrono::nanoseconds timeout, std::function<void(dojio::RingEngine&, Result<void>)> callback);

  std::unique_ptr<detail::ServerImpl> impl_;
};

} // namespace tailpeer
