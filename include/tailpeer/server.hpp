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
#include <tailpeer/derp_map.hpp>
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
  /// Explicit DERP region to advertise and use. When set, no DERP map fetch is
  /// performed (tests and custom relay deployments).
  std::optional<DerpRegion> region{};
  /// A pre-fetched DERP map to select the region from, skipping the HTTP fetch.
  /// Useful for tests and for applications that already hold a map.
  std::optional<DerpMap> derp_map{};
  /// Region to use from the DERP map. -1 (the default) performs tailcat's
  /// netcheck: STUN-probe every region and pick the lowest-latency one.
  /// A positive value pins that region.
  std::int64_t region_id = -1;
  /// JSON DERP map URL. Empty uses tailcat's public map
  /// (https://tailcat.dev/derpmap.json).
  std::string derp_map_url{};
  std::chrono::nanoseconds udp_idle_timeout = k_default_udp_idle_timeout;
  PmrVector<PortRange> served_tcp_ports{};
  PmrVector<PortRange> served_udp_ports{};
  /// Test hook: never relay tunnel data via DERP; the direct UDP path (hole
  /// punching) is the only data path. Control traffic still uses DERP.
  bool disable_derp_fallback = false;
  /// Test-only: allow a plaintext (no TLS) DERP relay. Disabled by default and
  /// further restricted to loopback endpoints; it can never be enabled from a
  /// `tc...` address or a remote DERP map (H-01).
  bool allow_plaintext_relay = false;
};

namespace detail {
class ServerImpl;
class StunResponder;
} // namespace detail

/// Handle to a standalone RFC 5389 STUN responder bound on 0.0.0.0:port,
/// running on the ring. It is a diagnostic / local-test helper
/// (`tailpeer tool stun`); tunnel servers use the STUN endpoints of the DERP
/// map region they advertise, not a locally hosted responder.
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
