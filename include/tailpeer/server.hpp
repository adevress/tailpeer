#pragma once

/// Direct-style tailpeer server. All operations are ordinary functions called
/// inside a dojio::effio fiber; background fibers are forked into the Switch
/// passed to start() and stopped by close() or by cancelling that Switch.

#include <chrono>
#include <cstdint>
#include <memory_resource>
#include <optional>
#include <string>

#include <dojio/dojio_memory.hpp>
#include <dojio/fiber.hpp>

#include <tailpeer/addr.hpp>
#include <tailpeer/derp_map.hpp>
#include <tailpeer/error.hpp>
#include <tailpeer/magicsock.hpp>
#include <tailpeer/pmr.hpp>
#include <tailpeer/stream.hpp>

namespace tailpeer {

struct ServerOptions {
  NodePrivate key{};
  PresharedKey preshared_key{};
  bool hybrid = false;
  std::optional<DerpRegion> region{};
  std::optional<DerpMap> derp_map{};
  std::int64_t region_id = -1;
  std::string derp_map_url{};
  /// PEM CA bundle used to verify the DERP map server and the DERP relay.
  /// Empty (the default) probes the well-known system locations; $SSL_CERT_FILE
  /// and $SSL_CERT_DIR still take precedence over the probe.
  std::string ca_file{};
  bool disable_derp_fallback = false;
  /// Test hook: userspace NAT gateway for UDP traffic (see MagicsockOptions).
  std::optional<IpEndpoint> udp_nat_gateway{};
};

namespace detail {
class ServerImpl;
class StunResponder;
} // namespace detail

class StunServer {
public:
  /// Binds a UDP STUN responder on 0.0.0.0:port and forks its receive loop
  /// into sw.
  [[nodiscard]] static Result<StunServer> start(dojio::effio::Switch& sw, std::uint16_t port = 0,
                                                std::pmr::memory_resource* resource = default_resource());
  ~StunServer();
  StunServer(StunServer&&) noexcept;
  StunServer& operator=(StunServer&&) noexcept;
  StunServer(const StunServer&) = delete;
  StunServer& operator=(const StunServer&) = delete;

  void close();
  [[nodiscard]] std::uint16_t port() const noexcept;

private:
  explicit StunServer(dojio::SharedValue<detail::StunResponder> impl);
  dojio::SharedValue<detail::StunResponder> impl_;
};

class Server {
public:
  /// Resolves the DERP region, connects to the relay, announces the relay
  /// session and forks the server lifecycle fibers into sw. The advertised
  /// tc address is available through tailcat_addr() once start() returns.
  [[nodiscard]] static Result<Server> start(dojio::effio::Switch& sw, ServerOptions options = {},
                                            std::pmr::memory_resource* resource = default_resource());

  ~Server();
  Server(Server&&) noexcept;
  Server& operator=(Server&&) noexcept;
  Server(const Server&) = delete;
  Server& operator=(const Server&) = delete;

  /// Restricts accepted clients to the listed node keys. Calling with an empty
  /// set (or allow_all_clients()) accepts every client.
  void allow_client(const NodePublic& key, bool allowed = true);
  void allow_all_clients();

  /// Registers a userspace TCP / UDP listener on a tunnel port.
  [[nodiscard]] Result<Listener> listen_tcp(std::uint16_t port);
  [[nodiscard]] Result<Listener> listen_udp(std::uint16_t port);
  bool disconnect_client(const NodePublic& client_key);

  /// Waits until all active tunnel streams are closed (or the timeout expires).
  [[nodiscard]] Result<void> drain_tcp(std::chrono::nanoseconds timeout);

  [[nodiscard]] Addr tailcat_addr() const;
  [[nodiscard]] dojio::Ipv6Endpoint local_ula_addr() const noexcept;
  [[nodiscard]] NodePublic public_key() const noexcept;
  [[nodiscard]] PeerPathState peer_path_state(const NodePublic& client_key) const;
  [[nodiscard]] MagicsockStats magicsock_stats() const;

  /// Stops the background fibers, closes listeners and all sessions.
  void close();

private:
  explicit Server(dojio::SharedValue<detail::ServerImpl> impl);
  dojio::SharedValue<detail::ServerImpl> impl_;
};

} // namespace tailpeer
