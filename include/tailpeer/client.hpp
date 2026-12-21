#pragma once

/// Direct-style tailpeer client. All operations are ordinary functions called
/// inside a dojio::effio fiber; background fibers are forked into the
/// dojio::effio::Switch passed to connect() and stopped by close() or by
/// cancelling that Switch.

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

struct ClientOptions {
  Addr server;
  NodePrivate key{};
  std::string derp_map_url{};
  /// PEM CA bundle used to verify the DERP map server and the DERP relay.
  /// Empty (the default) probes the well-known system locations; $SSL_CERT_FILE
  /// and $SSL_CERT_DIR still take precedence over the probe.
  std::string ca_file{};
  std::optional<DerpMap> derp_map{};
  bool disable_derp_fallback = false;
  /// UNSAFE: allows plaintext `insecure_for_tests` relay nodes on non-loopback hosts.
  bool allow_insecure_for_tests = false;
  /// Test hook: userspace NAT gateway for UDP traffic (see MagicsockOptions).
  std::optional<IpEndpoint> udp_nat_gateway{};
};

struct PingResult {
  std::chrono::nanoseconds latency{};
};

struct DiscoPingResult {
  std::chrono::nanoseconds latency{};
  std::optional<IpEndpoint> direct_endpoint{};
  std::int64_t derp_region_id = 0;
  std::string derp_region_code{};
};

namespace detail {
class ClientImpl;
}

class Client {
public:
  /// Parses the address, resolves/fetches the DERP map and region, discovers
  /// STUN servers, connects to the relay and completes the Meow handshake.
  /// On success the client's lifecycle fibers are forked into sw.
  [[nodiscard]] static Result<Client> connect(dojio::effio::Switch& sw, ClientOptions options = {},
                                              std::pmr::memory_resource* resource = default_resource());

  ~Client();
  Client(Client&&) noexcept;
  Client& operator=(Client&&) noexcept;
  Client(const Client&) = delete;
  Client& operator=(const Client&) = delete;

  /// Measures a Meow round-trip to the server. Suspends the calling fiber.
  [[nodiscard]] Result<PingResult> ping(std::chrono::nanoseconds timeout = std::chrono::seconds{10});

  /// Like ping(), also reporting the selected DERP region and direct endpoint.
  [[nodiscard]] Result<DiscoPingResult> disco_ping(std::chrono::nanoseconds timeout = std::chrono::seconds{10});

  /// Opens a TCP stream to the server's tunnel port. Suspends until the
  /// session is ready and the OpenTcp frame is queued.
  [[nodiscard]] Result<TcpStream> dial_tcp_port(std::uint16_t port,
                                                std::chrono::nanoseconds timeout = std::chrono::seconds{10});
  [[nodiscard]] Result<TcpStream> dial_tcp(IpEndpoint dst, std::chrono::nanoseconds timeout = std::chrono::seconds{10});
  [[nodiscard]] Result<UdpFlow> dial_udp_port(std::uint16_t port);
  [[nodiscard]] Result<UdpFlow> dial_udp(IpEndpoint dst);

  /// Waits until all tunnel streams opened by this client are closed (or the
  /// timeout expires).
  [[nodiscard]] Result<void> drain_tcp(std::chrono::nanoseconds timeout);

  [[nodiscard]] NodePublic public_key() const noexcept;
  [[nodiscard]] bool ready() const noexcept;
  [[nodiscard]] PeerPathState server_path_state() const;
  [[nodiscard]] std::optional<IpEndpoint> server_direct_endpoint() const;
  [[nodiscard]] MagicsockStats magicsock_stats() const;

  /// Stops the background fibers and closes all streams.
  void close();

private:
  explicit Client(dojio::SharedValue<detail::ClientImpl> impl);
  dojio::SharedValue<detail::ClientImpl> impl_;
};

} // namespace tailpeer
