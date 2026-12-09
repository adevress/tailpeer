#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <memory_resource>
#include <optional>
#include <string>

#include <dojio/ring_engine.hpp>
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
  /// JSON DERP map URL used when the address carries only a RegionID. Empty
  /// uses tailcat's public map.
  std::string derp_map_url{};
  /// Pre-fetched DERP map, used instead of fetching when the address carries
  /// only a RegionID (tests / applications that already hold a map).
  std::optional<DerpMap> derp_map{};
  /// Test hook: never relay tunnel data via DERP; the direct UDP path (hole
  /// punching) is the only data path. Control traffic still uses DERP.
  bool disable_derp_fallback = false;
  /// Test-only: allow a plaintext (no TLS) DERP relay. Disabled by default and
  /// further restricted to loopback endpoints; it can never be enabled from a
  /// `tc...` address or a remote DERP map (H-01).
  bool allow_plaintext_relay = false;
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
  static Result<std::unique_ptr<Client>> create(dojio::RingEngine& ring, ClientOptions options,
                                                std::pmr::memory_resource* resource = default_resource());
  ~Client();
  Client(Client&&) noexcept;
  Client& operator=(Client&&) noexcept;
  Client(const Client&) = delete;
  Client& operator=(const Client&) = delete;

  template <typename Callback> void ping(Callback callback) {
    ping_impl(std::function<void(dojio::RingEngine&, Result<PingResult>)>(std::move(callback)));
  }

  template <typename Callback> void disco_ping(std::chrono::nanoseconds timeout, Callback callback) {
    disco_ping_impl(timeout, std::function<void(dojio::RingEngine&, Result<DiscoPingResult>)>(std::move(callback)));
  }

  template <typename Callback> void dial_tcp_port(std::uint16_t port, Callback callback) {
    dial_tcp_port_impl(port, std::function<void(dojio::RingEngine&, Result<TcpStream>)>(std::move(callback)));
  }

  template <typename Callback> void dial_tcp(IpEndpoint dst, Callback callback) {
    dial_tcp_impl(dst, std::function<void(dojio::RingEngine&, Result<TcpStream>)>(std::move(callback)));
  }

  template <typename Callback> void dial_udp_port(std::uint16_t port, Callback callback) {
    dial_udp_port_impl(port, std::function<void(dojio::RingEngine&, Result<UdpFlow>)>(std::move(callback)));
  }

  template <typename Callback> void dial_udp(IpEndpoint dst, Callback callback) {
    dial_udp_impl(dst, std::function<void(dojio::RingEngine&, Result<UdpFlow>)>(std::move(callback)));
  }

  template <typename Callback> void drain_tcp(std::chrono::nanoseconds timeout, Callback callback) {
    drain_tcp_impl(timeout, std::function<void(dojio::RingEngine&, Result<void>)>(std::move(callback)));
  }

  [[nodiscard]] NodePublic public_key() const noexcept;
  [[nodiscard]] dojio::RingEngine& ring() const noexcept;
  /// True once the Meow handshake with the server completed and tunnel sessions
  /// can be opened. It briefly goes false when the relay reports the server peer
  /// gone; the data-plane session is then kept only when the direct UDP path is
  /// active (only the Meow control handshake is re-run), and recreated with a
  /// fresh session epoch on the relay path.
  [[nodiscard]] bool ready() const noexcept;
  /// Path state of the server's direct UDP path (hole punching status).
  [[nodiscard]] PeerPathState server_path_state() const;
  /// The direct UDP endpoint of the server when the path is DirectActive.
  [[nodiscard]] std::optional<IpEndpoint> server_direct_endpoint() const;
  /// Magicsock counters (direct vs DERP traffic, disco, STUN).
  [[nodiscard]] MagicsockStats magicsock_stats() const;
  void close();

private:
  explicit Client(std::unique_ptr<detail::ClientImpl> impl);

  void ping_impl(std::function<void(dojio::RingEngine&, Result<PingResult>)> callback);
  void disco_ping_impl(std::chrono::nanoseconds timeout,
                       std::function<void(dojio::RingEngine&, Result<DiscoPingResult>)> callback);
  void dial_tcp_port_impl(std::uint16_t port, std::function<void(dojio::RingEngine&, Result<TcpStream>)> callback);
  void dial_tcp_impl(IpEndpoint dst, std::function<void(dojio::RingEngine&, Result<TcpStream>)> callback);
  void dial_udp_port_impl(std::uint16_t port, std::function<void(dojio::RingEngine&, Result<UdpFlow>)> callback);
  void dial_udp_impl(IpEndpoint dst, std::function<void(dojio::RingEngine&, Result<UdpFlow>)> callback);
  void drain_tcp_impl(std::chrono::nanoseconds timeout, std::function<void(dojio::RingEngine&, Result<void>)> callback);

  std::unique_ptr<detail::ClientImpl> impl_;
};

} // namespace tailpeer
