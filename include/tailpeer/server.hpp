#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <dojio/ring_engine.hpp>
#include <tailpeer/addr.hpp>
#include <tailpeer/error.hpp>
#include <tailpeer/filter.hpp>
#include <tailpeer/netstack.hpp>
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
  std::string advertise_host = "127.0.0.1";
  std::uint16_t derp_port = 0; ///< 0 = choose an ephemeral port
  std::chrono::nanoseconds udp_idle_timeout = k_default_udp_idle_timeout;
  std::vector<PortRange> served_tcp_ports{};
  std::vector<PortRange> served_udp_ports{};
};

namespace detail {
class ServerImpl;
}

class Server {
public:
  static Result<std::unique_ptr<Server>> create(dojio::RingEngine& ring, ServerOptions options = {});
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
  void close();

private:
  explicit Server(std::unique_ptr<detail::ServerImpl> impl);

  void start_impl(std::function<void(dojio::RingEngine&, Result<Addr>)> callback);
  void drain_tcp_impl(std::chrono::nanoseconds timeout,
                      std::function<void(dojio::RingEngine&, Result<void>)> callback);

  std::unique_ptr<detail::ServerImpl> impl_;
};

} // namespace tailpeer
