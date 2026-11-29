#pragma once

#include <chrono>
#include <cstdint>

namespace tailpeer {

inline constexpr std::uint16_t k_tunnel_mtu = 1280;
inline constexpr std::uint64_t k_max_udp_payload = 1232;
inline constexpr auto k_tcp_time_wait_timeout = std::chrono::seconds{5};
inline constexpr auto k_proxy_conn_drain_timeout = std::chrono::seconds{5};
inline constexpr auto k_default_udp_idle_timeout = std::chrono::minutes{2};
inline constexpr auto k_fin_ack_linger = std::chrono::milliseconds{50};

/// The userspace netstack is represented by the reliable tunnel transport in
/// this build.  These constants are shared by the tunnel, filter and services.
struct NetstackConfig {
  std::uint16_t mtu = k_tunnel_mtu;
  std::uint64_t max_udp_payload = k_max_udp_payload;
  std::chrono::nanoseconds tcp_time_wait = k_tcp_time_wait_timeout;
  std::chrono::nanoseconds udp_idle_timeout = k_default_udp_idle_timeout;
};

} // namespace tailpeer
