#pragma once

#include <cstdint>

namespace tailpeer {

/// Tunnel MTU and the largest UDP datagram carried over the direct path.
inline constexpr std::uint16_t k_tunnel_mtu = 1280;
inline constexpr std::uint64_t k_max_udp_payload = 1232;

} // namespace tailpeer
