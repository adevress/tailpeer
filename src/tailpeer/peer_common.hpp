#pragma once

/// Helpers shared by the Client and Server implementations: DERP relay node
/// conversion/connection and the magicsock-backed tunnel PacketTransport.

#include <cstdint>
#include <memory_resource>
#include <string_view>

#include <dojio/fiber.hpp>

#include <tailpeer/addr.hpp>
#include <tailpeer/derp_map.hpp>
#include <tailpeer/error.hpp>
#include <tailpeer/key.hpp>
#include <tailpeer/magicsock.hpp>
#include <tailpeer/pmr.hpp>

#include "relay.hpp"
#include "tunnel.hpp"

namespace tailpeer::detail {

inline constexpr std::uint16_t k_default_derp_port = 443;

[[nodiscard]] bool is_disco_payload(const PmrVector<std::uint8_t>& payload) noexcept;

[[nodiscard]] RelayNode relay_node_for(const DerpNode& node);

/// PacketTransport adapter wiring a TunnelSession to Magicsock for one peer.
/// Non-owning: the owning Client/Server guarantees Magicsock outlives every
/// MagicsockTransport and TunnelSession.
class MagicsockTransport final : public PacketTransport {
public:
  MagicsockTransport(Magicsock& magicsock, NodePublic peer) noexcept : magicsock_(&magicsock), peer_(peer) {}

  [[nodiscard]] Result<void> send_packet(PmrVector<std::uint8_t> payload) override {
    if (magicsock_ != nullptr) {
      magicsock_->send_packet(peer_, std::move(payload));
    }
    return {};
  }

  void detach() noexcept { magicsock_ = nullptr; }

private:
  Magicsock* magicsock_ = nullptr;
  NodePublic peer_;
};

/// Connects to the first reachable relay node of a region, performing the full
/// DNS/TCP/TLS/HTTP-upgrade/DERP handshake and forking the relay loops into sw.
/// ca_file is the PEM CA bundle used to verify the relay; empty probes the
/// well-known system locations (see locate_ca_bundle()).
[[nodiscard]] Result<DerpRelayClient> connect_relay(const DerpRegion& region, const NodePrivate& key,
                                                    std::string_view role, std::string_view ca_file,
                                                    std::pmr::memory_resource* resource, dojio::effio::Switch& sw);

} // namespace tailpeer::detail
