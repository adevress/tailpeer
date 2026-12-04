#pragma once

#include <cstdint>
#include <memory>
#include <vector>

#include <dojio/ring_engine.hpp>

#include <tailpeer/addr.hpp>
#include <tailpeer/server.hpp>

#include "../tailpeer/tunnel.hpp"

namespace tailpeer::test_support {

/// An explicit, loopback-only DERP relay fixture for hermetic tests.
///
/// Production servers never create a DERP relay: they connect outbound to the
/// public relay advertised by the DERP map. Tests still need a relay they
/// control, so they start this one and inject its region through
/// ServerOptions::region / ClientOptions (the address embeds it).
class TestRelay {
public:
  static std::shared_ptr<TestRelay> create(dojio::RingEngine& ring, bool with_stun = false) {
    auto relay = std::shared_ptr<TestRelay>(new TestRelay());
    relay->key_ = NodePrivate::generate();
    relay->psk_ = PresharedKey::generate();
    relay->server_ = std::make_shared<detail::DerpServer>(ring, relay->key_, relay->psk_);
    std::weak_ptr<TestRelay> weak = relay;
    auto started = relay->server_->start(0x7F000001U, 0,
                                         [weak](std::shared_ptr<detail::DerpConnection> connection) {
                                           if (auto self = weak.lock()) {
                                             self->connections_.push_back(std::move(connection));
                                           }
                                         },
                                         {});
    if (!started) {
      return nullptr;
    }
    relay->region_.region_id = 1;
    relay->region_.region_code = "test";
    relay->region_.region_name = "Test";
    DerpNode node;
    node.name = "test";
    node.region_id = 1;
    node.host_name = "127.0.0.1";
    node.ipv4 = "127.0.0.1";
    node.derp_port = static_cast<std::int32_t>(relay->server_->port());
    node.insecure_for_tests = true;
    if (with_stun) {
      auto stun = StunServer::create(ring, 0);
      if (!stun) {
        return nullptr;
      }
      relay->stun_ = std::move(*stun);
      node.stun_port = static_cast<std::int32_t>(relay->stun_->port());
    } else {
      // -1 means "no STUN here"; 0 would default to 3478 and make fixtures
      // spray STUN probes at a nonexistent local server every interval.
      node.stun_port = -1;
    }
    relay->region_.nodes.push_back(node);
    return relay;
  }

  ~TestRelay() {
    if (stun_) {
      stun_->close();
    }
    if (server_) {
      server_->close();
    }
  }

  [[nodiscard]] const DerpRegion& region() const noexcept { return region_; }
  [[nodiscard]] std::uint16_t derp_port() const noexcept { return server_ ? server_->port() : 0; }
  [[nodiscard]] std::uint16_t stun_port() const noexcept { return stun_ ? stun_->port() : 0; }

  /// Relay-side connections accepted so far (tests use these to inject relay
  /// frames such as PeerGone).
  [[nodiscard]] const std::vector<std::shared_ptr<detail::DerpConnection>>& connections() const noexcept {
    return connections_;
  }

  /// Tells every connected client that `peer` (a node key, not the DERP key)
  /// left the relay, exactly as a real DERP relay does on client disconnect.
  void send_peer_gone(const NodePublic& peer, std::uint8_t reason = 0U) {
    for (const auto& connection : connections_) {
      if (connection && connection->ready()) {
        connection->send_peer_gone(peer, reason);
      }
    }
  }

private:
  TestRelay() = default;

  NodePrivate key_{};
  PresharedKey psk_{};
  std::shared_ptr<detail::DerpServer> server_;
  std::unique_ptr<StunServer> stun_;
  std::vector<std::shared_ptr<detail::DerpConnection>> connections_;
  DerpRegion region_{};
};

} // namespace tailpeer::test_support
