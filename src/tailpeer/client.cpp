#include <tailpeer/client.hpp>

#include <algorithm>
#include <chrono>
#include <functional>
#include <memory>
#include <random>
#include <utility>

#include <dojio/dojio_memory.hpp>
#include <dojio/timer.hpp>
#include <fmt/format.h>

#include <tailpeer/magicsock.hpp>
#include <tailpeer/meow.hpp>

#include "derp_fetch.hpp"
#include "derp_node_util.hpp"
#include "host_resolve.hpp"
#include "log.hpp"
#include "region_select.hpp"
#include "relay.hpp"
#include "tunnel.hpp"

namespace tailpeer {

namespace detail {

namespace {

bool is_disco_packet(const PmrVector<std::uint8_t>& payload) noexcept {
  return payload.size() >= 6U && std::equal(std::begin(k_disco_magic), std::end(k_disco_magic), payload.begin());
}

constexpr std::uint16_t k_default_derp_port = 443;
constexpr auto k_setup_timeout = std::chrono::seconds{20};

RelayNode relay_node_for(const DerpNode& node, bool allow_plaintext_relay) {
  RelayNode out;
  out.host = node_transport_host(node);
  out.port = node.derp_port > 0 ? static_cast<std::uint16_t>(node.derp_port) : k_default_derp_port;
  // Tailcat uses HostName as the TLS SNI / certificate server name; CertName
  // is a separate optional certificate pin, not the SNI.
  out.tls_name = node.host_name.empty() ? out.host : node.host_name;
  // Plaintext mode is only reachable through the explicit local option, never
  // through an attacker-controlled address or DERP map (H-01).
  out.insecure_for_tests = allow_plaintext_relay;
  return out;
}

} // namespace

/// State shared (via dojio::SharedValue, per misc/DOJIO_USAGE_GUIDELINE.md
/// rules #1/#2: value captures only, never references or std::shared_ptr) by
/// the drain_tcp polling loop across its dojio::Timer submissions.
struct ClientDrainState {
  ClientImpl* self = nullptr;
  std::chrono::steady_clock::time_point deadline{};
  std::function<void(dojio::RingEngine&, Result<void>)> callback;
  dojio::SharedValue<bool> alive;
};

/// One drain_tcp poll iteration; resubmits itself through a direct lambda.
void drain_tcp_tick(dojio::SharedValue<ClientDrainState> state);

class ClientImpl {
public:
  friend void drain_tcp_tick(dojio::SharedValue<ClientDrainState> state);

  ClientImpl(dojio::RingEngine& ring, ClientOptions options, std::pmr::memory_resource* resource)
      : ring_(ring), resource_(resource), options_(std::move(options)), region_(resource), waiters_(resource) {
    alive_ = dojio::SharedValue<bool>::make(resource, true);
  }

  ~ClientImpl() { close(); }

  Result<void> init() {
    auto parsed = options_.server.parse();
    if (!parsed) {
      return tl::unexpected(parsed.error());
    }
    info_ = *parsed;
    server_key_ = info_.server_public;
    psk_ = info_.preshared_key;
    if (info_.server_disco_public.is_zero()) {
      return tl::unexpected(
          make_error(ErrorOpcode::InvalidAddress,
                     "legacy tailcat address lacks a separate disco key; regenerate it with an updated server"));
    }
    if (options_.key.is_zero()) {
      key_ = NodePrivate::generate();
    } else {
      key_ = options_.key;
    }
    if (options_.derp_map_url.empty()) {
      options_.derp_map_url = std::string(k_default_derp_map_url);
    }
    if (!info_.region.empty()) {
      region_ = copy_region(info_.region.front(), resource_);
      log(LogLevel::Debug, "client: tailcat address parsed, server node key {}, DERP region {} ({})",
          server_key_.to_string(), region_.region_id, region_.region_code);
    } else if (info_.region_id < -1) {
      return tl::unexpected(make_error(ErrorOpcode::InvalidAddress, "tailcat address has an invalid DERP RegionID"));
    }
    return {};
  }

  void ensure_connected(std::function<void(Result<void>)> callback) {
    if (closed_) {
      callback(tl::unexpected(make_error(ErrorOpcode::Closed, "client closed")));
      return;
    }
    if (ready_) {
      callback(Result<void>{});
      return;
    }
    waiters_.push_back(std::move(callback));
    if (connecting_ || reconnect_timer_ != dojio::k_invalid_operation_id) {
      connecting_ = true;
      return;
    }
    connecting_ = true;
    started_once_ = true;
    if (region_.region_id == 0 && region_.nodes.empty()) {
      resolve_region();
    } else {
      setup_region(region_);
    }
  }

  void resolve_region() {
    auto alive = alive_;
    if (options_.derp_map.has_value()) {
      select_region(
          ring_, *options_.derp_map, info_.region_id,
          [this, alive](Result<DerpRegion> region) {
            if (*alive) {
              on_region(std::move(region));
            }
          },
          resource_);
      return;
    }
    DerpMapFetchOptions fetch;
    fetch.url = options_.derp_map_url;
    fetch.for_server = false;
    fetch_derp_map(
        ring_, std::move(fetch),
        [this, alive](Result<DerpMap> map) {
          if (!*alive) {
            return;
          }
          if (!map) {
            fail_connect(std::move(map.error()));
            return;
          }
          select_region(
              ring_, std::move(*map), info_.region_id,
              [this, alive](Result<DerpRegion> region) {
                if (*alive) {
                  on_region(std::move(region));
                }
              },
              resource_);
        },
        resource_);
  }

  void on_region(Result<DerpRegion> region) {
    if (!region) {
      fail_connect(std::move(region.error()));
      return;
    }
    setup_region(*region);
  }

  void setup_region(const DerpRegion& region) {
    region_ = copy_region(region, resource_);
    if (info_.region.empty() && info_.region_id <= 0) {
      // Match tailcat Expand: an auto-selected region is shuffled once, before
      // it is used to build an address or dial a relay.
      shuffle_region_nodes(region_);
    }
    if (magicsock_) {
      connect_relay();
      return;
    }
    auto alive = alive_;
    resolve_stun_servers(
        ring_, region_,
        [this, alive](std::vector<IpEndpoint> stun_servers) {
          if (!*alive || closed_ || magicsock_) {
            return;
          }
          MagicsockOptions ms_options;
          ms_options.disable_derp_fallback = options_.disable_derp_fallback;
          ms_options.stun_servers = std::move(stun_servers);
          start_region(std::move(ms_options));
        },
        resource_);
  }

  void start_region(MagicsockOptions ms_options) {
    if (closed_ || magicsock_) {
      return;
    }
    {
      magicsock_ = Magicsock::create(ring_, key_, ms_options, resource_);
      magicsock_->set_derp_send_handler([this](NodePublic, PmrVector<std::uint8_t> payload) {
        if (relay_) {
          relay_->send_packet(server_key_, std::move(payload));
        }
      });
      magicsock_->set_packet_handler([this](NodePublic, PmrVector<std::uint8_t> payload) {
        if (session_) {
          session_->handle_payload(std::move(payload));
        }
      });
      magicsock_->add_peer(server_key_, info_.server_disco_public);
      magicsock_->start();
    }
    connect_relay();
  }

  void connect_relay() {
    relay_candidates_.clear();
    for (const auto& node : region_.nodes) {
      if (node.stun_only) {
        continue;
      }
      const auto relay = relay_node_for(node, options_.allow_plaintext_relay);
      if (relay.host.empty()) {
        continue;
      }
      relay_candidates_.push_back(relay);
    }
    if (relay_candidates_.empty()) {
      fail_connect(make_error(ErrorOpcode::InvalidAddress, "selected DERP region has no relay node"));
      return;
    }
    relay_candidate_index_ = 0;
    arm_setup_timeout();
    try_next_relay();
  }

  void arm_setup_timeout() {
    cancel_setup_timeout();
    auto alive = alive_;
    setup_timer_ = ring_.submit(
        dojio::Timer{k_setup_timeout}, [this, alive](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult> result) {
          if (!result) {
            return; // cancelled: a newer timer (or the handshake) took over
          }
          if (!*alive || ready_) {
            return;
          }
          fail_connect(make_error(ErrorOpcode::Timeout, "timed out establishing the DERP relay and Meow handshake"));
        });
  }

  void cancel_setup_timeout() {
    if (setup_timer_ != dojio::k_invalid_operation_id) {
      ring_.cancel(setup_timer_);
      setup_timer_ = dojio::k_invalid_operation_id;
    }
  }

  void try_next_relay() {
    if (!*alive_ || ready_) {
      return;
    }
    if (relay_candidate_index_ >= relay_candidates_.size()) {
      fail_connect(make_error(ErrorOpcode::IoFailure,
                              fmt::format("cannot connect to any DERP relay in region {}", region_.region_id)));
      return;
    }
    const RelayNode node = relay_candidates_[relay_candidate_index_++];
    auto relay = std::make_shared<DerpRelayClient>(ring_, key_, node, resource_);
    pending_relay_ = relay;
    auto alive = alive_;
    relay->set_packet_handler([this, alive](const NodePublic& source, PmrVector<std::uint8_t> payload) {
      if (!*alive || closed_) {
        return;
      }
      on_relay_packet(source, std::move(payload));
    });
    relay->set_peer_gone_handler([this, alive](const NodePublic& peer, PeerGoneReason reason) {
      if (!*alive || closed_ || peer != server_key_) {
        return;
      }
      if (reason == PeerGoneReason::NotHere) {
        // Transient: the relay has no forward path to the server *yet* (the
        // server has not logged in, or is reconnecting). Sending to an unknown
        // peer during bootstrap produces this too, so it must not fail setup
        // waiters or restart the Meow handshake.
        log(LogLevel::Debug, "client: relay has no path to the server yet (PeerGone NotHere)");
        return;
      }
      log(LogLevel::Warn, "client: relay reports the server peer gone");
      // The tunnel session is a logical data-plane multiplexer over magicsock; it
      // only depends on the DERP control connection when traffic falls back to
      // the relay. Both ends recreate the session together on the relay path
      // (otherwise the recreated side restarts the AEAD counter/stream-id space
      // while the peer still holds the old one). Only the control plane (Meow)
      // is re-run below.
      drop_session_if_no_direct_path();
      ready_ = false;
      // Stay in the "connecting" state while the re-Meow handshake runs on the
      // still-live relay: new requests must queue behind it instead of kicking
      // off a second relay connection (which would race the recovery).
      connecting_ = true;
      // Update all state before invoking user callbacks: a callback may close
      // (and destroy) the client, so nothing may touch `this` afterwards.
      fail_ping(make_error(ErrorOpcode::ConnectionReset, "server peer left the DERP relay"));
      if (!*alive || closed_) {
        return;
      }
      fail_waiters(make_error(ErrorOpcode::ConnectionReset, "server peer left the DERP relay"));
      if (!*alive || closed_) {
        return;
      }
      if (relay_) {
        arm_setup_timeout();
        arm_meow_retransmit();
      }
    });
    relay->set_close_handler([this, alive](std::shared_ptr<DerpRelayClient> closed) {
      if (!*alive) {
        return;
      }
      if (closed == pending_relay_) {
        pending_relay_.reset();
      }
      if (closed != relay_) {
        return;
      }
      log(LogLevel::Warn, "client: DERP relay connection closed");
      relay_.reset();
      // Mirror the server's `close_non_direct_sessions`: a session whose direct
      // UDP path is still healthy keeps working across a DERP reconnect, so the
      // two ends stay on the same stream-id space. Only sessions that depended
      // on the relay are dropped (both sides drop them at the same time).
      drop_session_if_no_direct_path();
      ready_ = false;
      connecting_ = false;
      cancel_setup_timeout();
      cancel_meow_retransmit();
      if (!closed_) {
        fail_ping(make_error(ErrorOpcode::ConnectionReset, "DERP relay connection closed"));
        if (!*alive || closed_) {
          return;
        }
        fail_waiters(make_error(ErrorOpcode::ConnectionReset, "DERP relay connection closed"));
        if (!*alive || closed_) {
          return;
        }
        schedule_reconnect();
      }
    });
    log(LogLevel::Debug, "client: connecting outbound to DERP relay {}:{} ({})", node.host, node.port, node.tls_name);
    relay->connect(
        [this, relay, alive](std::shared_ptr<DerpRelayClient>) {
          if (!*alive || closed_) {
            relay->close();
            return;
          }
          on_relay_ready(relay);
        },
        [this, relay, alive](TailpeerError error) {
          if (!*alive || closed_) {
            return;
          }
          if (pending_relay_ == relay) {
            pending_relay_.reset();
          }
          log(LogLevel::Warn, "client: DERP relay attempt failed: {}", error.message);
          try_next_relay();
        });
  }

  void ensure_session() {
    if (session_) {
      return;
    }
    auto session = std::make_shared<TunnelSession>(ring_, std::make_shared<MagicsockTransport>(magicsock_, server_key_),
                                                   key_, server_key_, psk_, resource_);
    session->set_handlers(
        [](std::uint16_t, TcpStream stream) { stream.close(); }, [](std::uint16_t, UdpFlow flow) { flow.close(); },
        [](IpEndpoint, TcpStream stream) { stream.close(); }, [](IpEndpoint, UdpFlow flow) { flow.close(); });
    session_ = session;
    // Authenticate proactively over DERP before the first data frame (H-04).
    session->start();
  }

  /// Drops the tunnel session unless a healthy direct UDP path makes the data
  /// plane independent of the DERP relay. Mirrors the server's
  /// `close_non_direct_sessions` so both ends recreate the session together: a
  /// one-sided recreation would desynchronise the AEAD counter and stream-id
  /// spaces and stall the survivor.
  void drop_session_if_no_direct_path() {
    if (!magicsock_ || magicsock_->peer_state(server_key_) != PeerPathState::DirectActive) {
      session_.reset();
    }
  }

  void on_relay_ready(const std::shared_ptr<DerpRelayClient>& relay) {
    if (closed_ || !*alive_) {
      relay->close();
      return;
    }
    pending_relay_.reset();
    relay_ = relay;
    reconnect_attempt_ = 0;
    cancel_reconnect();
    ensure_session();
    log(LogLevel::Debug, "client: DERP relay ready, sending MeowPing to the server");
    send_meow_ping();
    arm_meow_retransmit();
  }

  void send_meow_ping() {
    if (relay_) {
      relay_->send_packet(server_key_, encode_meow_ping(key_.public_key(), key_.disco_public_key(), resource_));
    }
  }

  void arm_meow_retransmit() {
    cancel_meow_retransmit();
    auto alive = alive_;
    meow_timer_ = ring_.submit(dojio::Timer{std::chrono::seconds{1}},
                               [this, alive](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult> result) {
                                 if (!result) {
                                   return; // cancelled: the handshake completed or a new one was armed
                                 }
                                 meow_timer_ = dojio::k_invalid_operation_id;
                                 if (!*alive || closed_ || ready_) {
                                   return;
                                 }
                                 if (relay_) {
                                   send_meow_ping();
                                   arm_meow_retransmit();
                                 }
                               });
  }

  void cancel_meow_retransmit() {
    if (meow_timer_ != dojio::k_invalid_operation_id) {
      ring_.cancel(meow_timer_);
      meow_timer_ = dojio::k_invalid_operation_id;
    }
  }

  void on_relay_packet(const NodePublic& source, PmrVector<std::uint8_t> payload) {
    if (source != server_key_) {
      return;
    }
    if (is_disco_packet(payload)) {
      if (magicsock_) {
        magicsock_->handle_derp_packet(server_key_, std::move(payload));
      }
      return;
    }
    if (is_meowed_packet(payload)) {
      on_meowed();
      return;
    }
    if (session_) {
      session_->handle_payload(std::move(payload));
    }
  }

  void on_meowed() {
    auto alive = alive_;
    cancel_setup_timeout();
    cancel_meow_retransmit();
    reconnect_attempt_ = 0;
    cancel_reconnect();
    if (!ready_) {
      // The data-plane session survives a PeerGone only when the direct UDP path
      // is active; on the relay path it was dropped above and is recreated here
      // with a fresh epoch (the peer resynchronises its replay window).
      ensure_session();
      ready_ = true;
      connecting_ = false;
      log(LogLevel::Debug, "client: Meow handshake complete, advertising local endpoints (CallMeMaybe)");
      if (magicsock_) {
        magicsock_->send_call_me_maybe(server_key_);
      }
      auto waiters = std::move(waiters_);
      waiters_.clear();
      for (auto& waiter : waiters) {
        waiter(Result<void>{});
        if (!*alive) {
          // A waiter may have closed (and destroyed) the client; stop here so
          // the remaining lambdas are not invoked with a dangling `this`.
          return;
        }
      }
    }
    if (!*alive) {
      return;
    }
    if (ping_callback_) {
      cancel_ping_timer();
      auto callback = std::move(ping_callback_);
      ping_callback_ = nullptr;
      const auto latency = std::chrono::steady_clock::now() - ping_start_;
      callback(ring_, PingResult{latency});
    }
  }

  void fail_connect(TailpeerError error) {
    auto alive = alive_;
    connecting_ = false;
    cancel_setup_timeout();
    cancel_meow_retransmit();
    // A connect attempt may still be stuck in DNS/TCP/TLS; close it so a late
    // completion cannot race the reconnect timer.
    if (pending_relay_) {
      auto stale = std::move(pending_relay_);
      stale->close();
    }
    if (relay_) {
      auto stale = std::move(relay_);
      stale->close(); // the close handler ignores it because relay_ is already null
    }
    drop_session_if_no_direct_path();
    auto described = describe_connect_failure(std::move(error));
    log(LogLevel::Debug, "client: tunnel setup failed: {}", described.message);
    fail_ping(make_error(ErrorOpcode::ConnectionReset, "tunnel setup failed"));
    if (!*alive || closed_) {
      return;
    }
    fail_waiters(std::move(described));
    if (!*alive || closed_) {
      return;
    }
    if (started_once_) {
      schedule_reconnect();
    }
  }

  void schedule_reconnect() {
    if (closed_ || reconnect_timer_ != dojio::k_invalid_operation_id) {
      return;
    }
    const std::uint32_t shift = reconnect_attempt_ < 5U ? reconnect_attempt_ : 5U;
    const auto delay = std::chrono::seconds{std::uint32_t{1} << shift};
    reconnect_attempt_ += 1;
    auto alive = alive_;
    reconnect_timer_ = ring_.submit(dojio::Timer{delay},
                                    [this, alive](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult> result) {
                                      if (!result) {
                                        return; // cancelled by a successful connect
                                      }
                                      reconnect_timer_ = dojio::k_invalid_operation_id;
                                      if (*alive && !closed_ && !ready_) {
                                        connecting_ = true;
                                        if (region_.region_id == 0 && region_.nodes.empty()) {
                                          resolve_region();
                                        } else {
                                          connect_relay();
                                        }
                                      }
                                    });
  }

  void cancel_reconnect() {
    if (reconnect_timer_ != dojio::k_invalid_operation_id) {
      ring_.cancel(reconnect_timer_);
      reconnect_timer_ = dojio::k_invalid_operation_id;
    }
  }

  [[nodiscard]] TailpeerError describe_connect_failure(TailpeerError error) const {
    std::string message = fmt::format("cannot reach the DERP relay for region {} ({}): {}", region_.region_id,
                                      region_.region_code, error.message);
    message += ". Check that UDP/TCP egress is allowed, that the DERP map is fresh, and that the relay is reachable";
    return make_error(error.opcode, std::move(message), error.sys_errno);
  }

  void fail_waiters(TailpeerError error) {
    auto alive = alive_;
    auto waiters = std::move(waiters_);
    waiters_.clear();
    for (auto& waiter : waiters) {
      waiter(tl::unexpected(error));
      if (!*alive) {
        // A waiter may have closed (and destroyed) the client; the remaining
        // lambdas would otherwise run against a dangling `this`.
        return;
      }
    }
  }

  using PingCallback = std::function<void(dojio::RingEngine&, Result<PingResult>)>;

  void ping(PingCallback callback) { start_ping(std::chrono::seconds{10}, std::move(callback)); }

  void disco_ping(std::chrono::nanoseconds timeout,
                  std::function<void(dojio::RingEngine&, Result<DiscoPingResult>)> callback) {
    start_ping(timeout, [this, callback = std::move(callback)](dojio::RingEngine& ring, Result<PingResult> result) {
      if (!result) {
        callback(ring, tl::unexpected(result.error()));
        return;
      }
      DiscoPingResult disco;
      disco.latency = result->latency;
      disco.direct_endpoint = server_direct_endpoint();
      disco.derp_region_id = region_.region_id;
      disco.derp_region_code = region_.region_code;
      callback(ring, disco);
    });
  }

  void start_ping(std::chrono::nanoseconds timeout, PingCallback callback) {
    auto alive = alive_;
    ensure_connected([this, alive, timeout, callback = std::move(callback)](Result<void> connected) mutable {
      if (!*alive || closed_) {
        return;
      }
      if (!connected) {
        callback(ring_, tl::unexpected(connected.error()));
        return;
      }
      if (!relay_ || !session_) {
        callback(ring_, tl::unexpected(make_error(ErrorOpcode::Closed, "DERP relay connection closed")));
        return;
      }
      fail_ping(make_error(ErrorOpcode::ConnectionReset, "superseded by a new ping"));
      if (!*alive || closed_) {
        // The superseded callback may have closed (and destroyed) the client.
        return;
      }
      ping_callback_ = std::move(callback);
      ping_start_ = std::chrono::steady_clock::now();
      relay_->send_packet(server_key_, encode_meow_ping(key_.public_key(), key_.disco_public_key(), resource_));
      auto ping_alive = alive_;
      ping_timer_ = ring_.submit(dojio::Timer{timeout},
                                 [this, ping_alive](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult> result) {
                                   if (!result) {
                                     return; // cancelled: the ping was answered or superseded
                                   }
                                   ping_timer_ = dojio::k_invalid_operation_id;
                                   if (!*ping_alive || closed_) {
                                     return;
                                   }
                                   fail_ping(make_error(ErrorOpcode::Timeout, "ping timed out"));
                                 });
    });
  }

  void cancel_ping_timer() {
    if (ping_timer_ != dojio::k_invalid_operation_id) {
      ring_.cancel(ping_timer_);
      ping_timer_ = dojio::k_invalid_operation_id;
    }
  }

  void fail_ping(TailpeerError error) {
    cancel_ping_timer();
    if (ping_callback_) {
      auto callback = std::move(ping_callback_);
      ping_callback_ = nullptr;
      callback(ring_, tl::unexpected(std::move(error)));
    }
  }

  void dial_tcp_port(std::uint16_t port, std::function<void(dojio::RingEngine&, Result<TcpStream>)> callback) {
    auto alive = alive_;
    ensure_connected([this, alive, port, callback = std::move(callback)](Result<void> connected) mutable {
      if (!*alive || closed_) {
        return;
      }
      if (!connected) {
        callback(ring_, tl::unexpected(connected.error()));
        return;
      }
      if (!session_) {
        callback(ring_, tl::unexpected(make_error(ErrorOpcode::ConnectionReset, "tunnel session reset")));
        return;
      }
      log(LogLevel::Debug, "client: requesting tunnel TCP stream to remote port {}", port);
      auto stream = session_->open_tcp(port);
      if (!stream) {
        callback(ring_, tl::unexpected(stream.error()));
        return;
      }
      callback(ring_, std::move(*stream));
    });
  }

  void dial_tcp(IpEndpoint dst, std::function<void(dojio::RingEngine&, Result<TcpStream>)> callback) {
    auto alive = alive_;
    ensure_connected(
        [this, alive, dst = std::move(dst), callback = std::move(callback)](Result<void> connected) mutable {
          if (!*alive || closed_) {
            return;
          }
          if (!connected) {
            callback(ring_, tl::unexpected(connected.error()));
            return;
          }
          if (!session_) {
            callback(ring_, tl::unexpected(make_error(ErrorOpcode::ConnectionReset, "tunnel session reset")));
            return;
          }
          auto stream = session_->open_tcp_forward(dst);
          if (!stream) {
            callback(ring_, tl::unexpected(stream.error()));
            return;
          }
          callback(ring_, std::move(*stream));
        });
  }

  void dial_udp_port(std::uint16_t port, std::function<void(dojio::RingEngine&, Result<UdpFlow>)> callback) {
    auto alive = alive_;
    ensure_connected([this, alive, port, callback = std::move(callback)](Result<void> connected) mutable {
      if (!*alive || closed_) {
        return;
      }
      if (!connected) {
        callback(ring_, tl::unexpected(connected.error()));
        return;
      }
      if (!session_) {
        callback(ring_, tl::unexpected(make_error(ErrorOpcode::ConnectionReset, "tunnel session reset")));
        return;
      }
      auto flow = session_->open_udp(port);
      if (!flow) {
        callback(ring_, tl::unexpected(flow.error()));
        return;
      }
      callback(ring_, std::move(*flow));
    });
  }

  void dial_udp(IpEndpoint dst, std::function<void(dojio::RingEngine&, Result<UdpFlow>)> callback) {
    auto alive = alive_;
    ensure_connected(
        [this, alive, dst = std::move(dst), callback = std::move(callback)](Result<void> connected) mutable {
          if (!*alive || closed_) {
            return;
          }
          if (!connected) {
            callback(ring_, tl::unexpected(connected.error()));
            return;
          }
          if (!session_) {
            callback(ring_, tl::unexpected(make_error(ErrorOpcode::ConnectionReset, "tunnel session reset")));
            return;
          }
          auto flow = session_->open_udp_forward(dst);
          if (!flow) {
            callback(ring_, tl::unexpected(flow.error()));
            return;
          }
          callback(ring_, std::move(*flow));
        });
  }

  void drain_tcp(std::chrono::nanoseconds timeout, std::function<void(dojio::RingEngine&, Result<void>)> callback) {
    if (!session_ || session_->active_streams() == 0) {
      callback(ring_, Result<void>{});
      return;
    }
    auto deadline = std::chrono::steady_clock::now() + timeout;
    auto state = dojio::SharedValue<ClientDrainState>::make(resource_, this, deadline, std::move(callback), alive_);
    drain_tcp_tick(state);
  }

  [[nodiscard]] NodePublic public_key() const noexcept { return key_.public_key(); }
  [[nodiscard]] bool ready() const noexcept { return ready_; }
  [[nodiscard]] dojio::RingEngine& ring() const noexcept { return ring_; }
  [[nodiscard]] PeerPathState server_path_state() const {
    return magicsock_ ? magicsock_->peer_state(server_key_) : PeerPathState::NoPath;
  }
  [[nodiscard]] std::optional<IpEndpoint> server_direct_endpoint() const {
    return magicsock_ ? magicsock_->active_endpoint(server_key_) : std::nullopt;
  }
  [[nodiscard]] MagicsockStats magicsock_stats() const { return magicsock_ ? magicsock_->stats() : MagicsockStats{}; }

  void close() {
    if (closed_) {
      return;
    }
    closed_ = true;
    *alive_ = false;
    cancel_setup_timeout();
    cancel_meow_retransmit();
    cancel_reconnect();
    if (session_) {
      session_->close();
      session_.reset();
    }
    if (relay_) {
      relay_->close();
      relay_.reset();
    }
    if (pending_relay_) {
      pending_relay_->close();
      pending_relay_.reset();
    }
    if (magicsock_) {
      magicsock_->close();
      magicsock_.reset();
    }
    fail_waiters(make_error(ErrorOpcode::Closed, "client closed"));
    fail_ping(make_error(ErrorOpcode::Closed, "client closed"));
  }

private:
  dojio::RingEngine& ring_;
  std::pmr::memory_resource* resource_;
  ClientOptions options_;
  ConnInfo info_;
  NodePrivate key_;
  NodePublic server_key_;
  PresharedKey psk_;
  DerpRegion region_;
  std::vector<RelayNode> relay_candidates_;
  std::size_t relay_candidate_index_ = 0;
  std::shared_ptr<DerpRelayClient> relay_;
  std::shared_ptr<DerpRelayClient> pending_relay_;
  std::shared_ptr<TunnelSession> session_;
  MagicsockPtr magicsock_;
  bool connecting_ = false;
  bool ready_ = false;
  bool started_once_ = false;
  std::uint32_t reconnect_attempt_ = 0;
  dojio::OperationId meow_timer_{};
  dojio::OperationId reconnect_timer_{};
  bool closed_ = false;
  /// Shared "still alive" flag captured by the dojio callbacks. Only ever
  /// read/written on the RingEngine thread (a Client is not thread-safe); held
  /// in a dojio::SharedValue (never a std::shared_ptr) per
  /// misc/DOJIO_USAGE_GUIDELINE.md rule #2, so a callback firing after teardown
  /// can detect destruction without touching `this`.
  dojio::SharedValue<bool> alive_;
  PmrVector<std::function<void(Result<void>)>> waiters_;
  PingCallback ping_callback_;
  std::chrono::steady_clock::time_point ping_start_{};
  dojio::OperationId ping_timer_ = dojio::k_invalid_operation_id;
  dojio::OperationId setup_timer_{};
};

/// One drain_tcp poll iteration. The dojio::Timer completion resubmits through
/// this free function directly (no std::function self-reference), per
/// DOJIO_USAGE_GUIDELINE.md rules #1/#4; the loop state travels in a
/// SharedValue captured by value, per rule #2.
void drain_tcp_tick(dojio::SharedValue<ClientDrainState> state) {
  auto& s = *state;
  if (!*s.alive) {
    return;
  }
  if (!s.self->session_ || s.self->session_->active_streams() == 0) {
    s.callback(s.self->ring_, Result<void>{});
    return;
  }
  if (std::chrono::steady_clock::now() >= s.deadline) {
    s.callback(s.self->ring_, tl::unexpected(make_error(ErrorOpcode::Timeout, "drain_tcp timed out")));
    return;
  }
  s.self->ring_.submit(dojio::Timer{std::chrono::milliseconds{10}},
                       [state](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult> result) {
                         if (!result) {
                           return; // cancelled
                         }
                         drain_tcp_tick(state);
                       });
}

} // namespace detail

Result<std::unique_ptr<Client>> Client::create(dojio::RingEngine& ring, ClientOptions options,
                                               std::pmr::memory_resource* resource) {
  auto impl = std::make_unique<detail::ClientImpl>(ring, std::move(options), resource);
  auto initialized = impl->init();
  if (!initialized) {
    return tl::unexpected(initialized.error());
  }
  return std::unique_ptr<Client>(new Client(std::move(impl)));
}

Client::Client(std::unique_ptr<detail::ClientImpl> impl) : impl_(std::move(impl)) {}
Client::~Client() = default;
Client::Client(Client&&) noexcept = default;
Client& Client::operator=(Client&&) noexcept = default;

void Client::ping_impl(std::function<void(dojio::RingEngine&, Result<PingResult>)> callback) {
  impl_->ping(std::move(callback));
}
void Client::disco_ping_impl(std::chrono::nanoseconds timeout,
                             std::function<void(dojio::RingEngine&, Result<DiscoPingResult>)> callback) {
  impl_->disco_ping(timeout, std::move(callback));
}
void Client::dial_tcp_port_impl(std::uint16_t port,
                                std::function<void(dojio::RingEngine&, Result<TcpStream>)> callback) {
  impl_->dial_tcp_port(port, std::move(callback));
}
void Client::dial_tcp_impl(IpEndpoint dst, std::function<void(dojio::RingEngine&, Result<TcpStream>)> callback) {
  impl_->dial_tcp(std::move(dst), std::move(callback));
}
void Client::dial_udp_port_impl(std::uint16_t port, std::function<void(dojio::RingEngine&, Result<UdpFlow>)> callback) {
  impl_->dial_udp_port(port, std::move(callback));
}
void Client::dial_udp_impl(IpEndpoint dst, std::function<void(dojio::RingEngine&, Result<UdpFlow>)> callback) {
  impl_->dial_udp(std::move(dst), std::move(callback));
}
void Client::drain_tcp_impl(std::chrono::nanoseconds timeout,
                            std::function<void(dojio::RingEngine&, Result<void>)> callback) {
  impl_->drain_tcp(timeout, std::move(callback));
}
NodePublic Client::public_key() const noexcept { return impl_->public_key(); }
bool Client::ready() const noexcept { return impl_->ready(); }
dojio::RingEngine& Client::ring() const noexcept { return impl_->ring(); }
PeerPathState Client::server_path_state() const { return impl_->server_path_state(); }
std::optional<IpEndpoint> Client::server_direct_endpoint() const { return impl_->server_direct_endpoint(); }
MagicsockStats Client::magicsock_stats() const { return impl_->magicsock_stats(); }
void Client::close() { impl_->close(); }

} // namespace tailpeer
