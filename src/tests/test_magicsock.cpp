#include <doctest/doctest.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <dojio/dojio_memory.hpp>
#include <dojio/operations.hpp>
#include <dojio/ring_engine.hpp>
#include <dojio/timer.hpp>

#include <tailpeer/client.hpp>
#include <tailpeer/disco.hpp>
#include <tailpeer/magicsock.hpp>
#include <tailpeer/server.hpp>
#include <tailpeer/stun.hpp>

#include "test_relay_fixture.hpp"

using namespace tailpeer;

namespace {

constexpr auto k_poll_interval = std::chrono::milliseconds{20};

MagicsockOptions test_options() {
  MagicsockOptions options;
  options.heartbeat_interval = std::chrono::milliseconds{100};
  options.heartbeat_timeout = std::chrono::milliseconds{300};
  options.probe_interval = std::chrono::milliseconds{25};
  options.probe_timeout = std::chrono::milliseconds{500};
  options.probe_rounds = 40;
  options.stun_interval = std::chrono::milliseconds{50};
  options.stun_timeout = std::chrono::milliseconds{500};
  return options;
}

struct Run {
  bool done = false;
  bool failed = false;
  std::string fail_reason;
  dojio::RingEngine* ring = nullptr;
  dojio::OperationId budget_timer{};

  void finish(dojio::RingEngine& r) {
    done = true;
    if (budget_timer != dojio::k_invalid_operation_id) {
      r.cancel(budget_timer);
      budget_timer = dojio::k_invalid_operation_id;
    }
    r.request_stop();
  }
  void fail(dojio::RingEngine& r, std::string reason) {
    failed = true;
    fail_reason = std::move(reason);
    finish(r);
  }
};

/// Repeatedly polls `cond` on the ring until it holds or the deadline passes,
/// then calls `next` (or fails the run).
template <typename Cond, typename Next>
void wait_until(Run& run, Cond cond, Next next, std::chrono::steady_clock::time_point deadline) {
  if (run.done) {
    return;
  }
  if (cond()) {
    next();
    return;
  }
  if (std::chrono::steady_clock::now() >= deadline) {
    run.fail(*run.ring, "wait_until timed out");
    return;
  }
  // Value captures only (pointer to the run + moved functors), per
  // DOJIO_USAGE_GUIDELINE.md rules #1/#4: no reference captures, no
  // std::function type erasure in the dojio callback.
  run.ring->submit(dojio::Timer{k_poll_interval},
                   [run = &run, cond = std::move(cond), next = std::move(next),
                    deadline](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult>) mutable {
                     wait_until(*run, std::move(cond), std::move(next), deadline);
                   });
}

/// Pumps the ring until no operation is pending (or the cap elapses). Only call
/// this after every long-lived object was closed: permanent recv loops otherwise
/// never complete and WaitOnce would block.
void drain_engine(dojio::RingEngine& engine, std::chrono::milliseconds cap = std::chrono::milliseconds{1500}) {
  const auto deadline = std::chrono::steady_clock::now() + cap;
  while (engine.count_operations(dojio::RingEngine::OperationState::Pending) > 0U &&
         std::chrono::steady_clock::now() < deadline) {
    engine.process(dojio::RingEngine::ProcessMode::WaitOnce);
  }
  while (engine.process(dojio::RingEngine::ProcessMode::NonBlocking) > 0U) {
  }
}

void run_engine(dojio::RingEngine& engine, Run& run, std::chrono::seconds budget = std::chrono::seconds{15}) {
  run.budget_timer =
      engine.submit(dojio::Timer{budget}, [run = &run](dojio::RingEngine& r, dojio::Result<dojio::TimeoutResult>) {
        if (!run->done) {
          run->fail(r, "test budget exhausted");
        }
      });
  const auto deadline = std::chrono::steady_clock::now() + budget + std::chrono::seconds{2};
  while (!run.done && std::chrono::steady_clock::now() < deadline) {
    engine.process(dojio::RingEngine::ProcessMode::WaitOnce);
  }
  // Drain already-ready completions (cancelled ops, fired timers) without
  // blocking: the permanent recv_from loops never complete on their own.
  while (engine.process(dojio::RingEngine::ProcessMode::NonBlocking) > 0U) {
  }
}

bool is_disco_packet(const PmrVector<std::uint8_t>& payload) {
  return payload.size() >= 6U && std::equal(std::begin(k_disco_magic), std::end(k_disco_magic), payload.begin());
}

/// Wires two magicsock instances together through an in-memory "DERP" control
/// channel: derp_send of one is handle_derp_packet of the other, with the key
/// rewritten to the sender (as the DERP RecvPacket frame's src key does).
void cross_wire(const MagicsockPtr& a, NodePublic pub_a, const MagicsockPtr& b, NodePublic pub_b) {
  a->set_derp_send_handler(
      [b, pub_a](NodePublic, PmrVector<std::uint8_t> payload) { b->handle_derp_packet(pub_a, std::move(payload)); });
  b->set_derp_send_handler(
      [a, pub_b](NodePublic, PmrVector<std::uint8_t> payload) { a->handle_derp_packet(pub_b, std::move(payload)); });
}

} // namespace

TEST_CASE("disco into-variants are byte-compatible with the returning encoders") {
  const auto a = NodePrivate::generate();
  const auto b = NodePrivate::generate();
  const DiscoPrivate a_disco = disco_private_for_node(a);
  const DiscoPublic b_disco = b.disco_public_key();
  DiscoTxId tx{};
  for (std::size_t i = 0; i < tx.size(); i += 1U) {
    tx[i] = static_cast<std::uint8_t>(0xA0U + i);
  }

  const auto ping = encode_disco_ping(a_disco, b_disco, a.public_key(), tx);
  PmrVector<std::uint8_t> ping_into(default_resource());
  REQUIRE(encode_disco_ping_into(ping_into, a_disco, b_disco, a.public_key(), tx).has_value());
  // same length, same header, and both decode to the same plaintext
  REQUIRE(ping.has_value());
  CHECK(ping_into.size() == ping->size());
  CHECK(std::memcmp(ping_into.data(), ping->data(), 38U) == 0); // magic + sender key
  const auto env1 = decode_disco_envelope(disco_private_for_node(b), a.disco_public_key(), ping_into);
  const auto env2 = decode_disco_envelope(disco_private_for_node(b), a.disco_public_key(), *ping);
  REQUIRE(env1.has_value());
  REQUIRE(env2.has_value());
  CHECK(env1->plaintext == env2->plaintext);
  const auto p1 = decode_disco_ping(env1->plaintext);
  REQUIRE(p1.has_value());
  CHECK(p1->tx_id == tx);
  CHECK(p1->sender == a.public_key());

  const auto pong = encode_disco_pong(a_disco, b_disco, tx, dojio::Ipv6Endpoint::loopback(1234));
  PmrVector<std::uint8_t> pong_into(default_resource());
  REQUIRE(encode_disco_pong_into(pong_into, a_disco, b_disco, tx, dojio::Ipv6Endpoint::loopback(1234)).has_value());
  REQUIRE(pong.has_value());
  CHECK(pong_into.size() == pong->size());
  const auto env3 = decode_disco_envelope(disco_private_for_node(b), a.disco_public_key(), pong_into);
  REQUIRE(env3.has_value());
  const auto po1 = decode_disco_pong(env3->plaintext);
  REQUIRE(po1.has_value());
  CHECK(po1->tx_id == tx);
  CHECK(po1->source.port == 1234);

  const std::vector<dojio::Ipv6Endpoint> endpoints = {dojio::Ipv6Endpoint::loopback(1),
                                                      to_v6(dojio::Ipv4Endpoint::loopback(2))};
  const auto cmm = encode_disco_call_me_maybe(a_disco, b_disco, endpoints);
  PmrVector<std::uint8_t> cmm_into(default_resource());
  REQUIRE(encode_disco_call_me_maybe_into(cmm_into, a_disco, b_disco, endpoints).has_value());
  REQUIRE(cmm.has_value());
  CHECK(cmm_into.size() == cmm->size());
  const auto env4 = decode_disco_envelope(disco_private_for_node(b), a.disco_public_key(), cmm_into);
  REQUIRE(env4.has_value());
  const auto c1 = decode_disco_call_me_maybe(env4->plaintext);
  REQUIRE(c1.has_value());
  CHECK(c1->endpoints.size() == 2U);
  CHECK(c1->endpoints[0].port == 1U);
  CHECK(is_v4_mapped(c1->endpoints[1]));
}

TEST_CASE("two magicsock instances hole-punch over real UDP and data flows direct") {
  auto engine_result = dojio::RingEngine::create();
  REQUIRE(engine_result.has_value());
  auto engine = std::move(*engine_result);

  Run run;
  run.ring = engine.get();
  const auto key_a = NodePrivate::generate();
  const auto key_b = NodePrivate::generate();
  const NodePublic pub_a = key_a.public_key();
  const NodePublic pub_b = key_b.public_key();

  auto ms_a = Magicsock::create(*engine, key_a, test_options());
  auto ms_b = Magicsock::create(*engine, key_b, test_options());
  REQUIRE(ms_a);
  REQUIRE(ms_b);

  std::string received_by_b;
  ms_b->set_packet_handler([&received_by_b](NodePublic, PmrVector<std::uint8_t> payload) {
    received_by_b.assign(reinterpret_cast<const char*>(payload.data()), payload.size());
  });
  cross_wire(ms_a, pub_a, ms_b, pub_b);

  ms_a->add_peer(pub_b, key_b.disco_public_key());
  ms_b->add_peer(pub_a, key_a.disco_public_key());
  ms_a->start();
  ms_b->start();

  REQUIRE(ms_a->udp4_port().has_value());
  REQUIRE(ms_b->udp4_port().has_value());
  // endpoints include the loopback address with the bound UDP port
  bool has_loopback = false;
  for (const auto& ep : ms_a->endpoints()) {
    if (is_v4_mapped(ep) && to_ip_endpoint(ep) == IpEndpoint{dojio::Ipv4Endpoint::loopback(*ms_a->udp4_port())}) {
      has_loopback = true;
    }
  }
  CHECK(has_loopback);

  // A advertises its endpoints to B over the "DERP" control channel; B probes
  // them with Disco Pings over direct UDP and promotes on the Pong.
  ms_a->send_call_me_maybe(pub_b);
  ms_b->send_call_me_maybe(pub_a);

  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{5};
  wait_until(
      run,
      [&] {
        return ms_a->peer_state(pub_b) == PeerPathState::DirectActive &&
               ms_b->peer_state(pub_a) == PeerPathState::DirectActive;
      },
      [&] {
        // Pong promotion: the active endpoint must be one of the peer's
        // advertised endpoints (the observed source of the pong).
        const auto active_b = ms_b->active_endpoint(pub_a);
        REQUIRE(active_b.has_value());
        bool advertised = false;
        for (const auto& ep : ms_a->endpoints()) {
          if (to_ip_endpoint(ep) == *active_b) {
            advertised = true;
          }
        }
        CHECK(advertised);
        CHECK(ms_a->stats().disco_pongs_received >= 1U);
        CHECK(ms_b->stats().disco_pongs_received >= 1U);
        CHECK(ms_a->stats().call_me_maybe_sent >= 1U);
        CHECK(ms_b->stats().call_me_maybe_received >= 1U);

        // Data now flows over the direct UDP path, not via DERP.
        const auto fallback_before = ms_a->stats().derp_fallback_sends;
        PmrVector<std::uint8_t> payload = {std::uint8_t{'p'}, std::uint8_t{'u'}, std::uint8_t{'n'}, std::uint8_t{'c'},
                                           std::uint8_t{'h'}};
        ms_a->send_packet(pub_b, std::move(payload));
        const auto inner_deadline = std::chrono::steady_clock::now() + std::chrono::seconds{2};
        wait_until(
            run, [&] { return received_by_b == "punch"; },
            [&, fallback_before] {
              CHECK(received_by_b == "punch");
              CHECK(ms_a->stats().direct_sends >= 1U);
              CHECK(ms_a->stats().derp_fallback_sends == fallback_before);
              CHECK(ms_b->stats().data_packets_received >= 1U);
              CHECK(ms_b->stats().udp_packets_received >= 1U);
              run.finish(*run.ring);
            },
            inner_deadline);
      },
      deadline);

  run_engine(*engine, run);
  REQUIRE(run.done);
  CHECK(!run.failed);
  ms_a->close();
  ms_b->close();
  drain_engine(*engine);
}

/// State of the mock STUN server: the ring, the bound socket and the pending
/// recv op. Kept in a dojio::SharedValue captured by value by the recv loop
/// (DOJIO_USAGE_GUIDELINE.md rules #1/#2).
struct StunServerState {
  dojio::RingEngine* engine = nullptr;
  dojio::FileDescriptor fd;
  dojio::OperationId recv_op{};
};

/// One iteration of the mock STUN responder: recv a binding request, answer
/// with XOR-MAPPED-ADDRESS, resubmit. The completion resubmits through this
/// free function directly (no std::function self-reference, rule #4).
void stun_recv_loop(dojio::SharedValue<StunServerState> state) {
  state->recv_op = state->engine->submit(
      dojio::recv_from(state->fd, std::vector<std::uint8_t>(2048)),
      [state](dojio::RingEngine&, dojio::Result<dojio::RecvFromResult<std::vector<std::uint8_t>>> result) mutable {
        if (!result || result->size < 20U) {
          if (result) {
            stun_recv_loop(state);
          }
          return;
        }
        const auto packet =
            std::span<const std::uint8_t>(result->buffer.data(), static_cast<std::size_t>(result->size));
        // build a binding response with XOR-MAPPED-ADDRESS
        std::vector<std::uint8_t> response(20U + 12U, 0U);
        response[0] = 0x01;
        response[1] = 0x01;
        response[2] = 0x00;
        response[3] = 12;
        response[4] = 0x21;
        response[5] = 0x12;
        response[6] = 0xA4;
        response[7] = 0x42;
        std::memcpy(response.data() + 8, packet.data() + 8, 12);
        response[20] = 0x00;
        response[21] = 0x20;
        response[22] = 0x00;
        response[23] = 8;
        response[25] = 0x01; // IPv4
        const auto peer4 = std::get<dojio::Ipv4Endpoint>(result->peer);
        const std::uint16_t xport = static_cast<std::uint16_t>(peer4.port ^ 0x2112U);
        const std::uint32_t xaddr = peer4.address ^ 0x2112A442U;
        response[26] = static_cast<std::uint8_t>((xport >> 8U) & 0xFFU);
        response[27] = static_cast<std::uint8_t>(xport & 0xFFU);
        response[28] = static_cast<std::uint8_t>((xaddr >> 24U) & 0xFFU);
        response[29] = static_cast<std::uint8_t>((xaddr >> 16U) & 0xFFU);
        response[30] = static_cast<std::uint8_t>((xaddr >> 8U) & 0xFFU);
        response[31] = static_cast<std::uint8_t>(xaddr & 0xFFU);
        state->engine->submit(dojio::send_to(state->fd, std::move(response), result->peer),
                              [](dojio::RingEngine&, dojio::Result<dojio::SendToResult<std::vector<std::uint8_t>>>) {});
        stun_recv_loop(state);
      });
}

TEST_CASE("magicsock discovers its reflexive address via a mock STUN server") {
  auto engine_result = dojio::RingEngine::create();
  REQUIRE(engine_result.has_value());
  auto engine = std::move(*engine_result);
  Run run;
  run.ring = engine.get();

  // Mock STUN server on 127.0.0.1:0 answering binding requests.
  auto server_result =
      dojio::create_socket(dojio::AddressFamily::Inet, dojio::SocketType::Dgram, dojio::SocketProtocol::Udp,
                           dojio::SocketFlag::NonBlock | dojio::SocketFlag::CloExec);
  REQUIRE(server_result.has_value());
  const dojio::FileDescriptor stun_fd = *server_result;
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  REQUIRE(::bind(stun_fd.value(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
  socklen_t len = sizeof(addr);
  REQUIRE(::getsockname(stun_fd.value(), reinterpret_cast<sockaddr*>(&addr), &len) == 0);
  const auto stun_port = static_cast<std::uint16_t>(ntohs(addr.sin_port));

  // The STUN responder loop resubmits through the free function stun_recv_loop
  // directly (no std::function self-reference, per DOJIO_USAGE_GUIDELINE.md
  // rule #4); its state travels in a SharedValue captured by value (rules #1/#2).
  auto stun_state = dojio::SharedValue<StunServerState>::make(std::pmr::new_delete_resource());
  stun_state->engine = engine.get();
  stun_state->fd = stun_fd;
  stun_recv_loop(stun_state);

  MagicsockOptions options = test_options();
  options.stun_servers = {dojio::Ipv4Endpoint::loopback(stun_port)};
  const auto key = NodePrivate::generate();
  auto ms = Magicsock::create(*engine, key, options);
  ms->start();
  REQUIRE(ms->udp4_port().has_value());

  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{5};
  wait_until(
      run, [&] { return ms->stats().stun_responses >= 1U; },
      [&] {
        // The reflexive address seen by the STUN server on loopback is the
        // magicsock's own 127.0.0.1:udp4 endpoint.
        bool found = false;
        const auto expected = to_v6(dojio::Ipv4Endpoint::loopback(*ms->udp4_port()));
        for (const auto& ep : ms->endpoints()) {
          if (ep == expected) {
            found = true;
          }
        }
        CHECK(found);
        CHECK(ms->stats().stun_requests_sent >= 1U);
        run.finish(*run.ring);
      },
      deadline);
  run_engine(*engine, run);
  REQUIRE(run.done);
  CHECK(!run.failed);
  ms->close();
  if (stun_state->recv_op != dojio::k_invalid_operation_id) {
    engine->cancel(stun_state->recv_op);
  }
  ::close(stun_fd.value());
  drain_engine(*engine);
}

TEST_CASE("direct path demotes on silence and traffic falls back to DERP") {
  auto engine_result = dojio::RingEngine::create();
  REQUIRE(engine_result.has_value());
  auto engine = std::move(*engine_result);
  Run run;
  run.ring = engine.get();

  const auto key_a = NodePrivate::generate();
  const auto key_b = NodePrivate::generate();
  const NodePublic pub_a = key_a.public_key();
  const NodePublic pub_b = key_b.public_key();

  auto ms_a = Magicsock::create(*engine, key_a, test_options());
  auto ms_b = Magicsock::create(*engine, key_b, test_options());
  cross_wire(ms_a, pub_a, ms_b, pub_b);
  // A's DERP fallback deliveries are captured (non-disco payloads = data).
  std::string derp_data;
  ms_a->set_derp_send_handler([&derp_data, ms_b, pub_a](NodePublic, PmrVector<std::uint8_t> payload) {
    if (!is_disco_packet(payload)) {
      derp_data.assign(reinterpret_cast<const char*>(payload.data()), payload.size());
    } else {
      ms_b->handle_derp_packet(pub_a, std::move(payload));
    }
  });
  ms_a->add_peer(pub_b, key_b.disco_public_key());
  ms_b->add_peer(pub_a, key_a.disco_public_key());
  ms_a->start();
  ms_b->start();
  ms_a->send_call_me_maybe(pub_b);
  ms_b->send_call_me_maybe(pub_a);

  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{5};
  wait_until(
      run, [&] { return ms_a->peer_state(pub_b) == PeerPathState::DirectActive; },
      [&] {
        // Kill B: the direct path goes silent, A must demote.
        ms_b->close();
        const auto demote_deadline = std::chrono::steady_clock::now() + std::chrono::seconds{5};
        wait_until(
            run, [&] { return ms_a->peer_state(pub_b) != PeerPathState::DirectActive; },
            [&] {
              const auto demoted = ms_a->peer_state(pub_b);
              CHECK(demoted != PeerPathState::DirectActive);
              // Traffic seamlessly continues over DERP.
              PmrVector<std::uint8_t> payload = {std::uint8_t{'r'}, std::uint8_t{'e'}, std::uint8_t{'l'},
                                                 std::uint8_t{'a'}, std::uint8_t{'y'}};
              ms_a->send_packet(pub_b, std::move(payload));
              CHECK(derp_data == "relay");
              CHECK(ms_a->stats().derp_fallback_sends >= 1U);
              run.finish(*run.ring);
            },
            demote_deadline);
      },
      deadline);
  run_engine(*engine, run);
  REQUIRE(run.done);
  CHECK(!run.failed);
  ms_a->close();
  drain_engine(*engine);
}

namespace {

struct EchoRun {
  Run run;
  std::shared_ptr<Server> server;
  std::shared_ptr<Client> client;
  Result<std::string> echoed = tl::unexpected(make_error(ErrorOpcode::Timeout, "not started"));
  bool punched = false;
};

/// Runs a full loopback Server+Client, waits for the UDP hole punch on both
/// sides, then runs a TCP echo over the tunnel (the TCP overlay channel).
void run_punch_then_tcp_echo(bool disable_derp_fallback) {
  auto engine_result = dojio::RingEngine::create();
  REQUIRE(engine_result.has_value());
  auto engine = std::move(*engine_result);

  auto run = std::make_shared<EchoRun>();
  run->run.ring = engine.get();

  auto relay = test_support::TestRelay::create(*engine);
  REQUIRE(relay != nullptr);
  ServerOptions server_options;
  server_options.region = relay->region();
  server_options.allow_plaintext_relay = true;
  server_options.disable_derp_fallback = disable_derp_fallback;
  auto server_result = Server::create(*engine, server_options);
  REQUIRE(server_result.has_value());
  run->server = std::shared_ptr<Server>(std::move(*server_result));

  run->server->set_on_tcp([](dojio::RingEngine&, std::uint16_t, TcpStream stream) {
    auto buffer = std::vector<std::byte>(64);
    stream.read(std::move(buffer), [stream](dojio::RingEngine&,
                                            Result<dojio::ReadResult<std::vector<std::byte>>> result) mutable {
      if (!result) {
        stream.close();
        return;
      }
      auto data = std::move(result->buffer);
      data.resize(static_cast<std::size_t>(result->size));
      stream.write(std::move(data),
                   [stream](dojio::RingEngine&, Result<dojio::WriteResult<std::vector<std::byte>>> wr) mutable {
                     if (!wr) {
                       stream.close();
                       return;
                     }
                     stream.close_write([](dojio::RingEngine&, Result<void>) {});
                   });
    });
  });

  run->server->start([run, disable_derp_fallback](dojio::RingEngine& ring, Result<Addr> addr) {
    REQUIRE(addr.has_value());
    ClientOptions client_options;
    client_options.server = *addr;
    client_options.allow_plaintext_relay = true;
    client_options.disable_derp_fallback = disable_derp_fallback;
    auto client_result = Client::create(ring, client_options);
    REQUIRE(client_result.has_value());
    run->client = std::shared_ptr<Client>(std::move(*client_result));

    // Establish the DERP control connection (meow handshake included).
    run->client->ping([](dojio::RingEngine&, Result<PingResult>) {});

    const auto client_key = run->client->public_key();
    const auto server_key = run->server->public_key();
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{8};
    // Wait until BOTH sides report a hole-punched direct path.
    wait_until(
        run->run,
        [run, client_key, server_key] {
          return run->client->server_path_state() == PeerPathState::DirectActive &&
                 run->server->peer_path_state(client_key) == PeerPathState::DirectActive &&
                 run->client->magicsock_stats().call_me_maybe_received >= 1U &&
                 run->server->magicsock_stats().call_me_maybe_received >= 1U;
        },
        [run, client_key] {
          run->punched = true;
          const auto client_stats = run->client->magicsock_stats();
          const auto server_stats = run->server->magicsock_stats();
          CHECK(client_stats.disco_pongs_received >= 1U);
          CHECK(server_stats.disco_pongs_received >= 1U);
          CHECK(client_stats.call_me_maybe_received >= 1U);
          CHECK(server_stats.call_me_maybe_received >= 1U);
          const auto fallback_before_client = client_stats.derp_fallback_sends;
          const auto fallback_before_server = server_stats.derp_fallback_sends;

          // TCP overlay channel over the tunnel: echo "hole-punch".
          run->client->dial_tcp_port(4321, [run, fallback_before_client,
                                            fallback_before_server](dojio::RingEngine& r, Result<TcpStream> stream) {
            if (!stream) {
              run->echoed = tl::unexpected(stream.error());
              run->run.finish(r);
              return;
            }
            auto data = std::vector<std::byte>{};
            const std::string hello = "hole-punch";
            for (const char c : hello) {
              data.push_back(std::byte{static_cast<unsigned char>(c)});
            }
            stream->write(std::move(data), [run, stream = *stream, fallback_before_client, fallback_before_server](
                                               dojio::RingEngine& r2,
                                               Result<dojio::WriteResult<std::vector<std::byte>>> wr) mutable {
              if (!wr) {
                run->echoed = tl::unexpected(wr.error());
                run->run.finish(r2);
                return;
              }
              auto buffer = std::vector<std::byte>(64);
              stream.read(std::move(buffer),
                          [run, fallback_before_client, fallback_before_server](
                              dojio::RingEngine& r3, Result<dojio::ReadResult<std::vector<std::byte>>> rr) mutable {
                            if (!rr) {
                              run->echoed = tl::unexpected(rr.error());
                              run->run.finish(r3);
                              return;
                            }
                            auto bytes = std::move(rr->buffer);
                            bytes.resize(static_cast<std::size_t>(rr->size));
                            std::string text;
                            for (const auto byte : bytes) {
                              text.push_back(static_cast<char>(byte));
                            }
                            run->echoed = text;
                            // After promotion, data must flow over direct UDP:
                            // no new DERP fallback data packets on either side.
                            const auto cs = run->client->magicsock_stats();
                            const auto ss = run->server->magicsock_stats();
                            CHECK(cs.direct_sends >= 1U);
                            CHECK(cs.derp_fallback_sends == fallback_before_client);
                            CHECK(ss.derp_fallback_sends == fallback_before_server);
                            CHECK(ss.data_packets_received >= 1U);
                            CHECK(ss.direct_sends >= 1U);
                            run->run.finish(r3);
                          });
            });
          });
        },
        deadline);
  });

  run_engine(*engine, run->run);
  REQUIRE(run->run.done);
  CHECK(!run->run.failed);
  REQUIRE(run->punched);
  REQUIRE(run->echoed.has_value());
  CHECK(*run->echoed == "hole-punch");
  if (disable_derp_fallback) {
    // Without the fallback, every data packet went over the direct UDP path.
    CHECK(run->client->magicsock_stats().derp_fallback_sends == 0U);
    CHECK(run->client->magicsock_stats().derp_fallback_dropped == 0U);
    CHECK(run->client->magicsock_stats().direct_sends >= 1U);
    CHECK(run->server->magicsock_stats().derp_fallback_sends == 0U);
    CHECK(run->server->magicsock_stats().direct_sends >= 1U);
  }
  run->client->close();
  run->server->close();
}

} // namespace

TEST_CASE("e2e: hole punching upgrades the TCP overlay to direct UDP (DERP fallback available)") {
  run_punch_then_tcp_echo(false);
}

TEST_CASE("e2e: hole punching carries the TCP overlay without any DERP fallback") { run_punch_then_tcp_echo(true); }

namespace {

/// Runs `next` on the ring after `delay` (unless the run already finished).
template <typename Next> void after_delay(Run& run, std::chrono::nanoseconds delay, Next next) {
  if (run.done) {
    return;
  }
  run.ring->submit(dojio::Timer{delay}, [run = &run, next = std::move(next)](
                                            dojio::RingEngine&, dojio::Result<dojio::TimeoutResult>) mutable {
    if (!run->done) {
      next();
    }
  });
}

/// A Ping from a peer whose own probe window already expired must still punch
/// back: the exhausted round returns the path to NoPath (instead of stalling in
/// Probing), and the observed UDP source is pinged immediately.
TEST_CASE("a late direct Ping rescues a punch after the probe window expired") {
  auto engine_result = dojio::RingEngine::create();
  REQUIRE(engine_result.has_value());
  auto engine = std::move(*engine_result);
  Run run;
  run.ring = engine.get();

  const auto key_a = NodePrivate::generate();
  const auto key_b = NodePrivate::generate();
  const NodePublic pub_a = key_a.public_key();
  const NodePublic pub_b = key_b.public_key();

  MagicsockOptions a_options = test_options();
  a_options.probe_rounds = 1; // one round, then the window is gone

  auto ms_a = Magicsock::create(*engine, key_a, a_options);
  auto ms_b = Magicsock::create(*engine, key_b, test_options());
  REQUIRE(ms_a);
  REQUIRE(ms_b);

  ms_a->add_peer(pub_b, key_b.disco_public_key());
  ms_b->add_peer(pub_a, key_a.disco_public_key());
  ms_a->start();
  ms_b->start();

  // A's CallMeMaybe is held back, so A learns B's real endpoints only when B's
  // direct Ping arrives later (the staggered-punch case).
  std::vector<PmrVector<std::uint8_t>> held_to_b;
  ms_a->set_derp_send_handler(
      [&held_to_b](NodePublic, PmrVector<std::uint8_t> payload) { held_to_b.push_back(std::move(payload)); });
  ms_b->set_derp_send_handler([ms_a, pub_b](NodePublic, PmrVector<std::uint8_t> payload) {
    ms_a->handle_derp_packet(pub_b, std::move(payload));
  });

  ms_a->send_call_me_maybe(pub_b);
  // A peer advertises an endpoint nothing is listening on: A probes, gets no
  // Pong, and with probe_rounds == 1 must return to NoPath.
  std::vector<dojio::Ipv6Endpoint> dead{to_v6(IpEndpoint{dojio::Ipv4Endpoint::loopback(9)})};
  PmrVector<std::uint8_t> fake(default_resource());
  auto encoded = encode_disco_call_me_maybe_into(fake, ms_b->disco_private(), ms_a->disco_public(), dead);
  REQUIRE(encoded.has_value());
  ms_a->handle_derp_packet(pub_b, std::move(fake));
  CHECK(ms_a->peer_state(pub_b) == PeerPathState::NoPath);
  CHECK(ms_a->stats().disco_pings_sent >= 1U);

  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{5};
  wait_until(
      run, [&] { return ms_a->peer_state(pub_b) == PeerPathState::NoPath; },
      [&] {
        // B finally learns A's endpoints and probes them. A was idle in NoPath
        // and must answer with a Ping on the observed source (not just a Pong).
        CHECK(!held_to_b.empty());
        ms_b->handle_derp_packet(pub_a, std::move(held_to_b.front()));
        const auto punch_deadline = std::chrono::steady_clock::now() + std::chrono::seconds{5};
        wait_until(
            run,
            [&] {
              return ms_a->peer_state(pub_b) == PeerPathState::DirectActive &&
                     ms_b->peer_state(pub_a) == PeerPathState::DirectActive;
            },
            [&] {
              const auto direct_before = ms_a->stats().direct_sends;
              const auto fallback_before = ms_a->stats().derp_fallback_sends;
              PmrVector<std::uint8_t> payload = {std::uint8_t{'o'}, std::uint8_t{'k'}};
              ms_a->send_packet(pub_b, std::move(payload));
              CHECK(ms_a->stats().direct_sends == direct_before + 1U);
              CHECK(ms_a->stats().derp_fallback_sends == fallback_before);
              run.finish(*run.ring);
            },
            punch_deadline);
      },
      deadline);

  run_engine(*engine, run);
  REQUIRE(run.done);
  CHECK(!run.failed);
  ms_a->close();
  ms_b->close();
  drain_engine(*engine);
}

/// After a peer disappears the path demotes through Degraded to NoPath, A
/// re-advertises (CallMeMaybe) and re-punches. The heartbeat timer armed by the
/// second promote() must keep the path fresh, otherwise data silently falls
/// back to DERP one heartbeat timeout later.
TEST_CASE("heartbeat keeps a re-punched direct path alive") {
  auto engine_result = dojio::RingEngine::create();
  REQUIRE(engine_result.has_value());
  auto engine = std::move(*engine_result);
  Run run;
  run.ring = engine.get();

  const auto key_a = NodePrivate::generate();
  const auto key_b = NodePrivate::generate();
  const NodePublic pub_a = key_a.public_key();
  const NodePublic pub_b = key_b.public_key();
  const auto options = test_options();

  auto ms_a = Magicsock::create(*engine, key_a, options);
  auto ms_b = std::make_shared<MagicsockPtr>(Magicsock::create(*engine, key_b, options));
  REQUIRE(ms_a);
  REQUIRE(*ms_b);

  ms_a->set_derp_send_handler([ms_b, pub_a](NodePublic, PmrVector<std::uint8_t> payload) {
    if (*ms_b) {
      (*ms_b)->handle_derp_packet(pub_a, std::move(payload));
    }
  });
  (*ms_b)->set_derp_send_handler([ms_a, pub_b](NodePublic, PmrVector<std::uint8_t> payload) {
    ms_a->handle_derp_packet(pub_b, std::move(payload));
  });

  ms_a->add_peer(pub_b, key_b.disco_public_key());
  (*ms_b)->add_peer(pub_a, key_a.disco_public_key());
  ms_a->start();
  (*ms_b)->start();
  ms_a->send_call_me_maybe(pub_b);
  (*ms_b)->send_call_me_maybe(pub_a);

  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{5};
  wait_until(
      run, [&] { return ms_a->peer_state(pub_b) == PeerPathState::DirectActive; },
      [&] {
        // B goes away: silence must demote A, then re-punch.
        (*ms_b)->close();
        ms_b->reset();
        const auto re_punch_deadline = std::chrono::steady_clock::now() + std::chrono::seconds{5};
        wait_until(
            run,
            [&] { return ms_a->peer_state(pub_b) == PeerPathState::NoPath && ms_a->stats().call_me_maybe_sent >= 2U; },
            [&] {
              // B comes back on a fresh UDP port under the same node key.
              auto revived = Magicsock::create(*engine, key_b, options);
              if (!revived) {
                run.fail(*run.ring, "cannot create revived magicsock");
                return;
              }
              revived->set_derp_send_handler([ms_a, pub_b](NodePublic, PmrVector<std::uint8_t> payload) {
                ms_a->handle_derp_packet(pub_b, std::move(payload));
              });
              *ms_b = revived;
              revived->add_peer(pub_a, key_a.disco_public_key());
              revived->start();
              revived->send_call_me_maybe(pub_a);
              const auto second_deadline = std::chrono::steady_clock::now() + std::chrono::seconds{5};
              wait_until(
                  run,
                  [ms_b, &ms_a, pub_a, pub_b] {
                    return ms_a->peer_state(pub_b) == PeerPathState::DirectActive &&
                           (*ms_b)->peer_state(pub_a) == PeerPathState::DirectActive;
                  },
                  [ms_b, &ms_a, &run, &options, pub_b] {
                    // Several heartbeat intervals of silence: only a re-armed
                    // heartbeat timer refreshes last_pong.
                    after_delay(run, options.heartbeat_timeout * 3, [ms_b, &ms_a, &run, pub_b] {
                      const auto direct_before = ms_a->stats().direct_sends;
                      const auto fallback_before = ms_a->stats().derp_fallback_sends;
                      PmrVector<std::uint8_t> payload = {std::uint8_t{'k'}, std::uint8_t{'e'}, std::uint8_t{'e'},
                                                         std::uint8_t{'p'}};
                      ms_a->send_packet(pub_b, std::move(payload));
                      CHECK(ms_a->peer_state(pub_b) == PeerPathState::DirectActive);
                      CHECK(ms_a->stats().direct_sends == direct_before + 1U);
                      CHECK(ms_a->stats().derp_fallback_sends == fallback_before);
                      run.finish(*run.ring);
                    });
                  },
                  second_deadline);
            },
            re_punch_deadline);
      },
      deadline);

  run_engine(*engine, run);
  REQUIRE(run.done);
  CHECK(!run.failed);
  ms_a->close();
  if (*ms_b) {
    (*ms_b)->close();
  }
  drain_engine(*engine);
}

/// A CallMeMaybe with many endpoints must not let a hostile/stale advertisement
/// blow the per-round probe budget (reflexive endpoints sit at the front).
TEST_CASE("probing caps the endpoints pinged per round") {
  auto engine_result = dojio::RingEngine::create();
  REQUIRE(engine_result.has_value());
  auto engine = std::move(*engine_result);

  const auto key_a = NodePrivate::generate();
  const auto key_b = NodePrivate::generate();
  const NodePublic pub_b = key_b.public_key();

  MagicsockOptions a_options = test_options();
  a_options.probe_rounds = 1;
  auto ms_a = Magicsock::create(*engine, key_a, a_options);
  REQUIRE(ms_a);
  auto peer = Magicsock::create(*engine, key_b, test_options());
  REQUIRE(peer);
  ms_a->add_peer(pub_b, peer->disco_public());
  ms_a->start();

  std::vector<dojio::Ipv6Endpoint> advertised;
  advertised.reserve(40U);
  for (std::uint16_t port = 0; port < 40U; port += 1U) {
    advertised.push_back(to_v6(IpEndpoint{dojio::Ipv4Endpoint::loopback(static_cast<std::uint16_t>(20000U + port))}));
  }
  PmrVector<std::uint8_t> message(default_resource());
  auto encoded = encode_disco_call_me_maybe_into(message, peer->disco_private(), ms_a->disco_public(), advertised);
  REQUIRE(encoded.has_value());
  ms_a->handle_derp_packet(pub_b, std::move(message));

  CHECK(ms_a->peer_state(pub_b) == PeerPathState::NoPath);
  CHECK(ms_a->stats().disco_pings_sent == k_max_probe_candidates);
  CHECK(ms_a->stats().disco_pongs_sent == 0U);

  ms_a->close();
  peer->close();
  drain_engine(*engine);
}

TEST_CASE("a Degraded direct path keeps sending heartbeats") {
  // Regression: once a path demotes to Degraded it must keep probing, otherwise
  // a transient blip cannot recover until the full heartbeat timeout elapses
  // and the path drops to NoPath 75s later.
  auto engine_result = dojio::RingEngine::create();
  REQUIRE(engine_result.has_value());
  auto engine = std::move(*engine_result);
  Run run;
  run.ring = engine.get();
  const auto options = test_options();

  const auto key_a = NodePrivate::generate();
  const auto key_b = NodePrivate::generate();
  const NodePublic pub_a = key_a.public_key();
  const NodePublic pub_b = key_b.public_key();

  auto ms_a = Magicsock::create(*engine, key_a, options);
  auto ms_b = Magicsock::create(*engine, key_b, options);
  REQUIRE(ms_a);
  REQUIRE(ms_b);
  cross_wire(ms_a, pub_a, ms_b, pub_b);
  ms_a->add_peer(pub_b, key_b.disco_public_key());
  ms_b->add_peer(pub_a, key_a.disco_public_key());
  ms_a->start();
  ms_b->start();
  ms_a->send_call_me_maybe(pub_b);
  ms_b->send_call_me_maybe(pub_a);

  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{5};
  wait_until(
      run, [&] { return ms_a->peer_state(pub_b) == PeerPathState::DirectActive; },
      [&] {
        // B goes silent: A must demote to Degraded but keep pinging.
        ms_b->close();
        const auto degraded_deadline = std::chrono::steady_clock::now() + std::chrono::seconds{5};
        wait_until(
            run, [&] { return ms_a->peer_state(pub_b) == PeerPathState::Degraded; },
            [&] {
              const auto pings_before = ms_a->stats().disco_pings_sent;
              after_delay(run, options.heartbeat_interval, [&ms_a, &run, &options, pub_b, pings_before] {
                CHECK(ms_a->peer_state(pub_b) == PeerPathState::Degraded);
                CHECK(ms_a->stats().disco_pings_sent > pings_before);
                run.finish(*run.ring);
                (void)options;
              });
            },
            degraded_deadline);
      },
      deadline);

  run_engine(*engine, run);
  REQUIRE(run.done);
  CHECK(!run.failed);
  ms_a->close();
  drain_engine(*engine);
}

} // namespace
