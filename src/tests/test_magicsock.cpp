#include <doctest/doctest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <dojio/fiber.hpp>

#include <tailpeer/client.hpp>
#include <tailpeer/disco.hpp>
#include <tailpeer/magicsock.hpp>
#include <tailpeer/server.hpp>
#include <tailpeer/stun.hpp>

#include "test_relay_fixture.hpp"

using namespace tailpeer;

namespace {

using MagicsockPtr = dojio::SharedValue<Magicsock>;

MagicsockPtr make_magicsock(const NodePrivate& key, const MagicsockOptions& options = {}) {
  return MagicsockPtr::make_with_allocator(default_resource(), key, options, default_resource());
}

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

bool is_disco_packet(const PmrVector<std::uint8_t>& payload) {
  return payload.size() >= 6U && std::equal(std::begin(k_disco_magic), std::end(k_disco_magic), payload.begin());
}

/// Spawns two fibers forwarding each side's DERP outbox to the other peer's
/// handle_derp_packet; non-disco outbound payloads go to `fallback_data` when set.
void wire_derp_pair(dojio::effio::Switch& sw, MagicsockPtr a, NodePublic pub_a, MagicsockPtr b, NodePublic pub_b,
                    std::string* fallback_data = nullptr) {
  sw.fork([a, b, pub_a, fallback_data] {
    while (true) {
      auto outbound = a->recv_derp_outbound();
      if (!outbound) {
        return;
      }
      if (is_disco_packet(outbound->payload) || !fallback_data) {
        b->handle_derp_packet(pub_a, std::move(outbound->payload));
      } else {
        fallback_data->assign(reinterpret_cast<const char*>(outbound->payload.data()), outbound->payload.size());
      }
    }
  });
  sw.fork([b, a, pub_b] {
    while (true) {
      auto outbound = b->recv_derp_outbound();
      if (!outbound) {
        return;
      }
      if (is_disco_packet(outbound->payload)) {
        a->handle_derp_packet(pub_b, std::move(outbound->payload));
      }
    }
  });
}

template <typename Predicate>
bool wait_for(dojio::effio::Switch& sw, Predicate pred, std::chrono::nanoseconds timeout) {
  const auto deadline = std::chrono::steady_clock::now() + timeout;
  while (!pred()) {
    if (sw.is_cancelled() || std::chrono::steady_clock::now() >= deadline) {
      return false;
    }
    static_cast<void>(dojio::effio::sleep(std::chrono::milliseconds{5}));
  }
  return true;
}

void echo_once(TcpStream stream) {
  std::vector<std::byte> buffer(64);
  auto read = stream.read(buffer);
  if (read && *read > 0) {
    static_cast<void>(stream.write(std::span<const std::byte>(buffer.data(), static_cast<std::size_t>(*read))));
  }
  static_cast<void>(stream.close_write());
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
  REQUIRE(ping.has_value());
  CHECK(ping_into.size() == ping->size());
  CHECK(std::memcmp(ping_into.data(), ping->data(), 38U) == 0);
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
  std::string received_by_b;
  bool loopback_found = false;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 1024}}, [&] {
    const auto key_a = NodePrivate::generate();
    const auto key_b = NodePrivate::generate();
    const NodePublic pub_a = key_a.public_key();
    const NodePublic pub_b = key_b.public_key();
    auto ms_a = make_magicsock(key_a, test_options());
    auto ms_b = make_magicsock(key_b, test_options());
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      REQUIRE(ms_a->start(sw).has_value());
      REQUIRE(ms_b->start(sw).has_value());
      ms_a->add_peer(pub_b, key_b.disco_public_key());
      ms_b->add_peer(pub_a, key_a.disco_public_key());
      wire_derp_pair(sw, ms_a, pub_a, ms_b, pub_b);
      sw.fork([ms_b, &received_by_b] {
        while (true) {
          auto packet = ms_b->recv_data();
          if (!packet) {
            return;
          }
          received_by_b.assign(reinterpret_cast<const char*>(packet->payload.data()), packet->payload.size());
        }
      });

      REQUIRE(ms_a->udp4_port().has_value());
      REQUIRE(ms_b->udp4_port().has_value());
      for (const auto& ep : ms_a->endpoints()) {
        if (is_v4_mapped(ep) && to_ip_endpoint(ep) == IpEndpoint{dojio::Ipv4Endpoint::loopback(*ms_a->udp4_port())}) {
          loopback_found = true;
        }
      }
      ms_a->send_call_me_maybe(pub_b);
      ms_b->send_call_me_maybe(pub_a);
      REQUIRE(wait_for(
          sw,
          [&] {
            return ms_a->peer_state(pub_b) == PeerPathState::DirectActive &&
                   ms_b->peer_state(pub_a) == PeerPathState::DirectActive;
          },
          std::chrono::seconds{5}));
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

      const auto fallback_before = ms_a->stats().derp_fallback_sends;
      PmrVector<std::uint8_t> payload = {std::uint8_t{'p'}, std::uint8_t{'u'}, std::uint8_t{'n'}, std::uint8_t{'c'},
                                         std::uint8_t{'h'}};
      ms_a->send_packet(pub_b, std::move(payload));
      REQUIRE(wait_for(sw, [&] { return received_by_b == "punch"; }, std::chrono::seconds{2}));
      CHECK(ms_a->stats().direct_sends >= 1U);
      CHECK(ms_a->stats().derp_fallback_sends == fallback_before);
      CHECK(ms_b->stats().data_packets_received >= 1U);
      ms_a->close();
      ms_b->close();
      sw.cancel();
    });
  });
  REQUIRE(run.has_value());
  CHECK(loopback_found);
}

TEST_CASE("magicsock discovers its reflexive address via a mock STUN server") {
  bool found = false;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 1024}}, [&] {
    MagicsockOptions options = test_options();
    const auto key = NodePrivate::generate();
    MagicsockPtr ms;
    std::shared_ptr<StunServer> stun;
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      auto stun_result = StunServer::start(sw, 0);
      REQUIRE(stun_result.has_value());
      stun = std::make_shared<StunServer>(std::move(*stun_result));
      options.stun_servers = {dojio::Ipv4Endpoint::loopback(stun->port())};
      ms = make_magicsock(key, options);
      REQUIRE(ms->start(sw).has_value());
      REQUIRE(ms->udp4_port().has_value());
      REQUIRE(wait_for(sw, [&] { return ms->stats().stun_responses >= 1U; }, std::chrono::seconds{5}));
      const auto expected = to_v6(dojio::Ipv4Endpoint::loopback(*ms->udp4_port()));
      for (const auto& ep : ms->endpoints()) {
        if (ep == expected) {
          found = true;
        }
      }
      CHECK(ms->stats().stun_requests_sent >= 1U);
      ms->close();
      stun->close();
      sw.cancel();
    });
  });
  REQUIRE(run.has_value());
  CHECK(found);
}

TEST_CASE("direct path demotes on silence and traffic falls back to DERP") {
  std::string derp_data;
  PeerPathState demoted_state = PeerPathState::DirectActive;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 1024}}, [&] {
    const auto key_a = NodePrivate::generate();
    const auto key_b = NodePrivate::generate();
    const NodePublic pub_a = key_a.public_key();
    const NodePublic pub_b = key_b.public_key();
    auto ms_a = make_magicsock(key_a, test_options());
    auto ms_b = make_magicsock(key_b, test_options());
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      REQUIRE(ms_a->start(sw).has_value());
      REQUIRE(ms_b->start(sw).has_value());
      ms_a->add_peer(pub_b, key_b.disco_public_key());
      ms_b->add_peer(pub_a, key_a.disco_public_key());
      wire_derp_pair(sw, ms_a, pub_a, ms_b, pub_b, &derp_data);
      ms_a->send_call_me_maybe(pub_b);
      ms_b->send_call_me_maybe(pub_a);
      REQUIRE(wait_for(
          sw, [&] { return ms_a->peer_state(pub_b) == PeerPathState::DirectActive; }, std::chrono::seconds{5}));
      ms_b->close();
      REQUIRE(wait_for(
          sw, [&] { return ms_a->peer_state(pub_b) != PeerPathState::DirectActive; }, std::chrono::seconds{5}));
      demoted_state = ms_a->peer_state(pub_b);
      PmrVector<std::uint8_t> payload = {std::uint8_t{'r'}, std::uint8_t{'e'}, std::uint8_t{'l'}, std::uint8_t{'a'},
                                         std::uint8_t{'y'}};
      ms_a->send_packet(pub_b, std::move(payload));
      REQUIRE(wait_for(sw, [&] { return derp_data == "relay"; }, std::chrono::seconds{2}));
      CHECK(ms_a->stats().derp_fallback_sends >= 1U);
      ms_a->close();
      sw.cancel();
    });
  });
  REQUIRE(run.has_value());
  CHECK(demoted_state != PeerPathState::DirectActive);
}

namespace {

void run_punch_then_tcp_echo(bool disable_derp_fallback) {
  std::string echoed;
  bool punched = false;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 2048}}, [&] {
    std::shared_ptr<Server> server_holder;
    std::shared_ptr<Client> client_holder;
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      auto relay = test_support::TestRelay::create(sw);
      REQUIRE(relay != nullptr);
      ServerOptions server_options;
      server_options.region = relay->region();
      server_options.disable_derp_fallback = disable_derp_fallback;
      auto server_result = Server::start(sw, server_options);
      REQUIRE(server_result.has_value());
      server_holder = std::make_shared<Server>(std::move(*server_result));
      auto listener_result = server_holder->listen_tcp(4321);
      REQUIRE(listener_result.has_value());
      auto listener = std::make_shared<Listener>(std::move(*listener_result));
      dojio::effio::Switch* sw_ptr = &sw;
      sw_ptr->fork([listener] {
        auto accepted = listener->accept_tcp();
        if (accepted) {
          echo_once(std::move(*accepted));
        }
      });

      ClientOptions client_options;
      client_options.server = server_holder->tailcat_addr();
      client_options.disable_derp_fallback = disable_derp_fallback;
      auto client_result = Client::connect(sw, client_options);
      REQUIRE(client_result.has_value());
      client_holder = std::make_shared<Client>(std::move(*client_result));
      const auto client_key = client_holder->public_key();
      REQUIRE(wait_for(
          sw,
          [&] {
            return client_holder->server_path_state() == PeerPathState::DirectActive &&
                   server_holder->peer_path_state(client_key) == PeerPathState::DirectActive &&
                   client_holder->magicsock_stats().call_me_maybe_received >= 1U &&
                   server_holder->magicsock_stats().call_me_maybe_received >= 1U;
          },
          std::chrono::seconds{8}));
      punched = true;
      const auto cs_before = client_holder->magicsock_stats();
      const auto ss_before = server_holder->magicsock_stats();
      CHECK(cs_before.disco_pongs_received >= 1U);
      CHECK(ss_before.disco_pongs_received >= 1U);
      auto stream_result = client_holder->dial_tcp_port(4321);
      REQUIRE(stream_result.has_value());
      TcpStream stream = std::move(*stream_result);
      const std::string hello = "hole-punch";
      std::vector<std::byte> bytes(hello.size());
      std::memcpy(bytes.data(), hello.data(), hello.size());
      REQUIRE(stream.write(bytes).has_value());
      static_cast<void>(stream.close_write());
      std::vector<std::byte> buffer(64);
      while (true) {
        auto read = stream.read(buffer);
        REQUIRE(read.has_value());
        if (*read == 0) {
          break;
        }
        echoed.append(reinterpret_cast<const char*>(buffer.data()), static_cast<std::size_t>(*read));
      }
      const auto cs = client_holder->magicsock_stats();
      const auto ss = server_holder->magicsock_stats();
      CHECK(cs.direct_sends >= 1U);
      CHECK(cs.derp_fallback_sends == cs_before.derp_fallback_sends);
      CHECK(ss.derp_fallback_sends == ss_before.derp_fallback_sends);
      CHECK(ss.data_packets_received >= 1U);
      stream.close();
      client_holder->close();
      server_holder->close();
      sw.cancel();
    });
  });
  REQUIRE(run.has_value());
  CHECK(punched);
  CHECK(echoed == "hole-punch");
}

} // namespace

TEST_CASE("e2e: hole punching upgrades the TCP overlay to direct UDP (DERP fallback available)") {
  run_punch_then_tcp_echo(false);
}

TEST_CASE("e2e: hole punching carries the TCP overlay without any DERP fallback") { run_punch_then_tcp_echo(true); }

TEST_CASE("a late direct Ping rescues a punch after the probe window expired") {
  PeerPathState state_after_dead = PeerPathState::Probing;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 1024}}, [&] {
    const auto key_a = NodePrivate::generate();
    const auto key_b = NodePrivate::generate();
    const NodePublic pub_a = key_a.public_key();
    const NodePublic pub_b = key_b.public_key();
    MagicsockOptions a_options = test_options();
    a_options.probe_rounds = 1;
    auto ms_a = make_magicsock(key_a, a_options);
    auto ms_b = make_magicsock(key_b, test_options());
    std::vector<MagicsockDerpOutbound> held_to_b;
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      REQUIRE(ms_a->start(sw).has_value());
      REQUIRE(ms_b->start(sw).has_value());
      ms_a->add_peer(pub_b, key_b.disco_public_key());
      ms_b->add_peer(pub_a, key_a.disco_public_key());
      sw.fork([ms_a, &held_to_b] {
        while (true) {
          auto outbound = ms_a->recv_derp_outbound();
          if (!outbound) {
            return;
          }
          held_to_b.push_back(std::move(*outbound));
        }
      });
      sw.fork([ms_b, ms_a, pub_b] {
        while (true) {
          auto outbound = ms_b->recv_derp_outbound();
          if (!outbound) {
            return;
          }
          ms_a->handle_derp_packet(pub_b, std::move(outbound->payload));
        }
      });
      ms_a->send_call_me_maybe(pub_b);
      // Inject a CallMeMaybe with a dead endpoint; with probe_rounds == 1 A
      // immediately returns to NoPath.
      std::vector<dojio::Ipv6Endpoint> dead{to_v6(IpEndpoint{dojio::Ipv4Endpoint::loopback(9)})};
      PmrVector<std::uint8_t> fake(default_resource());
      REQUIRE(encode_disco_call_me_maybe_into(fake, ms_b->disco_private(), ms_a->disco_public(), dead).has_value());
      ms_a->handle_derp_packet(pub_b, std::move(fake));
      state_after_dead = ms_a->peer_state(pub_b);
      REQUIRE(ms_a->stats().disco_pings_sent >= 1U);

      REQUIRE(wait_for(sw, [&] { return !held_to_b.empty(); }, std::chrono::seconds{2}));
      ms_b->handle_derp_packet(pub_a, std::move(held_to_b.front().payload));
      REQUIRE(wait_for(
          sw,
          [&] {
            return ms_a->peer_state(pub_b) == PeerPathState::DirectActive &&
                   ms_b->peer_state(pub_a) == PeerPathState::DirectActive;
          },
          std::chrono::seconds{5}));
      const auto direct_before = ms_a->stats().direct_sends;
      const auto fallback_before = ms_a->stats().derp_fallback_sends;
      PmrVector<std::uint8_t> payload = {std::uint8_t{'o'}, std::uint8_t{'k'}};
      ms_a->send_packet(pub_b, std::move(payload));
      CHECK(ms_a->stats().direct_sends == direct_before + 1U);
      CHECK(ms_a->stats().derp_fallback_sends == fallback_before);
      ms_a->close();
      ms_b->close();
      sw.cancel();
    });
  });
  REQUIRE(run.has_value());
  CHECK(state_after_dead == PeerPathState::NoPath);
}

TEST_CASE("heartbeat keeps a re-punched direct path alive") {
  bool still_direct = false;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 1024}}, [&] {
    const auto key_a = NodePrivate::generate();
    const auto key_b = NodePrivate::generate();
    const NodePublic pub_a = key_a.public_key();
    const NodePublic pub_b = key_b.public_key();
    const auto options = test_options();
    auto ms_a = make_magicsock(key_a, options);
    MagicsockPtr ms_b = make_magicsock(key_b, options);
    MagicsockPtr retired_b;
    auto b_holder = std::make_shared<MagicsockPtr>(ms_b);
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      REQUIRE(ms_a->start(sw).has_value());
      REQUIRE(ms_b->start(sw).has_value());
      ms_a->add_peer(pub_b, key_b.disco_public_key());
      ms_b->add_peer(pub_a, key_a.disco_public_key());
      sw.fork([ms_a, b_holder, pub_a] {
        while (true) {
          auto outbound = ms_a->recv_derp_outbound();
          if (!outbound) {
            return;
          }
          if (MagicsockPtr current = *b_holder; current) {
            current->handle_derp_packet(pub_a, std::move(outbound->payload));
          }
        }
      });
      sw.fork([ms_b, ms_a, pub_b] {
        while (true) {
          auto outbound = ms_b->recv_derp_outbound();
          if (!outbound) {
            return;
          }
          ms_a->handle_derp_packet(pub_b, std::move(outbound->payload));
        }
      });
      ms_a->send_call_me_maybe(pub_b);
      ms_b->send_call_me_maybe(pub_a);
      REQUIRE(wait_for(
          sw, [&] { return ms_a->peer_state(pub_b) == PeerPathState::DirectActive; }, std::chrono::seconds{5}));
      ms_b->close();
      retired_b = ms_b;
      *b_holder = MagicsockPtr{};
      REQUIRE(wait_for(
          sw, [&] { return ms_a->peer_state(pub_b) != PeerPathState::DirectActive; }, std::chrono::seconds{5}));
      auto revived = make_magicsock(key_b, options);
      REQUIRE(revived->start(sw).has_value());
      revived->add_peer(pub_a, key_a.disco_public_key());
      *b_holder = revived;
      ms_b = revived;
      sw.fork([revived, ms_a, pub_b] {
        while (true) {
          auto outbound = revived->recv_derp_outbound();
          if (!outbound) {
            return;
          }
          ms_a->handle_derp_packet(pub_b, std::move(outbound->payload));
        }
      });
      revived->send_call_me_maybe(pub_a);
      REQUIRE(wait_for(
          sw,
          [&] {
            return ms_a->peer_state(pub_b) == PeerPathState::DirectActive &&
                   revived->peer_state(pub_a) == PeerPathState::DirectActive;
          },
          std::chrono::seconds{5}));
      static_cast<void>(dojio::effio::sleep(options.heartbeat_timeout * 3));
      still_direct = ms_a->peer_state(pub_b) == PeerPathState::DirectActive;
      const auto direct_before = ms_a->stats().direct_sends;
      const auto fallback_before = ms_a->stats().derp_fallback_sends;
      PmrVector<std::uint8_t> payload = {std::uint8_t{'k'}, std::uint8_t{'e'}, std::uint8_t{'e'}, std::uint8_t{'p'}};
      ms_a->send_packet(pub_b, std::move(payload));
      CHECK(ms_a->stats().direct_sends == direct_before + 1U);
      CHECK(ms_a->stats().derp_fallback_sends == fallback_before);
      ms_a->close();
      ms_b->close();
      sw.cancel();
    });
  });
  REQUIRE(run.has_value());
  CHECK(still_direct);
}

TEST_CASE("probing caps the endpoints pinged per round") {
  PeerPathState state = PeerPathState::Probing;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 1024}}, [&] {
    const auto key_a = NodePrivate::generate();
    const auto key_b = NodePrivate::generate();
    const NodePublic pub_b = key_b.public_key();
    MagicsockOptions a_options = test_options();
    a_options.probe_rounds = 1;
    auto ms_a = make_magicsock(key_a, a_options);
    auto peer = make_magicsock(key_b, test_options());
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      REQUIRE(ms_a->start(sw).has_value());
      ms_a->add_peer(pub_b, peer->disco_public());
      std::vector<dojio::Ipv6Endpoint> advertised;
      advertised.reserve(40U);
      for (std::uint16_t port = 0; port < 40U; port += 1U) {
        advertised.push_back(
            to_v6(IpEndpoint{dojio::Ipv4Endpoint::loopback(static_cast<std::uint16_t>(20000U + port))}));
      }
      PmrVector<std::uint8_t> message(default_resource());
      REQUIRE(encode_disco_call_me_maybe_into(message, peer->disco_private(), ms_a->disco_public(), advertised)
                  .has_value());
      ms_a->handle_derp_packet(pub_b, std::move(message));
      state = ms_a->peer_state(pub_b);
      CHECK(ms_a->stats().disco_pings_sent == k_max_probe_candidates);
      CHECK(ms_a->stats().disco_pongs_sent == 0U);
      ms_a->close();
      sw.cancel();
    });
  });
  REQUIRE(run.has_value());
  CHECK(state != PeerPathState::DirectActive);
}

TEST_CASE("a Degraded direct path keeps sending heartbeats") {
  bool degraded_ok = false;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 1024}}, [&] {
    const auto options = test_options();
    const auto key_a = NodePrivate::generate();
    const auto key_b = NodePrivate::generate();
    const NodePublic pub_a = key_a.public_key();
    const NodePublic pub_b = key_b.public_key();
    auto ms_a = make_magicsock(key_a, options);
    auto ms_b = make_magicsock(key_b, options);
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      REQUIRE(ms_a->start(sw).has_value());
      REQUIRE(ms_b->start(sw).has_value());
      ms_a->add_peer(pub_b, key_b.disco_public_key());
      ms_b->add_peer(pub_a, key_a.disco_public_key());
      wire_derp_pair(sw, ms_a, pub_a, ms_b, pub_b);
      ms_a->send_call_me_maybe(pub_b);
      ms_b->send_call_me_maybe(pub_a);
      REQUIRE(wait_for(
          sw, [&] { return ms_a->peer_state(pub_b) == PeerPathState::DirectActive; }, std::chrono::seconds{5}));
      ms_b->close();
      REQUIRE(
          wait_for(sw, [&] { return ms_a->peer_state(pub_b) == PeerPathState::Degraded; }, std::chrono::seconds{5}));
      const auto pings_before = ms_a->stats().disco_pings_sent;
      static_cast<void>(dojio::effio::sleep(options.heartbeat_interval + std::chrono::milliseconds{20}));
      CHECK(ms_a->peer_state(pub_b) == PeerPathState::Degraded);
      degraded_ok = ms_a->stats().disco_pings_sent > pings_before;
      ms_a->close();
      sw.cancel();
    });
  });
  REQUIRE(run.has_value());
  CHECK(degraded_ok);
}

TEST_CASE("Magicsock never promotes a peer from a DERP-relayed Disco Pong") {
  PeerPathState state_after = PeerPathState::DirectActive;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 1024}}, [&] {
    const auto options = test_options();
    const auto key_a = NodePrivate::generate();
    const auto key_b = NodePrivate::generate();
    auto ms_a = make_magicsock(key_a, options);
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      REQUIRE(ms_a->start(sw).has_value());
      ms_a->add_peer(key_b.public_key(), key_b.disco_public_key());

      // Craft a valid Disco Pong with a reachable loopback source and feed it over DERP.
      DiscoTxId tx{};
      tx[0] = 0x42U;
      auto pong = encode_disco_pong(disco_private_for_node(key_b), key_a.disco_public_key(), tx,
                                    to_v6(IpEndpoint{dojio::Ipv4Endpoint::loopback(5555)}));
      REQUIRE(pong.has_value());
      ms_a->handle_derp_packet(key_b.public_key(), std::move(*pong));
      state_after = ms_a->peer_state(key_b.public_key());
      CHECK_FALSE(ms_a->active_endpoint(key_b.public_key()).has_value());
      ms_a->close();
      sw.cancel();
    });
  });
  REQUIRE(run.has_value());
  CHECK(state_after == PeerPathState::NoPath);
}

TEST_CASE("replayed disco control messages are dropped before touching path state") {
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 1024}}, [&] {
    const auto key_a = NodePrivate::generate();
    const auto key_b = NodePrivate::generate();
    const NodePublic pub_b = key_b.public_key();
    auto ms_a = make_magicsock(key_a, test_options());
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      REQUIRE(ms_a->start(sw).has_value());
      ms_a->add_peer(pub_b, key_b.disco_public_key());

      const std::vector<dojio::Ipv6Endpoint> endpoints = {dojio::Ipv6Endpoint::loopback(4321)};
      auto call_me_maybe = encode_disco_call_me_maybe(disco_private_for_node(key_b), key_a.disco_public_key(),
                                                      endpoints, default_resource());
      REQUIRE(call_me_maybe.has_value());
      const PmrVector<std::uint8_t> captured_copy(call_me_maybe->begin(), call_me_maybe->end(), default_resource());
      ms_a->handle_derp_packet(pub_b, std::move(*call_me_maybe));
      const auto first = ms_a->stats();
      CHECK(first.call_me_maybe_received == 1U);
      CHECK(first.disco_replays_dropped == 0U);

      PmrVector<std::uint8_t> replayed(captured_copy.begin(), captured_copy.end(), default_resource());
      ms_a->handle_derp_packet(pub_b, std::move(replayed));
      const auto second = ms_a->stats();
      CHECK(second.call_me_maybe_received == 1U);
      CHECK(second.disco_replays_dropped == 1U);

      auto ping = encode_disco_ping(disco_private_for_node(key_b), key_a.disco_public_key(), pub_b, DiscoTxId{},
                                    default_resource());
      REQUIRE(ping.has_value());
      const PmrVector<std::uint8_t> ping_copy(ping->begin(), ping->end(), default_resource());
      ms_a->handle_derp_packet(pub_b, std::move(*ping));
      const auto third = ms_a->stats();
      CHECK(third.disco_pings_received == 1U);
      CHECK(third.disco_replays_dropped == 1U);

      PmrVector<std::uint8_t> ping_replay(ping_copy.begin(), ping_copy.end(), default_resource());
      ms_a->handle_derp_packet(pub_b, std::move(ping_replay));
      const auto fourth = ms_a->stats();
      CHECK(fourth.disco_pings_received == 1U);
      CHECK(fourth.disco_replays_dropped == 2U);
      ms_a->close();
      sw.cancel();
    });
  });
  REQUIRE(run.has_value());
}
