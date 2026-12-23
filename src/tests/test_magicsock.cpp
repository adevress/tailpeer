#include <doctest/doctest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <unistd.h>
#include <vector>

#include <dojio/fiber.hpp>
#include <dojio/operations.hpp>
#include <fmt/format.h>

#include <tailpeer/client.hpp>
#include <tailpeer/disco.hpp>
#include <tailpeer/magicsock.hpp>
#include <tailpeer/server.hpp>
#include <tailpeer/stun.hpp>

#include "../tailpeer/net_util.hpp"
#include "../tailpeer/portmapper.hpp"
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
  options.disable_portmapper = true;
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
  auto received_by_b = dojio::SharedValue<std::string>::make();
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
      sw.fork([ms_b, received_by_b] {
        while (true) {
          auto packet = ms_b->recv_data();
          if (!packet) {
            return;
          }
          received_by_b->assign(reinterpret_cast<const char*>(packet->payload.data()), packet->payload.size());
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
      REQUIRE(wait_for(sw, [&] { return *received_by_b == "punch"; }, std::chrono::seconds{2}));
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
    dojio::SharedValue<StunServer> stun;
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      auto stun_result = StunServer::start(sw, 0);
      REQUIRE(stun_result.has_value());
      stun = dojio::SharedValue<StunServer>::make(std::move(*stun_result));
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
    dojio::SharedValue<Server> server_holder;
    dojio::SharedValue<Client> client_holder;
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      auto relay = test_support::TestRelay::create(sw);
      REQUIRE(static_cast<bool>(relay));
      ServerOptions server_options;
      server_options.region = relay->region();
      server_options.disable_derp_fallback = disable_derp_fallback;
      auto server_result = Server::start(sw, server_options);
      REQUIRE(server_result.has_value());
      server_holder = dojio::SharedValue<Server>::make(std::move(*server_result));
      auto listener_result = server_holder->listen_tcp(4321);
      REQUIRE(listener_result.has_value());
      auto listener = dojio::SharedValue<Listener>::make(std::move(*listener_result));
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
      client_holder = dojio::SharedValue<Client>::make(std::move(*client_result));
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
    auto held_to_b = dojio::SharedValue<std::vector<MagicsockDerpOutbound>>::make();
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      REQUIRE(ms_a->start(sw).has_value());
      REQUIRE(ms_b->start(sw).has_value());
      ms_a->add_peer(pub_b, key_b.disco_public_key());
      ms_b->add_peer(pub_a, key_a.disco_public_key());
      sw.fork([ms_a, held_to_b] {
        while (true) {
          auto outbound = ms_a->recv_derp_outbound();
          if (!outbound) {
            return;
          }
          held_to_b->push_back(std::move(*outbound));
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

      REQUIRE(wait_for(sw, [&] { return !held_to_b->empty(); }, std::chrono::seconds{2}));
      ms_b->handle_derp_packet(pub_a, std::move(held_to_b->front().payload));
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
    auto b_holder = dojio::SharedValue<MagicsockPtr>::make(ms_b);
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

namespace {

struct TestScopedFd {
  dojio::FileDescriptor fd{};
  explicit TestScopedFd(dojio::FileDescriptor d = {}) noexcept : fd(d) {}
  TestScopedFd(const TestScopedFd&) = delete;
  TestScopedFd& operator=(const TestScopedFd&) = delete;
  ~TestScopedFd() {
    if (fd) {
      static_cast<void>(::close(fd.value()));
    }
  }
};

std::size_t count_open_fds() {
  std::size_t count = 0U;
  std::error_code ec;
  for (const auto& entry : std::filesystem::directory_iterator("/proc/self/fd", ec)) {
    (void)entry;
    count += 1U;
  }
  return count;
}

} // namespace

TEST_CASE("traffic-driven discovery rescues a peer after probe rounds expire to NoPath") {
  bool promoted = false;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 1024}}, [&] {
    const auto key_a = NodePrivate::generate();
    const auto key_b = NodePrivate::generate();
    const NodePublic pub_a = key_a.public_key();
    const NodePublic pub_b = key_b.public_key();

    MagicsockOptions a_opts = test_options();
    a_opts.probe_rounds = 1U;
    a_opts.disco_ping_interval = std::chrono::milliseconds{50};
    auto ms_a = make_magicsock(key_a, a_opts);
    auto ms_b = make_magicsock(key_b, test_options());
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      REQUIRE(ms_a->start(sw).has_value());
      REQUIRE(ms_b->start(sw).has_value());
      ms_a->add_peer(pub_b, key_b.disco_public_key());
      ms_b->add_peer(pub_a, key_a.disco_public_key());

      // Exhaust A's initial probe window with a dead endpoint -> NoPath.
      std::vector<dojio::Ipv6Endpoint> dead{to_v6(IpEndpoint{dojio::Ipv4Endpoint::loopback(9U)})};
      PmrVector<std::uint8_t> fake(default_resource());
      REQUIRE(encode_disco_call_me_maybe_into(fake, ms_b->disco_private(), ms_a->disco_public(), dead).has_value());
      ms_a->handle_derp_packet(pub_b, std::move(fake));
      REQUIRE(ms_a->peer_state(pub_b) == PeerPathState::NoPath);

      // Now connect the DERP signaling pair and send data traffic: Magicsock
      // must re-trigger discovery automatically without an external CallMeMaybe.
      wire_derp_pair(sw, ms_a, pub_a, ms_b, pub_b);
      static_cast<void>(dojio::effio::sleep(std::chrono::milliseconds{60}));
      PmrVector<std::uint8_t> data = {1U, 2U, 3U, 4U};
      ms_a->send_packet(pub_b, std::move(data));

      promoted = wait_for(
          sw,
          [&] {
            return ms_a->peer_state(pub_b) == PeerPathState::DirectActive &&
                   ms_b->peer_state(pub_a) == PeerPathState::DirectActive;
          },
          std::chrono::seconds{5});
      ms_a->close();
      ms_b->close();
      sw.cancel();
    });
  });
  REQUIRE(run.has_value());
  CHECK(promoted);
}

TEST_CASE("mid-session NAT port rebind recovers quickly while still DirectActive") {
  bool roamed_to_new_port = false;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 1024}}, [&] {
    const auto key_a = NodePrivate::generate();
    const auto key_b = NodePrivate::generate();
    const NodePublic pub_a = key_a.public_key();
    const NodePublic pub_b = key_b.public_key();

    MagicsockOptions opts = test_options();
    // Long heartbeat timeout so recovery MUST happen via CallMeMaybe/Ping rather
    // than waiting for heartbeat demotion.
    opts.heartbeat_interval = std::chrono::seconds{10};
    opts.heartbeat_timeout = std::chrono::seconds{30};
    auto ms_a = make_magicsock(key_a, opts);
    auto ms_b1 = make_magicsock(key_b, opts);
    MagicsockPtr ms_b2;
    auto b_holder = dojio::SharedValue<MagicsockPtr>::make(ms_b1);
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      REQUIRE(ms_a->start(sw).has_value());
      REQUIRE(ms_b1->start(sw).has_value());
      ms_a->add_peer(pub_b, key_b.disco_public_key());
      ms_b1->add_peer(pub_a, key_a.disco_public_key());

      sw.fork([ms_a, b_holder, pub_a] {
        while (true) {
          auto out = ms_a->recv_derp_outbound();
          if (!out) {
            return;
          }
          if (MagicsockPtr cur = *b_holder; cur) {
            cur->handle_derp_packet(pub_a, std::move(out->payload));
          }
        }
      });
      sw.fork([ms_b1, ms_a, pub_b] {
        while (true) {
          auto out = ms_b1->recv_derp_outbound();
          if (!out) {
            return;
          }
          ms_a->handle_derp_packet(pub_b, std::move(out->payload));
        }
      });

      ms_a->send_call_me_maybe(pub_b);
      ms_b1->send_call_me_maybe(pub_a);
      REQUIRE(wait_for(
          sw, [&] { return ms_a->peer_state(pub_b) == PeerPathState::DirectActive; }, std::chrono::seconds{5}));
      const auto old_port = ms_b1->udp4_port();
      REQUIRE(old_port.has_value());

      // Simulate B's NAT rebinding to a brand-new UDP port while A is still DirectActive.
      ms_b2 = make_magicsock(key_b, opts);
      REQUIRE(ms_b2->start(sw).has_value());
      const auto new_port4 = ms_b2->udp4_port();
      const auto new_port6 = ms_b2->udp6_port();
      REQUIRE(new_port4.has_value());
      REQUIRE(*new_port4 != *old_port);
      ms_b2->add_peer(pub_a, key_a.disco_public_key());
      *b_holder = ms_b2;
      sw.fork([ms_b2, ms_a, pub_b] {
        while (true) {
          auto out = ms_b2->recv_derp_outbound();
          if (!out) {
            return;
          }
          ms_a->handle_derp_packet(pub_b, std::move(out->payload));
        }
      });
      ms_b1->close();
      ms_b2->send_call_me_maybe(pub_a);

      roamed_to_new_port = wait_for(
          sw,
          [&] {
            const auto ep = ms_a->active_endpoint(pub_b);
            if (!ep.has_value()) {
              return false;
            }
            if (const auto* v4 = std::get_if<dojio::Ipv4Endpoint>(&*ep)) {
              return v4->port == *new_port4;
            }
            if (const auto* v6 = std::get_if<dojio::Ipv6Endpoint>(&*ep)) {
              return new_port6.has_value() && v6->port == *new_port6;
            }
            return false;
          },
          std::chrono::seconds{3});

      // Verify ping-back rate-limiting prevented any ping-ping storm.
      CHECK(ms_a->stats().disco_pings_sent < 200U);
      ms_a->close();
      ms_b2->close();
      sw.cancel();
    });
  });
  REQUIRE(run.has_value());
  CHECK(roamed_to_new_port);
}

TEST_CASE("Client::disco_ping performs a real Disco Ping and reports direct endpoint") {
  bool ping_ok = false;
  bool got_direct_endpoint = false;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 2048}}, [&] {
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      auto relay = test_support::TestRelay::create(sw);
      REQUIRE(static_cast<bool>(relay));
      ServerOptions server_options;
      server_options.region = relay->region();
      auto server_result = Server::start(sw, server_options);
      REQUIRE(server_result.has_value());
      Server server = std::move(*server_result);

      ClientOptions client_options;
      client_options.server = server.tailcat_addr();
      auto client_result = Client::connect(sw, client_options);
      REQUIRE(client_result.has_value());
      Client client = std::move(*client_result);

      auto dp = client.disco_ping(std::chrono::seconds{5});
      REQUIRE(dp.has_value());
      ping_ok = dp->latency >= std::chrono::nanoseconds{0};
      got_direct_endpoint = dp->direct_endpoint.has_value();

      client.close();
      server.close();
      sw.cancel();
    });
  });
  REQUIRE(run.has_value());
  CHECK(ping_ok);
  CHECK(got_direct_endpoint);
}

TEST_CASE("multi-STUN detects MappingVariesByDestIP on symmetric NAT and false on cone NAT") {
  std::optional<bool> cone_varies;
  std::optional<bool> sym_varies;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 1024}}, [&] {
    auto run_probe = [](std::uint16_t port_offset_2, std::optional<bool>& out_varies) {
      TestScopedFd guard1;
      TestScopedFd guard2;
      MagicsockPtr ms;
      dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
        auto fd1 =
            detail::make_socket(dojio::AddressFamily::Inet, dojio::SocketType::Dgram, dojio::SocketProtocol::Udp);
        auto fd2 =
            detail::make_socket(dojio::AddressFamily::Inet, dojio::SocketType::Dgram, dojio::SocketProtocol::Udp);
        REQUIRE(fd1.has_value());
        REQUIRE(fd2.has_value());
        guard1.fd = *fd1;
        guard2.fd = *fd2;
        auto port1 = detail::bind_ipv4_any(*fd1, 0U);
        auto port2 = detail::bind_ipv4_any(*fd2, 0U);
        REQUIRE(port1.has_value());
        REQUIRE(port2.has_value());

        auto serve_stun = [&](dojio::FileDescriptor fd, std::uint16_t offset) {
          sw.fork([fd, offset] {
            while (!dojio::effio::check_cancelled()) {
              PmrVector<std::uint8_t> buf(2048U, default_resource());
              auto recvd = dojio::effio::recv_from(fd, std::move(buf));
              if (!recvd) {
                return;
              }
              const auto pkt =
                  std::span<const std::uint8_t>(recvd->buffer.data(), static_cast<std::size_t>(recvd->size));
              dojio::IpEndpoint reported = recvd->peer;
              if (auto* v4 = std::get_if<dojio::Ipv4Endpoint>(&reported)) {
                v4->port = static_cast<std::uint16_t>(v4->port + offset);
              }
              auto resp = encode_stun_binding_response(pkt, reported, default_resource());
              if (!resp.empty()) {
                static_cast<void>(dojio::effio::send_to(fd, std::move(resp), recvd->peer));
              }
            }
          });
        };
        serve_stun(*fd1, 0U);
        serve_stun(*fd2, port_offset_2);

        MagicsockOptions opts = test_options();
        opts.disable_portmapper = true;
        opts.stun_servers = {dojio::Ipv4Endpoint::loopback(*port1), dojio::Ipv4Endpoint::loopback(*port2)};
        ms = make_magicsock(NodePrivate::generate(), opts);
        REQUIRE(ms->start(sw).has_value());
        REQUIRE(wait_for(sw, [&] { return ms->mapping_varies_by_dest_ip().has_value(); }, std::chrono::seconds{3}));
        out_varies = ms->mapping_varies_by_dest_ip();
        ms->close();
        sw.cancel();
      });
    };
    run_probe(0U, cone_varies);
    run_probe(2U, sym_varies);
  });
  REQUIRE(run.has_value());
  REQUIRE(cone_varies.has_value());
  REQUIRE(sym_varies.has_value());
  CHECK_FALSE(*cone_varies);
  CHECK(*sym_varies);
}

TEST_CASE("hard-NAT Stage-A sequential and Stage-B birthday probing punch without leaking fds") {
  bool punched = false;
  std::uint64_t hard_probes = 0U;
  std::size_t fds_before = 0U;
  std::size_t fds_after = 0U;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 2048}}, [&] {
    fds_before = count_open_fds();
    {
      const auto key_a = NodePrivate::generate();
      const auto key_b = NodePrivate::generate();
      const NodePublic pub_a = key_a.public_key();
      const NodePublic pub_b = key_b.public_key();

      TestScopedFd g1;
      TestScopedFd g2;
      MagicsockPtr ms_a;
      MagicsockPtr ms_b;
      dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
        // Two STUN servers returning port+0 and port+1 so A believes it is behind
        // a symmetric NAT (mapping_varies_by_dest_ip == true).
        auto fd1 =
            detail::make_socket(dojio::AddressFamily::Inet, dojio::SocketType::Dgram, dojio::SocketProtocol::Udp);
        auto fd2 =
            detail::make_socket(dojio::AddressFamily::Inet, dojio::SocketType::Dgram, dojio::SocketProtocol::Udp);
        REQUIRE(fd1.has_value());
        REQUIRE(fd2.has_value());
        g1.fd = *fd1;
        g2.fd = *fd2;
        auto p1 = detail::bind_ipv4_any(*fd1, 0U);
        auto p2 = detail::bind_ipv4_any(*fd2, 0U);
        REQUIRE(p1.has_value());
        REQUIRE(p2.has_value());

        auto serve_stun = [&](dojio::FileDescriptor fd, std::uint16_t offset) {
          sw.fork([fd, offset] {
            while (!dojio::effio::check_cancelled()) {
              PmrVector<std::uint8_t> buf(2048U, default_resource());
              auto recvd = dojio::effio::recv_from(fd, std::move(buf));
              if (!recvd) {
                return;
              }
              const auto pkt =
                  std::span<const std::uint8_t>(recvd->buffer.data(), static_cast<std::size_t>(recvd->size));
              dojio::IpEndpoint reported = recvd->peer;
              if (auto* v4 = std::get_if<dojio::Ipv4Endpoint>(&reported)) {
                v4->port = static_cast<std::uint16_t>(v4->port + offset);
              }
              auto resp = encode_stun_binding_response(pkt, reported, default_resource());
              if (!resp.empty()) {
                static_cast<void>(dojio::effio::send_to(fd, std::move(resp), recvd->peer));
              }
            }
          });
        };
        serve_stun(*fd1, 0U);
        serve_stun(*fd2, 1U);

        MagicsockOptions opts_a = test_options();
        opts_a.disable_portmapper = true;
        opts_a.probe_rounds = 2U;
        opts_a.probe_interval = std::chrono::milliseconds{20};
        opts_a.birthday_probe_sockets = 16U;
        opts_a.birthday_probe_window = std::chrono::milliseconds{400};
        opts_a.hard_nat_probe_cooldown = std::chrono::milliseconds{100};
        opts_a.stun_servers = {dojio::Ipv4Endpoint::loopback(*p1), dojio::Ipv4Endpoint::loopback(*p2)};

        MagicsockOptions opts_b = test_options();
        opts_b.disable_portmapper = true;

        ms_a = make_magicsock(key_a, opts_a);
        ms_b = make_magicsock(key_b, opts_b);
        REQUIRE(ms_a->start(sw).has_value());
        REQUIRE(ms_b->start(sw).has_value());
        ms_a->add_peer(pub_b, key_b.disco_public_key());
        ms_b->add_peer(pub_a, key_a.disco_public_key());

        REQUIRE(
            wait_for(sw, [&] { return ms_a->mapping_varies_by_dest_ip().value_or(false); }, std::chrono::seconds{3}));

        // Advertise B's real port minus 2 so standard probing misses, triggering
        // Stage-A sequential port prediction (+1..+8) -> hits B's actual port!
        const auto real_b_port = ms_b->udp4_port();
        REQUIRE(real_b_port.has_value());
        REQUIRE(*real_b_port > 2U);
        const std::uint16_t shifted_port = static_cast<std::uint16_t>(*real_b_port - 2U);
        std::vector<dojio::Ipv6Endpoint> shifted{to_v6(IpEndpoint{dojio::Ipv4Endpoint::loopback(shifted_port)})};
        PmrVector<std::uint8_t> cmm(default_resource());
        REQUIRE(encode_disco_call_me_maybe_into(cmm, ms_b->disco_private(), ms_a->disco_public(), shifted).has_value());
        ms_a->handle_derp_packet(pub_b, std::move(cmm));

        punched = wait_for(
            sw, [&] { return ms_a->peer_state(pub_b) == PeerPathState::DirectActive; }, std::chrono::seconds{5});
        hard_probes = ms_a->stats().hard_nat_probes_sent;

        ms_a->close();
        ms_b->close();
        sw.cancel();
      });
    }
    fds_after = count_open_fds();
  });
  REQUIRE(run.has_value());
  CHECK(punched);
  CHECK(hard_probes >= 1U);
  CHECK(fds_after == fds_before);
}

TEST_CASE("UPnP location validator enforces strict gateway-IP SSRF pinning") {
  const auto gw = dojio::Ipv4Endpoint::parse("192.168.1.1", 0U);
  REQUIRE(gw.has_value());

  const auto valid = detail::validate_upnp_location("http://192.168.1.1:5000/rootDesc.xml", gw->address);
  REQUIRE(valid.has_value());
  CHECK(valid->host_ip == gw->address);
  CHECK(valid->port == 5000U);
  CHECK(valid->path == "/rootDesc.xml");

  // Off-gateway IP, cloud metadata IP, DNS hostname, HTTPS, userinfo, CRLF, port 0 all rejected.
  CHECK_FALSE(detail::validate_upnp_location("http://192.168.1.2:5000/rootDesc.xml", gw->address).has_value());
  CHECK_FALSE(detail::validate_upnp_location("http://169.254.169.254:80/latest/meta-data/", gw->address).has_value());
  CHECK_FALSE(detail::validate_upnp_location("http://router.local:5000/rootDesc.xml", gw->address).has_value());
  CHECK_FALSE(detail::validate_upnp_location("https://192.168.1.1:5000/rootDesc.xml", gw->address).has_value());
  CHECK_FALSE(detail::validate_upnp_location("http://192.168.1.1@10.0.0.1:5000/x", gw->address).has_value());
  CHECK_FALSE(detail::validate_upnp_location("http://192.168.1.1:5000/x\r\nHost: evil", gw->address).has_value());
  CHECK_FALSE(detail::validate_upnp_location("http://192.168.1.1:0/rootDesc.xml", gw->address).has_value());
}

TEST_CASE("PortMapper maps UDP ports via mock PCP, NAT-PMP, and UPnP IGD gateways") {
  bool pcp_ok = false;
  bool pcp_bad_nonce_rejected = false;
  bool pmp_ok = false;
  bool upnp_ok = false;

  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 1024}}, [&] {
    const std::uint32_t loopback_ip = dojio::Ipv4Endpoint::loopback(0U).address;
    const auto public_ip = dojio::Ipv4Endpoint::parse("198.51.100.77", 0U);
    REQUIRE(public_ip.has_value());

    // 1. Mock PCP gateway: first sends a spoofed bad-nonce response (must be ignored),
    //    then a valid PCP MAP response.
    {
      TestScopedFd guard;
      dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
        auto fd = detail::make_socket(dojio::AddressFamily::Inet, dojio::SocketType::Dgram, dojio::SocketProtocol::Udp);
        REQUIRE(fd.has_value());
        guard.fd = *fd;
        auto port = detail::bind_ipv4_any(*fd, 0U);
        REQUIRE(port.has_value());

        sw.fork([fd = *fd, pub = public_ip->address] {
          PmrVector<std::uint8_t> buf(512U, default_resource());
          auto recvd = dojio::effio::recv_from(fd, std::move(buf));
          if (!recvd || recvd->size < 60U) {
            return;
          }
          const auto& req = recvd->buffer;
          if (req[0] != 2U || req[1] != 1U) {
            return;
          }
          // First reply with corrupted nonce (byte 24 flipped).
          PmrVector<std::uint8_t> bad(60U, std::uint8_t{0}, default_resource());
          bad[0] = 2U;
          bad[1] = 0x81U;
          bad[3] = 0U;
          bad[6] = 0x0EU;
          bad[7] = 0x10U; // lifetime 3600
          std::memcpy(bad.data() + 24U, req.data() + 24U, 12U);
          bad[24] ^= 0xFFU;
          bad[36] = 17U;
          bad[40] = req[40];
          bad[41] = req[41];
          bad[42] = 0xAFU;
          bad[43] = 0xC8U; // ext port 45000
          bad[54] = 0xFFU;
          bad[55] = 0xFFU;
          bad[56] = static_cast<std::uint8_t>((pub >> 24U) & 0xFFU);
          bad[57] = static_cast<std::uint8_t>((pub >> 16U) & 0xFFU);
          bad[58] = static_cast<std::uint8_t>((pub >> 8U) & 0xFFU);
          bad[59] = static_cast<std::uint8_t>(pub & 0xFFU);
          static_cast<void>(dojio::effio::send_to(fd, std::move(bad), recvd->peer));

          // Second reply with valid nonce and ext port 45001.
          PmrVector<std::uint8_t> good(60U, std::uint8_t{0}, default_resource());
          good[0] = 2U;
          good[1] = 0x81U;
          good[3] = 0U;
          good[6] = 0x0EU;
          good[7] = 0x10U;
          std::memcpy(good.data() + 24U, req.data() + 24U, 12U);
          good[36] = 17U;
          good[40] = req[40];
          good[41] = req[41];
          good[42] = 0xAFU;
          good[43] = 0xC9U; // ext port 45001
          good[54] = 0xFFU;
          good[55] = 0xFFU;
          good[56] = static_cast<std::uint8_t>((pub >> 24U) & 0xFFU);
          good[57] = static_cast<std::uint8_t>((pub >> 16U) & 0xFFU);
          good[58] = static_cast<std::uint8_t>((pub >> 8U) & 0xFFU);
          good[59] = static_cast<std::uint8_t>(pub & 0xFFU);
          static_cast<void>(dojio::effio::send_to(fd, std::move(good), recvd->peer));
        });

        detail::PortMapperOptions opts;
        opts.disable_upnp = true;
        opts.test_gateway = detail::GatewayInfo{loopback_ip, loopback_ip};
        opts.pxp_port = *port;
        opts.probe_timeout = std::chrono::milliseconds{400};
        auto mapped = detail::create_or_renew_port_mapping(41641U, 41641U, opts);
        REQUIRE(mapped.has_value());
        pcp_ok = mapped->protocol == detail::PortMapProtocol::Pcp && mapped->external.address == public_ip->address;
        // Must have accepted port 45001 (valid nonce), NOT 45000 (corrupted nonce).
        pcp_bad_nonce_rejected = mapped->external.port == 45001U;
        sw.cancel();
      });
    }

    // 2. Mock NAT-PMP gateway (ignores PCP v2, answers NAT-PMP v0 op 0 + op 1).
    {
      TestScopedFd guard;
      dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
        auto fd = detail::make_socket(dojio::AddressFamily::Inet, dojio::SocketType::Dgram, dojio::SocketProtocol::Udp);
        REQUIRE(fd.has_value());
        guard.fd = *fd;
        auto port = detail::bind_ipv4_any(*fd, 0U);
        REQUIRE(port.has_value());

        sw.fork([fd = *fd, pub = public_ip->address] {
          while (!dojio::effio::check_cancelled()) {
            PmrVector<std::uint8_t> buf(256U, default_resource());
            auto recvd = dojio::effio::recv_from(fd, std::move(buf));
            if (!recvd || recvd->size < 2U) {
              return;
            }
            const auto& req = recvd->buffer;
            if (req[0] != 0U) {
              // Return PCP UNSUPP_VERSION so PCP fails fast.
              PmrVector<std::uint8_t> err(24U, std::uint8_t{0}, default_resource());
              err[0] = 2U;
              err[1] = 0x81U;
              err[3] = 1U;
              static_cast<void>(dojio::effio::send_to(fd, std::move(err), recvd->peer));
              continue;
            }
            if (req[1] == 0U) {
              PmrVector<std::uint8_t> resp(12U, std::uint8_t{0}, default_resource());
              resp[0] = 0U;
              resp[1] = 128U;
              resp[8] = static_cast<std::uint8_t>((pub >> 24U) & 0xFFU);
              resp[9] = static_cast<std::uint8_t>((pub >> 16U) & 0xFFU);
              resp[10] = static_cast<std::uint8_t>((pub >> 8U) & 0xFFU);
              resp[11] = static_cast<std::uint8_t>(pub & 0xFFU);
              static_cast<void>(dojio::effio::send_to(fd, std::move(resp), recvd->peer));
            } else if (req[1] == 1U && recvd->size >= 12U) {
              PmrVector<std::uint8_t> resp(16U, std::uint8_t{0}, default_resource());
              resp[0] = 0U;
              resp[1] = 129U;
              resp[8] = req[4];
              resp[9] = req[5];
              resp[10] = 0xB3U;
              resp[11] = 0xB0U; // ext port 46000
              resp[14] = 0x0EU;
              resp[15] = 0x10U; // lifetime 3600
              static_cast<void>(dojio::effio::send_to(fd, std::move(resp), recvd->peer));
            }
          }
        });

        detail::PortMapperOptions opts;
        opts.disable_upnp = true;
        opts.test_gateway = detail::GatewayInfo{loopback_ip, loopback_ip};
        opts.pxp_port = *port;
        opts.probe_timeout = std::chrono::milliseconds{250};
        auto mapped = detail::create_or_renew_port_mapping(41642U, 41642U, opts);
        REQUIRE(mapped.has_value());
        pmp_ok = mapped->protocol == detail::PortMapProtocol::NatPmp &&
                 mapped->external.address == public_ip->address && mapped->external.port == 46000U;
        sw.cancel();
      });
    }

    // 3. Mock UPnP IGD gateway (SSDP + HTTP rootDesc.xml + SOAP AddPortMapping + GetExternalIPAddress).
    {
      TestScopedFd g_pxp;
      TestScopedFd g_ssdp;
      TestScopedFd g_http;
      dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
        auto pxp_fd =
            detail::make_socket(dojio::AddressFamily::Inet, dojio::SocketType::Dgram, dojio::SocketProtocol::Udp);
        auto ssdp_fd =
            detail::make_socket(dojio::AddressFamily::Inet, dojio::SocketType::Dgram, dojio::SocketProtocol::Udp);
        auto http_fd =
            detail::make_socket(dojio::AddressFamily::Inet, dojio::SocketType::Stream, dojio::SocketProtocol::Tcp);
        REQUIRE(pxp_fd.has_value());
        REQUIRE(ssdp_fd.has_value());
        REQUIRE(http_fd.has_value());
        g_pxp.fd = *pxp_fd;
        g_ssdp.fd = *ssdp_fd;
        g_http.fd = *http_fd;
        const int one = 1;
        ::setsockopt(http_fd->value(), SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        auto pxp_port = detail::bind_ipv4_any(*pxp_fd, 0U);
        auto ssdp_port = detail::bind_ipv4_any(*ssdp_fd, 0U);
        auto http_port = detail::bind_ipv4_any(*http_fd, 0U);
        REQUIRE(pxp_port.has_value());
        REQUIRE(ssdp_port.has_value());
        REQUIRE(http_port.has_value());
        REQUIRE(dojio::effio::listen(*http_fd, 8).has_value());

        // SSDP responder returning LOCATION pinned to 127.0.0.1:<http_port>.
        sw.fork([fd = *ssdp_fd, hport = *http_port] {
          while (!dojio::effio::check_cancelled()) {
            PmrVector<std::uint8_t> buf(1024U, default_resource());
            auto recvd = dojio::effio::recv_from(fd, std::move(buf));
            if (!recvd) {
              return;
            }
            const std::string reply = fmt::format("HTTP/1.1 200 OK\r\n"
                                                  "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"
                                                  "LOCATION: http://127.0.0.1:{}/rootDesc.xml\r\n\r\n",
                                                  hport);
            static_cast<void>(dojio::effio::send_to(fd, detail::bytes_from_string(reply), recvd->peer));
          }
        });

        // Minimal HTTP/SOAP responder for rootDesc.xml, AddPortMapping, and GetExternalIPAddress.
        sw.fork([fd = *http_fd] {
          while (!dojio::effio::check_cancelled()) {
            auto accepted = dojio::effio::accept(fd);
            if (!accepted) {
              return;
            }
            TestScopedFd conn{accepted->fd};
            PmrVector<std::uint8_t> req_buf(4096U, default_resource());
            auto n = detail::read_some(conn.fd, req_buf);
            if (!n || *n == 0U) {
              continue;
            }
            const std::string_view req(reinterpret_cast<const char*>(req_buf.data()), static_cast<std::size_t>(*n));
            std::string body;
            if (req.find("GET /rootDesc.xml") != std::string_view::npos) {
              body = "<root><device><serviceList><service>"
                     "<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>"
                     "<controlURL>/ctl/IPConn</controlURL>"
                     "</service></serviceList></device></root>";
            } else if (req.find("AddPortMapping") != std::string_view::npos) {
              body = "<s:Envelope><s:Body><u:AddPortMappingResponse/></s:Body></s:Envelope>";
            } else if (req.find("GetExternalIPAddress") != std::string_view::npos) {
              body = "<s:Envelope><s:Body><u:GetExternalIPAddressResponse>"
                     "<NewExternalIPAddress>198.51.100.77</NewExternalIPAddress>"
                     "</u:GetExternalIPAddressResponse></s:Body></s:Envelope>";
            }
            const std::string http_resp =
                fmt::format("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.size(), body);
            static_cast<void>(detail::write_all(conn.fd, http_resp));
          }
        });

        detail::PortMapperOptions opts;
        opts.disable_upnp = false;
        opts.test_gateway = detail::GatewayInfo{loopback_ip, loopback_ip};
        opts.pxp_port = *pxp_port;
        opts.test_ssdp_target = dojio::Ipv4Endpoint::loopback(*ssdp_port);
        opts.probe_timeout = std::chrono::milliseconds{100};
        opts.http_timeout = std::chrono::milliseconds{1000};
        auto mapped = detail::create_or_renew_port_mapping(41643U, 47000U, opts);
        REQUIRE(mapped.has_value());
        upnp_ok = mapped->protocol == detail::PortMapProtocol::UpnpIgd &&
                  mapped->external.address == public_ip->address && mapped->external.port == 47000U;
        sw.cancel();
      });
    }
  });
  REQUIRE(run.has_value());
  CHECK(pcp_ok);
  CHECK(pcp_bad_nonce_rejected);
  CHECK(pmp_ok);
  CHECK(upnp_ok);
}
