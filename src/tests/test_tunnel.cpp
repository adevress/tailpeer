#include <doctest/doctest.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <deque>
#include <memory>
#include <memory_resource>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <dojio/fiber.hpp>

#include <tailpeer/client.hpp>
#include <tailpeer/server.hpp>

#include "../tailpeer/tunnel.hpp"
#include "test_relay_fixture.hpp"

using namespace tailpeer;

namespace {

dojio::SharedValue<detail::TunnelListener> make_test_listener(std::uint16_t port) {
  return dojio::SharedValue<detail::TunnelListener>::make(port);
}

constexpr std::size_t k_transfer_chunk = 16U * 1024U;
constexpr std::size_t k_transfer_total = 256U * 1024U;

std::vector<std::byte> make_pattern(std::size_t size) {
  std::vector<std::byte> out(size);
  for (std::size_t i = 0; i < size; ++i) {
    out[i] = static_cast<std::byte>((i * 31U + 7U) % 251U);
  }
  return out;
}

void echo_session(TcpStream stream) {
  std::vector<std::byte> buffer(16 * 1024);
  while (true) {
    auto read = stream.read(buffer);
    if (!read || *read == 0) {
      static_cast<void>(stream.close_write());
      return;
    }
    if (!stream.write(std::span<const std::byte>(buffer.data(), static_cast<std::size_t>(*read)))) {
      stream.close();
      return;
    }
  }
}

class DirectLink : public detail::PacketTransport {
public:
  void set_peer(const std::shared_ptr<std::weak_ptr<detail::TunnelSession>>& peer) { peer_ = peer; }
  void set_capture(std::shared_ptr<std::vector<std::vector<std::uint8_t>>> capture) { capture_ = std::move(capture); }
  [[nodiscard]] Result<void> send_packet(PmrVector<std::uint8_t> payload) override {
    if (capture_) {
      capture_->emplace_back(payload.begin(), payload.end());
    }
    if (peer_) {
      if (auto session = peer_->lock()) {
        session->handle_payload(std::move(payload));
      }
    }
    return {};
  }
  void close() override {}

private:
  std::shared_ptr<std::weak_ptr<detail::TunnelSession>> peer_;
  std::shared_ptr<std::vector<std::vector<std::uint8_t>>> capture_;
};

/// Lossy queue link: queues packets to the peer and a pump fiber delivers them
/// with the configured drop/reorder/duplicate pattern.
class LossyLink : public detail::PacketTransport {
public:
  struct Config {
    std::uint32_t drop_every = 0;
    bool reorder = false;
    std::uint32_t duplicate_every = 0;
  };

  LossyLink(std::shared_ptr<std::weak_ptr<detail::TunnelSession>> peer, Config config)
      : peer_(std::move(peer)), config_(config) {}

  [[nodiscard]] Result<void> send_packet(PmrVector<std::uint8_t> payload) override {
    counter_ += 1U;
    if (config_.drop_every != 0 && counter_ % config_.drop_every == 0U) {
      return {};
    }
    queue_.push_back(PmrVector<std::uint8_t>(payload.begin(), payload.end()));
    return {};
  }
  void close() override { queue_.clear(); }

  void pump() {
    if (queue_.empty()) {
      return;
    }
    std::vector<PmrVector<std::uint8_t>> batch;
    while (!queue_.empty()) {
      batch.push_back(std::move(queue_.front()));
      queue_.pop_front();
    }
    if (config_.reorder && batch.size() > 1U) {
      std::reverse(batch.begin(), batch.end());
    }
    std::vector<PmrVector<std::uint8_t>> ready;
    for (auto& packet : batch) {
      delivered_ += 1U;
      ready.push_back(std::move(packet));
      if (config_.duplicate_every != 0 && (delivered_ % config_.duplicate_every) == 0U && !ready.back().empty()) {
        ready.push_back(ready.back());
      }
    }
    if (auto session = peer_->lock()) {
      for (auto& packet : ready) {
        session->handle_payload(std::move(packet));
      }
    }
  }

private:
  std::shared_ptr<std::weak_ptr<detail::TunnelSession>> peer_;
  Config config_;
  std::deque<PmrVector<std::uint8_t>> queue_;
  std::uint32_t counter_ = 0;
  std::uint32_t delivered_ = 0;
};

} // namespace

TEST_CASE("loopback DERP tunnel supports ping and TCP echo") {
  bool echoed_ok = false;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 2048}}, [&] {
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      auto relay = test_support::TestRelay::create(sw);
      REQUIRE(static_cast<bool>(relay));
      ServerOptions server_options;
      server_options.region = relay->region();
      auto server_result = Server::start(sw, server_options);
      REQUIRE(server_result.has_value());
      Server server = std::move(*server_result);
      auto listener_result = server.listen_tcp(1234);
      REQUIRE(listener_result.has_value());
      auto listener = dojio::SharedValue<Listener>::make(std::move(*listener_result));
      dojio::effio::Switch* sw_ptr = &sw;
      sw_ptr->fork([listener, sw_ptr] {
        while (true) {
          auto accepted = listener->accept_tcp();
          if (!accepted) {
            return;
          }
          sw_ptr->fork([stream = std::move(*accepted)]() mutable { echo_session(std::move(stream)); });
        }
      });

      ClientOptions client_options;
      client_options.server = server.tailcat_addr();
      auto client_result = Client::connect(sw, client_options);
      REQUIRE(client_result.has_value());
      Client client = std::move(*client_result);
      auto ping = client.ping();
      REQUIRE(ping.has_value());
      auto stream_result = client.dial_tcp_port(1234);
      REQUIRE(stream_result.has_value());
      TcpStream stream = std::move(*stream_result);
      const std::string hello = "hello";
      std::vector<std::byte> bytes(hello.size());
      std::memcpy(bytes.data(), hello.data(), hello.size());
      REQUIRE(stream.write(bytes).has_value());
      REQUIRE(stream.close_write().has_value());
      std::string echoed;
      std::vector<std::byte> buffer(64);
      while (true) {
        auto read = stream.read(buffer);
        REQUIRE(read.has_value());
        if (*read == 0) {
          break;
        }
        echoed.append(reinterpret_cast<const char*>(buffer.data()), static_cast<std::size_t>(*read));
      }
      echoed_ok = echoed == "hello";
      stream.close();
      client.close();
      server.close();
      sw.cancel();
    });
  });
  REQUIRE(run.has_value());
  CHECK(echoed_ok);
}

TEST_CASE("client recovers from a relay PeerGone without a stale session") {
  std::string second_echo;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 2048}}, [&] {
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      auto relay = test_support::TestRelay::create(sw);
      REQUIRE(static_cast<bool>(relay));
      ServerOptions server_options;
      server_options.region = relay->region();
      auto server_result = Server::start(sw, server_options);
      REQUIRE(server_result.has_value());
      Server server = std::move(*server_result);
      auto listener_result = server.listen_tcp(1234);
      REQUIRE(listener_result.has_value());
      auto listener = dojio::SharedValue<Listener>::make(std::move(*listener_result));
      dojio::effio::Switch* sw_ptr = &sw;
      sw_ptr->fork([listener, sw_ptr] {
        while (true) {
          auto accepted = listener->accept_tcp();
          if (!accepted) {
            return;
          }
          sw_ptr->fork([stream = std::move(*accepted)]() mutable { echo_session(std::move(stream)); });
        }
      });

      ClientOptions client_options;
      client_options.server = server.tailcat_addr();
      auto client_result = Client::connect(sw, client_options);
      REQUIRE(client_result.has_value());
      Client client = std::move(*client_result);

      auto exchange = [&](const std::string& text) -> Result<std::string> {
        auto stream_result = client.dial_tcp_port(1234);
        if (!stream_result) {
          return tl::unexpected(stream_result.error());
        }
        TcpStream stream = std::move(*stream_result);
        std::vector<std::byte> bytes(text.size());
        std::memcpy(bytes.data(), text.data(), text.size());
        auto wrote = stream.write(bytes);
        if (!wrote) {
          return tl::unexpected(wrote.error());
        }
        static_cast<void>(stream.close_write());
        std::string echoed;
        std::vector<std::byte> buffer(64);
        while (true) {
          auto read = stream.read(buffer);
          if (!read) {
            return tl::unexpected(read.error());
          }
          if (*read == 0) {
            break;
          }
          echoed.append(reinterpret_cast<const char*>(buffer.data()), static_cast<std::size_t>(*read));
        }
        stream.close();
        return echoed;
      };

      auto first = exchange("one");
      REQUIRE(first.has_value());
      CHECK(*first == "one");

      // Drop the server session and tell the client the server peer is gone.
      REQUIRE(relay->connections().size() >= 1U);
      relay->send_peer_gone(server.public_key(), 0U);
      for (int i = 0; i < 50; ++i) {
        static_cast<void>(dojio::effio::sleep(std::chrono::milliseconds{10}));
      }
      auto second = exchange("two");
      REQUIRE(second.has_value());
      second_echo = *second;
      client.close();
      server.close();
      sw.cancel();
    });
  });
  REQUIRE(run.has_value());
  CHECK(second_echo == "two");
}

namespace {

void run_transfer_test(LossyLink::Config config_a, LossyLink::Config config_b, bool& ok, bool& completed) {
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 2048}}, [&] {
    const auto expected = make_pattern(k_transfer_total);
    const auto key_a = NodePrivate::generate();
    const auto key_b = NodePrivate::generate();
    const auto psk = PresharedKey::generate();
    auto holder_a = std::make_shared<std::weak_ptr<detail::TunnelSession>>();
    auto holder_b = std::make_shared<std::weak_ptr<detail::TunnelSession>>();
    auto link_a = std::make_shared<LossyLink>(holder_b, config_a);
    auto link_b = std::make_shared<LossyLink>(holder_a, config_b);
    auto session_a = std::make_shared<detail::TunnelSession>(*link_a, key_a, key_b.public_key(), psk);
    auto session_b = std::make_shared<detail::TunnelSession>(*link_b, key_b, key_a.public_key(), psk);
    *holder_a = session_a;
    *holder_b = session_b;
    auto listener = make_test_listener(1234);
    session_b->register_listener(1234, listener);
    struct TransferState {
      std::vector<std::byte> received;
      bool writer_done = false;
      bool reader_done = false;
      bool completed = false;
      bool ok = false;
    };
    auto state = dojio::SharedValue<TransferState>::make();
    auto expected_shared = dojio::SharedValue<std::vector<std::byte>>::make(expected);

    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      dojio::effio::Switch* sw_ptr = &sw;
      sw.fork([link_a, link_b, session_a, session_b, state, sw_ptr] {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{20};
        while (!state->writer_done && std::chrono::steady_clock::now() < deadline) {
          link_a->pump();
          link_b->pump();
          session_a->tick();
          session_b->tick();
          if (!dojio::effio::sleep(std::chrono::milliseconds{2})) {
            break;
          }
        }
        sw_ptr->cancel();
      });
      sw.fork([listener, state] {
        auto accepted = listener->accept_tcp();
        if (!accepted) {
          return;
        }
        TcpStream stream = std::move(*accepted);
        std::vector<std::byte> buffer(k_transfer_chunk);
        while (true) {
          auto read = stream.read(buffer);
          if (!read || *read == 0) {
            break;
          }
          state->received.insert(state->received.end(), buffer.begin(),
                                 buffer.begin() + static_cast<std::ptrdiff_t>(*read));
        }
        state->reader_done = true;
      });
      sw.fork([session_a, expected_shared, state] {
        auto stream_result = session_a->open_tcp(1234);
        if (!stream_result) {
          return;
        }
        TcpStream stream = std::move(*stream_result);
        std::size_t offset = 0;
        while (offset < expected_shared->size()) {
          std::size_t count = std::min(k_transfer_chunk, expected_shared->size() - offset);
          auto wrote = stream.write(std::span<const std::byte>(expected_shared->data() + offset, count));
          if (!wrote) {
            break;
          }
          offset += count;
          if (!dojio::effio::sleep(std::chrono::milliseconds{1})) {
            break;
          }
        }
        static_cast<void>(stream.close_write());
        while (!state->reader_done) {
          if (!dojio::effio::sleep(std::chrono::milliseconds{2})) {
            break;
          }
        }
        state->writer_done = true;
      });
      sw.fork([state, expected_shared, sw_ptr] {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{25};
        while (!state->reader_done && std::chrono::steady_clock::now() < deadline) {
          if (!dojio::effio::sleep(std::chrono::milliseconds{5})) {
            break;
          }
        }
        state->completed = state->reader_done;
        state->ok = state->received == *expected_shared;
        sw_ptr->cancel();
      });
    });
    completed = state->completed;
    ok = state->ok;
  });
  REQUIRE(run.has_value());
}

} // namespace

TEST_CASE("reliable tunnel stream survives packet loss") {
  bool ok = false;
  bool completed = false;
  run_transfer_test(LossyLink::Config{.drop_every = 5}, LossyLink::Config{}, ok, completed);
  CHECK(completed);
  CHECK(ok);
}

TEST_CASE("reliable tunnel stream survives reordering and duplicates") {
  bool ok = false;
  bool completed = false;
  run_transfer_test(LossyLink::Config{.reorder = true, .duplicate_every = 5}, LossyLink::Config{}, ok, completed);
  CHECK(completed);
  CHECK(ok);
}

TEST_CASE("tunnel frames fit the tunnel MTU") {
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 512}}, [&] {
    const auto key_a = NodePrivate::generate();
    const auto key_b = NodePrivate::generate();
    const auto psk = PresharedKey::generate();
    auto captured = std::make_shared<std::vector<std::vector<std::uint8_t>>>();
    auto peer_a = std::make_shared<std::weak_ptr<detail::TunnelSession>>();
    auto peer_b = std::make_shared<std::weak_ptr<detail::TunnelSession>>();
    auto link_a = std::make_shared<DirectLink>();
    auto link_b = std::make_shared<DirectLink>();
    link_a->set_peer(peer_b);
    link_a->set_capture(captured);
    link_b->set_peer(peer_a);
    auto session_a = std::make_shared<detail::TunnelSession>(*link_a, key_a, key_b.public_key(), psk);
    auto session_b = std::make_shared<detail::TunnelSession>(*link_b, key_b, key_a.public_key(), psk);
    *peer_a = session_a;
    *peer_b = session_b;
    auto listener = make_test_listener(1234);
    session_b->register_tcp_listener(1234, listener);
    auto stream_result = session_a->open_tcp(1234);
    REQUIRE(stream_result.has_value());
    TcpStream stream = std::move(*stream_result);
    std::vector<std::byte> payload(k_transfer_chunk, std::byte{0x42});
    REQUIRE(stream.write(payload).has_value());
    REQUIRE(captured->size() >= 3U);
    CHECK(session_a->handshake_complete());
    CHECK(session_b->handshake_complete());
    std::size_t largest = 0;
    for (const auto& packet : *captured) {
      largest = std::max(largest, packet.size());
    }
    CHECK(largest <= detail::k_max_udp_datagram);
    CHECK(largest > detail::k_max_udp_datagram / 2U);
    session_a->close();
    session_b->close();
  });
  REQUIRE(run.has_value());
}

TEST_CASE("a recreated tunnel session resynchronises the peer replay window") {
  std::string received;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 1024}}, [&] {
    const auto key_a = NodePrivate::generate();
    const auto key_b = NodePrivate::generate();
    const auto psk = PresharedKey::generate();
    auto server_holder = std::make_shared<std::weak_ptr<detail::TunnelSession>>();
    auto peer_a = std::make_shared<std::weak_ptr<detail::TunnelSession>>();
    auto link_b = std::make_shared<DirectLink>();
    link_b->set_peer(peer_a);
    auto server = std::make_shared<detail::TunnelSession>(*link_b, key_b, key_a.public_key(), psk);
    auto server_listener = make_test_listener(1234);
    server->register_tcp_listener(1234, server_listener);
    *server_holder = server;
    auto received_shared = dojio::SharedValue<std::string>::make();
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      sw.fork([server_listener, received_shared] {
        for (int i = 0; i < 2; ++i) {
          auto accepted = server_listener->accept_tcp();
          if (!accepted) {
            continue;
          }
          TcpStream stream = std::move(*accepted);
          std::vector<std::byte> buffer(64);
          auto read = stream.read(buffer);
          if (read && *read > 0) {
            received_shared->append(reinterpret_cast<const char*>(buffer.data()), static_cast<std::size_t>(*read));
          }
        }
      });
      auto client1_link = std::make_shared<DirectLink>();
      client1_link->set_peer(server_holder);
      auto client1 = std::make_shared<detail::TunnelSession>(*client1_link, key_a, key_b.public_key(), psk);
      *peer_a = client1;
      auto stream1 = client1->open_tcp(1234);
      REQUIRE(stream1.has_value());
      const std::string one = "one";
      std::vector<std::byte> bytes1(one.size());
      std::memcpy(bytes1.data(), one.data(), one.size());
      REQUIRE(stream1->write(bytes1).has_value());
      while (received_shared->size() < 3U) {
        if (!dojio::effio::sleep(std::chrono::milliseconds{5})) {
          break;
        }
      }
      client1->close();
      auto client2_link = std::make_shared<DirectLink>();
      client2_link->set_peer(server_holder);
      auto client2 = std::make_shared<detail::TunnelSession>(*client2_link, key_a, key_b.public_key(), psk);
      *peer_a = client2;
      auto stream2 = client2->open_tcp(1234);
      REQUIRE(stream2.has_value());
      const std::string two = "two";
      std::vector<std::byte> bytes2(two.size());
      std::memcpy(bytes2.data(), two.data(), two.size());
      REQUIRE(stream2->write(bytes2).has_value());
      while (received_shared->size() < 6U) {
        if (!dojio::effio::sleep(std::chrono::milliseconds{5})) {
          break;
        }
      }
      client2->close();
      server->close();
      sw.cancel();
    });
    received = *received_shared;
  });
  REQUIRE(run.has_value());
  CHECK(received == "onetwo");
}

TEST_CASE("a forged tunnel epoch cannot reset replay protection") {
  std::vector<std::string> datagrams;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 1024}}, [&] {
    const auto key_a = NodePrivate::generate();
    const auto key_b = NodePrivate::generate();
    const auto psk = PresharedKey::generate();
    auto captured = std::make_shared<std::vector<std::vector<std::uint8_t>>>();
    auto server_holder = std::make_shared<std::weak_ptr<detail::TunnelSession>>();
    auto peer_a = std::make_shared<std::weak_ptr<detail::TunnelSession>>();
    auto link_b = std::make_shared<DirectLink>();
    link_b->set_peer(peer_a);
    auto server = std::make_shared<detail::TunnelSession>(*link_b, key_b, key_a.public_key(), psk);
    auto server_listener = make_test_listener(1234);
    server->register_udp_listener(1234, server_listener);
    *server_holder = server;

    auto link_a = std::make_shared<DirectLink>();
    link_a->set_peer(server_holder);
    link_a->set_capture(captured);
    auto client = std::make_shared<detail::TunnelSession>(*link_a, key_a, key_b.public_key(), psk);
    *peer_a = client;

    auto shared_datagrams = dojio::SharedValue<std::vector<std::string>>::make();
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      sw.fork([server_listener, shared_datagrams] {
        auto accepted = server_listener->accept_udp();
        if (!accepted) {
          return;
        }
        UdpFlow flow = std::move(*accepted);
        std::vector<std::byte> buffer(64);
        while (true) {
          auto got = flow.receive(buffer);
          if (!got) {
            return;
          }
          shared_datagrams->emplace_back(reinterpret_cast<const char*>(buffer.data()), static_cast<std::size_t>(*got));
        }
      });
      auto flow_result = client->open_udp(1234);
      REQUIRE(flow_result.has_value());
      UdpFlow flow = std::move(*flow_result);
      auto send = [&](const std::string& text) {
        std::vector<std::byte> bytes(text.size());
        std::memcpy(bytes.data(), text.data(), text.size());
        return flow.send(bytes);
      };
      REQUIRE(send("x").has_value());
      REQUIRE(send("y").has_value());
      const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{3};
      while (shared_datagrams->size() < 2U && std::chrono::steady_clock::now() < deadline) {
        static_cast<void>(dojio::effio::sleep(std::chrono::milliseconds{5}));
      }
      REQUIRE(shared_datagrams->size() == 2U);
      CHECK((*shared_datagrams)[0] == "x");
      CHECK((*shared_datagrams)[1] == "y");

      // Locate the WireGuard Type-4 datagram packets ("x" and "y") after Type-1,
      // SessionHello, and OpenUdp.
      REQUIRE(captured->size() >= 5U);
      const auto& x_packet = (*captured)[3];
      REQUIRE(x_packet.size() > 16U);
      CHECK(x_packet[0] == 4U);
      // Tampering with receiver_index or counter must fail without resetting replay.
      auto forged_idx = x_packet;
      forged_idx[4] = static_cast<std::uint8_t>(forged_idx[4] ^ 0x01U);
      server->handle_payload(PmrVector<std::uint8_t>(forged_idx.begin(), forged_idx.end()));
      auto forged_ctr = x_packet;
      forged_ctr[8] = static_cast<std::uint8_t>(forged_ctr[8] ^ 0x01U);
      server->handle_payload(PmrVector<std::uint8_t>(forged_ctr.begin(), forged_ctr.end()));
      // Exact replay of the authenticated Type-4 packet must be rejected.
      server->handle_payload(PmrVector<std::uint8_t>(x_packet.begin(), x_packet.end()));

      REQUIRE(send("z").has_value());
      const auto deadline2 = std::chrono::steady_clock::now() + std::chrono::seconds{3};
      while (shared_datagrams->size() < 3U && std::chrono::steady_clock::now() < deadline2) {
        static_cast<void>(dojio::effio::sleep(std::chrono::milliseconds{5}));
      }
      REQUIRE(shared_datagrams->size() == 3U);
      CHECK((*shared_datagrams)[2] == "z");
      client->close();
      server->close();
      sw.cancel();
    });
    datagrams = *shared_datagrams;
  });
  REQUIRE(run.has_value());
}

TEST_CASE("a relay PeerGone NotHere during bootstrap keeps a queued dial pending") {
  std::string echoed;
  bool dial_failed = false;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 2048}}, [&] {
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      auto relay = test_support::TestRelay::create(sw);
      REQUIRE(static_cast<bool>(relay));
      const auto server_key = NodePrivate::generate();
      const auto psk = PresharedKey::generate();
      ConnInfo info;
      info.server_public = server_key.public_key();
      info.server_disco_public = server_key.disco_public_key();
      info.preshared_key = psk;
      info.region_id = relay->region().region_id;
      info.region.push_back(relay->region());

      auto server_holder = dojio::SharedValue<std::optional<Server>>::make(std::nullopt);
      dojio::effio::Switch* sw_ptr = &sw;
      sw_ptr->fork([relay, server_key, psk, server_holder, sw_ptr] {
        for (int i = 0; i < 20; ++i) {
          relay->send_peer_gone(server_key.public_key(), 1U);
          static_cast<void>(dojio::effio::sleep(std::chrono::milliseconds{10}));
        }
        static_cast<void>(dojio::effio::sleep(std::chrono::milliseconds{100}));
        ServerOptions server_options;
        server_options.key = server_key;
        server_options.preshared_key = psk;
        server_options.region = relay->region();
        auto started = Server::start(*sw_ptr, server_options);
        if (!started) {
          return;
        }
        server_holder->emplace(std::move(*started));
        auto listener_result = (*server_holder)->listen_tcp(1234);
        if (!listener_result) {
          return;
        }
        auto listener = dojio::SharedValue<Listener>::make(std::move(*listener_result));
        sw_ptr->fork([listener, sw_ptr] {
          while (true) {
            auto accepted = listener->accept_tcp();
            if (!accepted) {
              return;
            }
            sw_ptr->fork([stream = std::move(*accepted)]() mutable { echo_session(std::move(stream)); });
          }
        });
      });

      ClientOptions client_options;
      client_options.server = Addr{info.to_addr()};
      auto client_result = Client::connect(sw, client_options);
      REQUIRE(client_result.has_value());
      Client client = std::move(*client_result);
      auto stream_result = client.dial_tcp_port(1234);
      if (!stream_result) {
        dial_failed = true;
      } else {
        TcpStream stream = std::move(*stream_result);
        const std::string one = "one";
        std::vector<std::byte> bytes(one.size());
        std::memcpy(bytes.data(), one.data(), one.size());
        REQUIRE(stream.write(bytes).has_value());
        static_cast<void>(stream.close_write());
        std::vector<std::byte> buffer(64);
        while (true) {
          auto read = stream.read(buffer);
          if (!read) {
            break;
          }
          if (*read == 0) {
            break;
          }
          echoed.append(reinterpret_cast<const char*>(buffer.data()), static_cast<std::size_t>(*read));
        }
        stream.close();
      }
      client.close();
      if (server_holder->has_value()) {
        (*server_holder)->close();
      }
      sw.cancel();
    });
  });
  REQUIRE(run.has_value());
  CHECK_FALSE(dial_failed);
  CHECK(echoed == "one");
}

TEST_CASE("a replayed packet from a retired session epoch is rejected") {
  bool retired = false;
  bool replayed_open = false;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 512}}, [&] {
    const auto key_a = NodePrivate::generate();
    const auto key_b = NodePrivate::generate();
    const auto psk = PresharedKey::generate();
    auto server_holder = std::make_shared<std::weak_ptr<detail::TunnelSession>>();
    auto peer_a = std::make_shared<std::weak_ptr<detail::TunnelSession>>();
    auto link_b = std::make_shared<DirectLink>();
    link_b->set_peer(peer_a);
    auto server = std::make_shared<detail::TunnelSession>(*link_b, key_b, key_a.public_key(), psk);
    auto listener = make_test_listener(1234);
    server->register_listener(1234, listener);
    *server_holder = server;

    auto captured = std::make_shared<std::vector<std::vector<std::uint8_t>>>();
    auto link_a1 = std::make_shared<DirectLink>();
    link_a1->set_peer(server_holder);
    link_a1->set_capture(captured);
    auto client1 = std::make_shared<detail::TunnelSession>(*link_a1, key_a, key_b.public_key(), psk);
    *peer_a = client1;
    auto stream1 = client1->open_tcp(1234);
    REQUIRE(stream1.has_value());
    auto accepted1 = listener->accept_tcp();
    REQUIRE(accepted1.has_value());
    REQUIRE(captured->size() >= 3U);
    const std::uint64_t old_epoch = client1->send_epoch();
    const auto old_initiation = (*captured)[0];
    const auto old_open_packet = (*captured)[2];

    // A recreated session with the same keys/PSK completes a new WireGuard
    // handshake, adopts a new epoch, and retires the old one.
    auto link_a2 = std::make_shared<DirectLink>();
    link_a2->set_peer(server_holder);
    auto client2 = std::make_shared<detail::TunnelSession>(*link_a2, key_a, key_b.public_key(), psk);
    *peer_a = client2;
    auto stream2 = client2->open_tcp(1234);
    REQUIRE(stream2.has_value());
    auto accepted2 = listener->accept_tcp();
    REQUIRE(accepted2.has_value());
    retired = server->is_retired_epoch(old_epoch);

    // Replaying both the old WireGuard initiation (stale TAI64N timestamp) and
    // the old Type-4 OpenTcp packet (wiped receiver_index) must not create a stream.
    server->handle_payload(PmrVector<std::uint8_t>(old_initiation.begin(), old_initiation.end()));
    server->handle_payload(PmrVector<std::uint8_t>(old_open_packet.begin(), old_open_packet.end()));
    auto replay_accept = dojio::SharedValue<std::optional<Result<TcpStream>>>::make(std::nullopt);
    auto replay_wait =
        dojio::effio::with_timeout(std::chrono::milliseconds{80}, [listener, replay_accept]() -> Result<void> {
          *replay_accept = listener->accept_tcp();
          return {};
        });
    replayed_open = replay_wait.has_value() && replay_accept->has_value() && (*replay_accept)->has_value();
    client1->close();
    client2->close();
    server->close();
  });
  REQUIRE(run.has_value());
  CHECK(retired);
  CHECK_FALSE(replayed_open);
}

TEST_CASE("client reconnects to the relay after a transient relay drop") {
  bool second_ping_ok = false;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 1024}}, [&] {
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      auto relay = test_support::TestRelay::create(sw);
      REQUIRE(static_cast<bool>(relay));
      ServerOptions server_options;
      server_options.region = relay->region();
      auto server_result = Server::start(sw, server_options);
      REQUIRE(server_result.has_value());
      Server server = std::move(*server_result);
      auto listener_result = server.listen_tcp(1234);
      REQUIRE(listener_result.has_value());
      auto listener = dojio::SharedValue<Listener>::make(std::move(*listener_result));
      dojio::effio::Switch* sw_ptr = &sw;
      sw_ptr->fork([listener, sw_ptr] {
        while (true) {
          auto accepted = listener->accept_tcp();
          if (!accepted) {
            return;
          }
          sw_ptr->fork([stream = std::move(*accepted)]() mutable { echo_session(std::move(stream)); });
        }
      });
      ClientOptions client_options;
      client_options.server = server.tailcat_addr();
      auto client_result = Client::connect(sw, client_options);
      REQUIRE(client_result.has_value());
      Client client = std::move(*client_result);
      REQUIRE(client.ping().has_value());

      relay->disconnect_all();
      static_cast<void>(dojio::effio::sleep(std::chrono::milliseconds{100}));
      auto second = client.ping(std::chrono::seconds{15});
      second_ping_ok = second.has_value();
      client.close();
      server.close();
      sw.cancel();
    });
  });
  REQUIRE(run.has_value());
  CHECK(second_ping_ok);
}

TEST_CASE("TunnelSession rejects reflected packets without resetting active streams") {
  bool stream_survived = false;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 512}}, [&] {
    const auto key_a = NodePrivate::generate();
    const auto key_b = NodePrivate::generate();
    const auto psk = PresharedKey::generate();

    auto link_a = std::make_shared<DirectLink>();
    auto link_b = std::make_shared<DirectLink>();
    auto capture_a = std::make_shared<std::vector<std::vector<std::uint8_t>>>();
    link_a->set_capture(capture_a);
    auto peer_a = std::make_shared<std::weak_ptr<detail::TunnelSession>>();
    auto peer_b = std::make_shared<std::weak_ptr<detail::TunnelSession>>();
    link_a->set_peer(peer_b);
    link_b->set_peer(peer_a);

    auto session_a = std::make_shared<detail::TunnelSession>(*link_a, key_a, key_b.public_key(), psk);
    auto session_b = std::make_shared<detail::TunnelSession>(*link_b, key_b, key_a.public_key(), psk);
    *peer_a = session_a;
    *peer_b = session_b;

    auto listener = make_test_listener(1234);
    session_b->register_tcp_listener(1234, listener);

    auto stream_a = session_a->open_tcp(1234);
    REQUIRE(stream_a.has_value());
    auto stream_b = listener->accept_tcp();
    REQUIRE(stream_b.has_value());
    REQUIRE(!capture_a->empty());

    // Reflect every packet Peer A sent (WireGuard Type-1 initiation and Type-4
    // transport packets) straight back to Peer A. Because Noise_IKpsk2 binds
    // MAC1/static keys and asymmetric send/receive keys, Peer A must drop them
    // and keep its active stream intact.
    for (const auto& reflected : *capture_a) {
      session_a->handle_payload(PmrVector<std::uint8_t>(reflected.begin(), reflected.end()));
    }
    CHECK(session_a->active_streams() == 1U);

    const std::array<std::byte, 4> msg = {std::byte{'o'}, std::byte{'k'}, std::byte{'!'}, std::byte{'\n'}};
    REQUIRE(stream_b->write(msg).has_value());
    std::array<std::byte, 8> buf{};
    auto n = stream_a->read(buf);
    REQUIRE(n.has_value());
    stream_survived = (*n == msg.size());

    session_a->close();
    session_b->close();
  });
  REQUIRE(run.has_value());
  CHECK(stream_survived);
}

TEST_CASE("TunnelStream ignores 0-byte DataSeq and handles overlapping out-of-order segments") {
  bool ok = false;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 512}}, [&] {
    const auto key_a = NodePrivate::generate();
    const auto key_b = NodePrivate::generate();
    const auto psk = PresharedKey::generate();

    auto link_a = std::make_shared<DirectLink>();
    auto link_b = std::make_shared<DirectLink>();
    auto peer_a = std::make_shared<std::weak_ptr<detail::TunnelSession>>();
    auto peer_b = std::make_shared<std::weak_ptr<detail::TunnelSession>>();
    link_a->set_peer(peer_b);
    link_b->set_peer(peer_a);

    auto session_a = std::make_shared<detail::TunnelSession>(*link_a, key_a, key_b.public_key(), psk);
    auto session_b = std::make_shared<detail::TunnelSession>(*link_b, key_b, key_a.public_key(), psk);
    *peer_a = session_a;
    *peer_b = session_b;

    auto listener = make_test_listener(2000);
    session_b->register_tcp_listener(2000, listener);
    auto client_stream = session_a->open_tcp(2000);
    REQUIRE(client_stream.has_value());
    auto server_stream = listener->accept_tcp();
    REQUIRE(server_stream.has_value());

    // Inject a 0-byte DataSeq frame directly via send_frame; must not trigger EOF.
    const std::uint32_t stream_id = (key_a.public_key() < key_b.public_key() ? 0x80000000U : 0U) | 1U;
    detail::TunnelFrame empty_data;
    empty_data.type = detail::TunnelFrameType::DataSeq;
    empty_data.id = stream_id;
    empty_data.payload = {0, 0, 0, 0, 0, 0, 0, 0}; // seq = 0, len = 0
    session_a->send_frame(empty_data);

    // Send overlapping out-of-order segments: seq=5..10 ("world") then seq=0..7 ("hellowo").
    detail::TunnelFrame ooo;
    ooo.type = detail::TunnelFrameType::DataSeq;
    ooo.id = stream_id;
    ooo.payload = {0, 0, 0, 0, 0, 0, 0, 5, 'w', 'o', 'r', 'l', 'd'};
    session_a->send_frame(ooo);

    detail::TunnelFrame first;
    first.type = detail::TunnelFrameType::DataSeq;
    first.id = stream_id;
    first.payload = {0, 0, 0, 0, 0, 0, 0, 0, 'h', 'e', 'l', 'l', 'o', 'w', 'o'};
    session_a->send_frame(first);

    std::string received;
    std::array<std::byte, 16> buf{};
    while (received.size() < 10U) {
      auto n = server_stream->read(buf);
      REQUIRE(n.has_value());
      REQUIRE(*n > 0U);
      received.append(reinterpret_cast<const char*>(buf.data()), static_cast<std::size_t>(*n));
    }
    ok = (received == "helloworld");

    session_a->close();
    session_b->close();
  });
  REQUIRE(run.has_value());
  CHECK(ok);
}

TEST_CASE("Client rejects insecure non-loopback address and zero PSK by default, and exits cleanly on Switch cancel") {
  bool rejected_insecure = false;
  bool rejected_zero_psk = false;
  bool switch_cancel_exited = false;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 1024}}, [&] {
    // 1. Reject non-loopback insecure_for_tests relay embedded in tc address.
    {
      const auto srv = NodePrivate::generate();
      ConnInfo info;
      info.server_public = srv.public_key();
      info.server_disco_public = srv.disco_public_key();
      info.preshared_key = PresharedKey::generate();
      DerpRegion reg;
      reg.region_id = 1;
      DerpNode node;
      node.host_name = "198.51.100.10";
      node.ipv4 = "198.51.100.10";
      node.derp_port = 443;
      node.insecure_for_tests = true;
      reg.nodes.push_back(node);
      info.region.push_back(reg);

      dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
        ClientOptions opts;
        opts.server = Addr{info.to_addr()};
        auto res = Client::connect(sw, opts);
        rejected_insecure = !res.has_value();
      });
    }
    // 2. Reject an address with a zero/missing PSK unconditionally.
    {
      const auto srv = NodePrivate::generate();
      ConnInfo info;
      info.server_public = srv.public_key();
      info.server_disco_public = srv.disco_public_key();
      info.region_id = 1;
      dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
        ClientOptions opts;
        opts.server = Addr{info.to_addr()};
        auto res = Client::connect(sw, opts);
        rejected_zero_psk = !res.has_value();
      });
    }
    // 3. Cancelling parent Switch without calling client.close() / server.close()
    //    must terminate all background fibers cleanly without busy-spinning.
    {
      dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
        auto relay = test_support::TestRelay::create(sw);
        REQUIRE(static_cast<bool>(relay));
        ServerOptions server_options;
        server_options.region = relay->region();
        auto server_result = Server::start(sw, server_options);
        REQUIRE(server_result.has_value());
        Server server = std::move(*server_result);
        // Also verify TCP and UDP listeners on the same port coexist independently.
        auto tcp_l = server.listen_tcp(4444);
        auto udp_l = server.listen_udp(4444);
        REQUIRE(tcp_l.has_value());
        REQUIRE(udp_l.has_value());

        ClientOptions client_options;
        client_options.server = server.tailcat_addr();
        auto client_result = Client::connect(sw, client_options);
        REQUIRE(client_result.has_value());
        Client client = std::move(*client_result);
        REQUIRE(client.ping().has_value());

        // Cancel switch FIRST before destructors/close(); fibers must exit cleanly.
        sw.cancel();
        switch_cancel_exited = true;
      });
    }
  });
  REQUIRE(run.has_value());
  CHECK(rejected_insecure);
  CHECK(rejected_zero_psk);
  CHECK(switch_cancel_exited);
}

TEST_CASE("Server allow_client blocks unlisted clients and permits allowed clients") {
  bool denied_blocked = false;
  bool allowed_ok = false;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 2048}}, [&] {
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      auto relay = test_support::TestRelay::create(sw);
      REQUIRE(static_cast<bool>(relay));
      ServerOptions server_options;
      server_options.region = relay->region();
      auto server_result = Server::start(sw, server_options);
      REQUIRE(server_result.has_value());
      Server server = std::move(*server_result);

      const auto allowed_key = NodePrivate::generate();
      const auto denied_key = NodePrivate::generate();
      server.allow_client(allowed_key.public_key(), true);

      ClientOptions denied_opts;
      denied_opts.server = server.tailcat_addr();
      denied_opts.key = denied_key;
      dojio::effio::Switch::run([&](dojio::effio::Switch& child_sw) {
        dojio::effio::Switch* child_ptr = &child_sw;
        child_sw.fork([child_ptr] {
          if (dojio::effio::sleep(std::chrono::milliseconds{300})) {
            child_ptr->cancel();
          }
        });
        auto denied_client = Client::connect(child_sw, denied_opts);
        denied_blocked = !denied_client.has_value();
        child_sw.cancel();
      });

      ClientOptions allowed_opts;
      allowed_opts.server = server.tailcat_addr();
      allowed_opts.key = allowed_key;
      auto allowed_client = Client::connect(sw, allowed_opts);
      REQUIRE(allowed_client.has_value());
      allowed_ok = allowed_client->ping(std::chrono::seconds{2}).has_value();
      allowed_client->close();

      server.close();
      sw.cancel();
    });
  });
  REQUIRE(run.has_value());
  CHECK(denied_blocked);
  CHECK(allowed_ok);
}

TEST_CASE("WireGuard Noise_IKpsk2 session supports live rekey without dropping streams and rejects impersonators") {
  bool rekey_stream_ok = false;
  bool impersonator_rejected = false;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 1024}}, [&] {
    const auto key_a = NodePrivate::generate();
    const auto key_b = NodePrivate::generate();
    const auto eve_key = NodePrivate::generate();
    const auto psk = PresharedKey::generate();

    auto link_a = std::make_shared<DirectLink>();
    auto link_b = std::make_shared<DirectLink>();
    auto peer_a = std::make_shared<std::weak_ptr<detail::TunnelSession>>();
    auto peer_b = std::make_shared<std::weak_ptr<detail::TunnelSession>>();
    link_a->set_peer(peer_b);
    link_b->set_peer(peer_a);

    auto session_a = std::make_shared<detail::TunnelSession>(*link_a, key_a, key_b.public_key(), psk);
    auto session_b = std::make_shared<detail::TunnelSession>(*link_b, key_b, key_a.public_key(), psk);
    *peer_a = session_a;
    *peer_b = session_b;

    auto listener = make_test_listener(3333);
    session_b->register_tcp_listener(3333, listener);

    auto stream_a = session_a->open_tcp(3333);
    REQUIRE(stream_a.has_value());
    auto stream_b = listener->accept_tcp();
    REQUIRE(stream_b.has_value());
    REQUIRE(session_a->handshake_complete());
    REQUIRE(session_b->handshake_complete());

    const std::uint32_t idx_before = session_a->local_receiver_index();
    const std::uint64_t hs_before = session_a->handshake_count();

    // Send first message before rekey.
    const std::string part1 = "before-rekey:";
    std::vector<std::byte> b1(part1.size());
    std::memcpy(b1.data(), part1.data(), part1.size());
    REQUIRE(stream_a->write(b1).has_value());

    // Trigger live WireGuard Noise_IKpsk2 rekey: keys & receiver indices rotate,
    // while active streams stay open without reset.
    session_a->rekey();
    CHECK(session_a->handshake_count() > hs_before);
    CHECK(session_a->local_receiver_index() != idx_before);
    CHECK(session_a->active_streams() == 1U);
    CHECK(session_b->active_streams() == 1U);

    // Eve has the same PSK but a different static key: her WireGuard initiation
    // must be rejected by session_b without disrupting the session.
    auto eve_hs = WireGuardHandshake::create_initiator(eve_key, key_b.public_key(), psk, 0xCAFEU);
    REQUIRE(eve_hs.has_value());
    auto eve_init = eve_hs->create_initiation();
    REQUIRE(eve_init.has_value());
    const std::uint64_t b_hs_before_eve = session_b->handshake_count();
    session_b->handle_payload(std::move(*eve_init));
    impersonator_rejected = (session_b->handshake_count() == b_hs_before_eve);

    // Send second message after rekey on the exact same TCP stream.
    const std::string part2 = "after-rekey";
    std::vector<std::byte> b2(part2.size());
    std::memcpy(b2.data(), part2.data(), part2.size());
    REQUIRE(stream_a->write(b2).has_value());
    REQUIRE(stream_a->close_write().has_value());

    std::string combined;
    std::array<std::byte, 64> buf{};
    while (true) {
      auto n = stream_b->read(buf);
      REQUIRE(n.has_value());
      if (*n == 0U) {
        break;
      }
      combined.append(reinterpret_cast<const char*>(buf.data()), static_cast<std::size_t>(*n));
    }
    rekey_stream_ok = (combined == "before-rekey:after-rekey");

    session_a->close();
    session_b->close();
  });
  REQUIRE(run.has_value());
  CHECK(rekey_stream_ok);
  CHECK(impersonator_rejected);
}

TEST_CASE("TunnelSession recovers from dropped handshake initiation and dropped OpenTcp via tick") {
  bool recovered = false;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 1024}}, [&] {
    const auto key_a = NodePrivate::generate();
    const auto key_b = NodePrivate::generate();
    const auto psk = PresharedKey::generate();

    struct DropFirstNLink : public detail::PacketTransport {
      std::shared_ptr<std::weak_ptr<detail::TunnelSession>> peer;
      std::uint32_t drop_index_1 = 0;
      std::uint32_t drop_index_2 = 0;
      std::uint32_t count = 0;
      [[nodiscard]] Result<void> send_packet(PmrVector<std::uint8_t> payload) override {
        count += 1U;
        if (count == drop_index_1 || count == drop_index_2) {
          return {};
        }
        if (peer) {
          if (auto session = peer->lock()) {
            session->handle_payload(std::move(payload));
          }
        }
        return {};
      }
    };

    auto peer_a = std::make_shared<std::weak_ptr<detail::TunnelSession>>();
    auto peer_b = std::make_shared<std::weak_ptr<detail::TunnelSession>>();
    auto link_a = std::make_shared<DropFirstNLink>();
    link_a->peer = peer_b;
    // Packet 1 = initial WireGuard Type-1 initiation; Packet 4 = initial OpenTcp.
    link_a->drop_index_1 = 1U;
    link_a->drop_index_2 = 4U;
    auto link_b = std::make_shared<DirectLink>();
    link_b->set_peer(peer_a);

    auto session_a = std::make_shared<detail::TunnelSession>(*link_a, key_a, key_b.public_key(), psk);
    auto session_b = std::make_shared<detail::TunnelSession>(*link_b, key_b, key_a.public_key(), psk);
    *peer_a = session_a;
    *peer_b = session_b;

    auto listener = make_test_listener(4444);
    session_b->register_tcp_listener(4444, listener);

    auto stream_a = session_a->open_tcp(4444);
    REQUIRE(stream_a.has_value());
    // Packet 1 (Type-1) was dropped, so handshake is not complete yet.
    CHECK_FALSE(session_a->handshake_complete());

    auto recovered_shared = dojio::SharedValue<bool>::make(false);
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      dojio::effio::Switch* sw_ptr = &sw;
      sw.fork([session_a, session_b, recovered_shared, sw_ptr] {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{5};
        while (!*recovered_shared && std::chrono::steady_clock::now() < deadline) {
          session_a->tick();
          session_b->tick();
          if (!dojio::effio::sleep(std::chrono::milliseconds{25})) {
            break;
          }
        }
        sw_ptr->cancel();
      });
      auto accepted = listener->accept_tcp();
      if (accepted) {
        const std::string ping = "ok";
        std::vector<std::byte> bytes(ping.size());
        std::memcpy(bytes.data(), ping.data(), ping.size());
        if (stream_a->write(bytes).has_value()) {
          std::array<std::byte, 16> buf{};
          auto n = accepted->read(buf);
          if (n && *n == 2U && std::memcmp(buf.data(), "ok", 2U) == 0) {
            *recovered_shared = true;
          }
        }
      }
      sw.cancel();
    });
    recovered = *recovered_shared;
    session_a->close();
    session_b->close();
  });
  REQUIRE(run.has_value());
  CHECK(recovered);
}
