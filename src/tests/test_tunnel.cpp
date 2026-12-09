#include <doctest/doctest.h>

#include <algorithm>
#include <chrono>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include <dojio/dojio_memory.hpp>
#include <dojio/ring_engine.hpp>
#include <tailpeer/client.hpp>
#include <tailpeer/server.hpp>

#include "test_relay_fixture.hpp"

using namespace tailpeer;

namespace {

struct TestRun {
  bool done = false;
  bool timed_out = false;
  Result<Addr> server_addr = tl::unexpected(make_error(ErrorOpcode::Timeout, "not started"));
  Result<PingResult> ping = tl::unexpected(make_error(ErrorOpcode::Timeout, "not started"));
  Result<std::string> echoed = tl::unexpected(make_error(ErrorOpcode::Timeout, "not started"));
  std::shared_ptr<Client> client;

  void finish(dojio::RingEngine& ring) {
    done = true;
    ring.request_stop();
  }
};

/// Dials port 1234, writes `text` and reports the echoed bytes (the echo server
/// in the tests below reads once and writes them back).
void echo_round_trip(const std::shared_ptr<Client>& client, std::string text,
                     std::function<void(dojio::RingEngine&, Result<std::string>)> done) {
  client->dial_tcp_port(1234, [text = std::move(text), done = std::move(done)](dojio::RingEngine& ring,
                                                                               Result<TcpStream> stream) mutable {
    if (!stream) {
      done(ring, tl::unexpected(stream.error()));
      return;
    }
    auto bytes = std::vector<std::byte>(text.size());
    std::transform(text.begin(), text.end(), bytes.begin(), [](char c) { return static_cast<std::byte>(c); });
    TcpStream connection = *stream;
    connection.write(std::move(bytes),
                     [connection, done = std::move(done)](
                         dojio::RingEngine& r, Result<dojio::WriteResult<std::vector<std::byte>>> wrote) mutable {
                       if (!wrote) {
                         done(r, tl::unexpected(wrote.error()));
                         return;
                       }
                       connection.read(std::vector<std::byte>(64),
                                       [connection, done = std::move(done)](
                                           dojio::RingEngine& r2,
                                           Result<dojio::ReadResult<std::vector<std::byte>>> read_result) mutable {
                                         if (!read_result) {
                                           done(r2, tl::unexpected(read_result.error()));
                                           return;
                                         }
                                         auto data = std::move(read_result->buffer);
                                         data.resize(static_cast<std::size_t>(read_result->size));
                                         std::string echoed;
                                         for (const auto byte : data) {
                                           echoed.push_back(static_cast<char>(byte));
                                         }
                                         done(r2, echoed);
                                       });
                     });
  });
}

/// Reads once and echoes the bytes back, then half-closes.
void echo_handler(dojio::RingEngine&, std::uint16_t, TcpStream stream) {
  stream.read(std::vector<std::byte>(64),
              [stream](dojio::RingEngine& ring, Result<dojio::ReadResult<std::vector<std::byte>>> result) mutable {
                if (!result) {
                  stream.close();
                  return;
                }
                (void)ring;
                auto data = std::move(result->buffer);
                data.resize(static_cast<std::size_t>(result->size));
                stream.write(std::move(data),
                             [stream](dojio::RingEngine&, Result<dojio::WriteResult<std::vector<std::byte>>>) mutable {
                               stream.close_write([](dojio::RingEngine&, Result<void>) {});
                             });
              });
}

} // namespace

TEST_CASE("loopback DERP tunnel supports ping and TCP echo") {
  auto engine_result = dojio::RingEngine::create();
  REQUIRE(engine_result.has_value());
  auto engine = std::move(*engine_result);

  auto run = std::make_shared<TestRun>();

  auto relay = test_support::TestRelay::create(*engine);
  REQUIRE(relay != nullptr);

  ServerOptions server_options;
  server_options.region = relay->region();
  server_options.allow_plaintext_relay = true;
  auto server_result = Server::create(*engine, server_options);
  REQUIRE(server_result.has_value());
  auto server = std::move(*server_result);

  server->set_on_tcp([run](dojio::RingEngine&, std::uint16_t, TcpStream stream) {
    auto buffer = std::vector<std::byte>(64);
    stream.read(std::move(buffer),
                [run, stream](dojio::RingEngine& r, Result<dojio::ReadResult<std::vector<std::byte>>> result) mutable {
                  if (!result) {
                    run->echoed = tl::unexpected(result.error());
                    run->finish(r);
                    return;
                  }
                  auto data = std::move(result->buffer);
                  data.resize(static_cast<std::size_t>(result->size));
                  stream.write(std::move(data),
                               [run, stream](dojio::RingEngine& r2,
                                             Result<dojio::WriteResult<std::vector<std::byte>>> write_result) mutable {
                                 if (!write_result) {
                                   run->echoed = tl::unexpected(write_result.error());
                                   run->finish(r2);
                                   return;
                                 }
                                 stream.close_write([run](dojio::RingEngine& r3, Result<void>) {
                                   run->echoed = std::string("hello");
                                   run->finish(r3);
                                 });
                               });
                });
  });

  server->start([run, server = server.get()](dojio::RingEngine& ring, Result<Addr> addr) {
    run->server_addr = addr;
    if (!addr) {
      run->finish(ring);
      return;
    }
    ClientOptions client_options;
    client_options.server = *addr;
    client_options.allow_plaintext_relay = true;
    auto client_result = Client::create(ring, client_options);
    if (!client_result) {
      run->ping = tl::unexpected(client_result.error());
      run->finish(ring);
      return;
    }
    auto client = std::shared_ptr<Client>(std::move(*client_result));
    run->client = client;
    client->ping([run, client](dojio::RingEngine& r, Result<PingResult> ping) {
      run->ping = ping;
      if (!ping) {
        run->finish(r);
        return;
      }
      client->dial_tcp_port(1234, [run](dojio::RingEngine& r2, Result<TcpStream> stream) {
        if (!stream) {
          run->echoed = tl::unexpected(stream.error());
          run->finish(r2);
          return;
        }
        auto data =
            std::vector<std::byte>{std::byte{'h'}, std::byte{'e'}, std::byte{'l'}, std::byte{'l'}, std::byte{'o'}};
        stream->write(std::move(data), [run, stream = *stream](
                                           dojio::RingEngine& r3,
                                           Result<dojio::WriteResult<std::vector<std::byte>>> write_result) mutable {
          if (!write_result) {
            run->echoed = tl::unexpected(write_result.error());
            run->finish(r3);
            return;
          }
          auto buffer = std::vector<std::byte>(64);
          stream.read(std::move(buffer),
                      [run, stream](dojio::RingEngine& r4,
                                    Result<dojio::ReadResult<std::vector<std::byte>>> read_result) mutable {
                        if (!read_result) {
                          run->echoed = tl::unexpected(read_result.error());
                          run->finish(r4);
                          return;
                        }
                        auto bytes = std::move(read_result->buffer);
                        bytes.resize(static_cast<std::size_t>(read_result->size));
                        std::string text;
                        for (const auto byte : bytes) {
                          text.push_back(static_cast<char>(byte));
                        }
                        run->echoed = text;
                        run->finish(r4);
                      });
        });
      });
    });
  });

  engine->submit(dojio::Timer{std::chrono::seconds(10)},
                 [run](dojio::RingEngine& ring, dojio::Result<dojio::TimeoutResult>) {
                   if (!run->done) {
                     run->timed_out = true;
                     run->finish(ring);
                   }
                 });
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(12);
  while (!run->done && std::chrono::steady_clock::now() < deadline) {
    engine->process(dojio::RingEngine::ProcessMode::WaitOnce);
  }

  CHECK(run->done);
  REQUIRE(run->server_addr.has_value());
  REQUIRE(run->ping.has_value());
  REQUIRE(run->echoed.has_value());
  CHECK(*run->echoed == "hello");
}

TEST_CASE("client recovers from a relay PeerGone without a stale session") {
  auto engine_result = dojio::RingEngine::create();
  REQUIRE(engine_result.has_value());
  auto engine = std::move(*engine_result);

  auto run = std::make_shared<TestRun>();
  auto relay = test_support::TestRelay::create(*engine);
  REQUIRE(relay != nullptr);
  ServerOptions server_options;
  server_options.region = relay->region();
  server_options.allow_plaintext_relay = true;
  auto server_result = Server::create(*engine, server_options);
  REQUIRE(server_result.has_value());
  auto server = std::move(*server_result);
  server->set_on_tcp(echo_handler);

  server->start([run](dojio::RingEngine& ring, Result<Addr> addr) {
    run->server_addr = addr;
    if (!addr) {
      run->finish(ring);
      return;
    }
    ClientOptions client_options;
    client_options.server = *addr;
    client_options.allow_plaintext_relay = true;
    auto client_result = Client::create(ring, client_options);
    if (!client_result) {
      run->ping = tl::unexpected(client_result.error());
      run->finish(ring);
      return;
    }
    run->client = std::shared_ptr<Client>(std::move(*client_result));
  });

  // After PeerGone the client drops its data-plane TunnelSession (no direct path
  // is active in this test) and re-runs only the Meow control handshake on the
  // *same* relay connection. `dial_tcp_port` is issued in the window where
  // `ready_ == false`, so it queues and is served by the recreated session in
  // on_meowed(); the fresh session epoch resynchronises the server's replay
  // window.
  int round = 0;
  std::function<void(dojio::RingEngine&, Result<std::string>)> first_done =
      [&run, &relay, &round](dojio::RingEngine& r, Result<std::string> echoed) {
        if (!echoed || *echoed != "one") {
          run->echoed = echoed;
          run->finish(r);
          return;
        }
        auto info = run->server_addr->parse();
        if (!info) {
          run->echoed = tl::unexpected(info.error());
          run->finish(r);
          return;
        }
        // Regression: the client must announce itself as the relay home
        // connection (NotePreferred) once the DERP handshake completes.
        CHECK(!relay->connections().empty());
        CHECK(relay->connections().front()->note_preferred_received());
        relay->send_peer_gone(info->server_public);
        // The outer loop waits for the client to leave the ready state and then
        // dials immediately: the request is queued until the re-Meow handshake
        // completes, while the data-plane session is recreated with a fresh
        // epoch (the server accepts it and resets its replay window).
        round = 2;
      };

  engine->submit(dojio::Timer{std::chrono::seconds{10}},
                 [run](dojio::RingEngine& ring, dojio::Result<dojio::TimeoutResult>) {
                   if (!run->done) {
                     run->timed_out = true;
                     run->finish(ring);
                   }
                 });

  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{12};
  while (!run->done && std::chrono::steady_clock::now() < deadline) {
    if (round == 0 && run->client && !relay->connections().empty() && relay->connections().front() &&
        relay->connections().front()->ready()) {
      round = 1;
      echo_round_trip(run->client, "one", first_done);
    } else if (round == 2 && !run->client->ready()) {
      round = 3;
      echo_round_trip(run->client, "two", [run](dojio::RingEngine& r2, Result<std::string> second) {
        run->echoed = second;
        run->finish(r2);
      });
    }
    engine->process(dojio::RingEngine::ProcessMode::WaitOnce);
  }

  CHECK(run->done);
  CHECK_FALSE(run->timed_out);
  REQUIRE(run->echoed.has_value());
  CHECK(*run->echoed == "two");
  if (run->client) {
    run->client->close();
  }
  server->close();
}

// ---------------------------------------------------------------------------
// Reliable stream transport over an unreliable direct path.
//
// Upstream tailcat gets reliability from TCP in its userspace netstack (gVisor)
// on top of MTU-sized WireGuard packets carried by magicsock. This build has no
// netstack: the tunnel stream layer must provide sequencing, retransmission and
// flow control itself. These tests drive it over an in-memory link that drops,
// reorders and duplicates datagrams (a stand-in for a lossy UDP path).
// ---------------------------------------------------------------------------
#include "../tailpeer/tunnel.hpp"

namespace {

using namespace tailpeer::detail;

/// Configuration of the simulated direct path between the two sessions.
struct LinkConfig {
  std::uint32_t drop_every = 0;      ///< drop every Nth data packet (0 = never)
  bool reorder = false;              ///< reverse each delivery batch
  std::uint32_t duplicate_every = 0; ///< deliver every Nth data packet twice
};

/// In-memory PacketTransport applying [LinkConfig] to data packets only, leaving
/// stream-open/ACK control frames intact (dropping a SYN or a FIN/ACK would test
/// a different, currently unsupported retry path). Delivery is asynchronous (a
/// zero-duration dojio timer), like the real dojio transports, so the two
/// sessions never re-enter each other on the stack.
class LossyLink : public PacketTransport {
public:
  LossyLink(dojio::RingEngine& ring, std::shared_ptr<std::weak_ptr<TunnelSession>> peer, LinkConfig config)
      : ring_(ring), peer_(std::move(peer)), queue_(default_resource()), config_(config),
        alive_(dojio::SharedValue<bool>::make(std::pmr::new_delete_resource(), true)) {}

  ~LossyLink() { *alive_ = false; }

  void send_packet(PmrVector<std::uint8_t> payload) override {
    sent += 1U;
    if (sizes) {
      sizes->push_back(payload.size());
    }
    const bool is_data = payload.size() > 256U;
    if (is_data) {
      if (config_.drop_every != 0U && (sent % config_.drop_every) == 0U) {
        dropped += 1U;
        return;
      }
      if (config_.duplicate_every != 0U && (sent % config_.duplicate_every) == 0U) {
        duplicated += 1U;
        queue_.push_back(PmrVector<std::uint8_t>(payload.begin(), payload.end(), default_resource()));
      }
    }
    queue_.push_back(std::move(payload));
    if (!flush_pending_) {
      flush_pending_ = true;
      ring_.submit(dojio::Timer{std::chrono::nanoseconds{0}},
                   [this, alive = alive_](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult> result) {
                     if (!result || !*alive) {
                       return;
                     }
                     flush_pending_ = false;
                     flush();
                   });
    }
  }

  void close() override {}

  std::uint64_t sent = 0;
  std::uint64_t dropped = 0;
  std::uint64_t duplicated = 0;
  /// Optional on-the-wire size capture (MTU regression test).
  std::shared_ptr<std::vector<std::size_t>> sizes;

private:
  void flush() {
    auto peer = (*peer_).lock();
    if (!peer) {
      queue_.clear();
      return;
    }
    PmrVector<PmrVector<std::uint8_t>> batch(default_resource());
    while (!queue_.empty()) {
      batch.push_back(std::move(queue_.front()));
      queue_.pop_front();
    }
    if (config_.reorder) {
      std::reverse(batch.begin(), batch.end());
    }
    for (auto& payload : batch) {
      peer->handle_payload(std::move(payload));
    }
  }

  dojio::RingEngine& ring_;
  std::shared_ptr<std::weak_ptr<TunnelSession>> peer_;
  PmrDeque<PmrVector<std::uint8_t>> queue_;
  LinkConfig config_;
  bool flush_pending_ = false;
  dojio::SharedValue<bool> alive_;
};

std::vector<std::byte> make_pattern(std::size_t size) {
  std::vector<std::byte> out(size);
  for (std::size_t i = 0; i < size; i += 1U) {
    out[i] = static_cast<std::byte>((i * 31U + 7U) & 0xFFU);
  }
  return out;
}

constexpr std::size_t k_transfer_total = 512U * 1024U;
constexpr std::size_t k_transfer_chunk = 64U * 1024U;

struct TransferOutcome {
  bool completed = false;
  bool timed_out = false;
  bool data_ok = false;
  std::size_t received = 0;
  std::string error;
};

/// State of one run_transfer iteration. Travels between the dojio completion
/// callbacks as a dojio::SharedValue captured by value (DOJIO_USAGE_GUIDELINE.md
/// rules #1/#2); the read/write loops resubmit through the free functions below
/// directly (no std::function self-reference, rule #4).
struct LossyTransferState {
  std::shared_ptr<TunnelSession> a;
  std::shared_ptr<TunnelSession> b;
  std::shared_ptr<LossyLink> link_a;
  std::shared_ptr<LossyLink> link_b;
  std::vector<std::byte> received;
  std::size_t written = 0;
  bool done = false;
  std::string error;
  TcpStream sender;
};

void lossy_read_next(dojio::SharedValue<LossyTransferState> state, TcpStream stream) {
  auto buffer = std::vector<std::byte>(k_transfer_chunk);
  stream.read(std::move(buffer), [state, stream](dojio::RingEngine&,
                                                 Result<dojio::ReadResult<std::vector<std::byte>>> result) mutable {
    if (!result) {
      state->error = result.error().message;
      state->done = true;
      return;
    }
    auto bytes = std::move(result->buffer);
    const auto count = static_cast<std::size_t>(result->size);
    if (count == 0U) {
      state->done = true;
      return;
    }
    state->received.insert(state->received.end(), bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(count));
    lossy_read_next(state, stream);
  });
}

void lossy_write_next(dojio::SharedValue<LossyTransferState> state, std::span<const std::byte> expected) {
  if (state->written >= k_transfer_total) {
    state->sender.close_write([state](dojio::RingEngine&, Result<void>) {});
    return;
  }
  auto bytes =
      std::vector<std::byte>(expected.begin() + static_cast<std::ptrdiff_t>(state->written),
                             expected.begin() + static_cast<std::ptrdiff_t>(state->written + k_transfer_chunk));
  state->written += k_transfer_chunk;
  state->sender.write(
      std::move(bytes),
      [state, expected](dojio::RingEngine&, Result<dojio::WriteResult<std::vector<std::byte>>> result) mutable {
        if (!result) {
          state->error = result.error().message;
          state->done = true;
          return;
        }
        lossy_write_next(state, expected);
      });
}

/// Transfers k_transfer_total bytes from session A to session B over a simulated
/// direct path and verifies the received bytes. Loss/reorder/duplication must be
/// recovered by the reliable stream transport, never by a lossless link.
TransferOutcome run_transfer(const LinkConfig& config) {
  TransferOutcome outcome;
  auto engine_result = dojio::RingEngine::create();
  if (!engine_result) {
    outcome.error = "cannot create RingEngine";
    return outcome;
  }
  auto engine = std::move(*engine_result);
  const auto expected = make_pattern(k_transfer_total);

  const auto key_a = NodePrivate::generate();
  const auto key_b = NodePrivate::generate();
  const auto psk = PresharedKey::generate();

  auto state = dojio::SharedValue<LossyTransferState>::make(std::pmr::new_delete_resource());
  auto peer_a = std::make_shared<std::weak_ptr<TunnelSession>>();
  auto peer_b = std::make_shared<std::weak_ptr<TunnelSession>>();

  state->link_a = std::make_shared<LossyLink>(*engine, peer_b, config);
  state->link_b = std::make_shared<LossyLink>(*engine, peer_a, LinkConfig{});
  state->a = std::make_shared<TunnelSession>(*engine, state->link_a, key_a, key_b.public_key(), psk);
  state->b = std::make_shared<TunnelSession>(*engine, state->link_b, key_b, key_a.public_key(), psk);
  *peer_a = state->a;
  *peer_b = state->b;

  state->b->set_handlers([state](std::uint16_t, TcpStream stream) { lossy_read_next(state, std::move(stream)); },
                         [](std::uint16_t, UdpFlow flow) { flow.close(); },
                         [](IpEndpoint, TcpStream stream) { stream.close(); },
                         [](IpEndpoint, UdpFlow flow) { flow.close(); });

  auto open = state->a->open_tcp(1234);
  if (!open) {
    outcome.error = open.error().message;
    return outcome;
  }
  state->sender = std::move(*open);

  lossy_write_next(state, expected);

  auto timed_out = dojio::SharedValue<bool>::make(std::pmr::new_delete_resource(), false);
  engine->submit(dojio::Timer{std::chrono::seconds(30)},
                 [timed_out](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult>) { *timed_out = true; });
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(35);
  while (!state->done && !*timed_out && std::chrono::steady_clock::now() < deadline) {
    engine->process(dojio::RingEngine::ProcessMode::WaitOnce);
  }

  outcome.completed = state->done && !*timed_out;
  outcome.timed_out = *timed_out || (!state->done && std::chrono::steady_clock::now() >= deadline);
  outcome.received = state->received.size();
  outcome.data_ok = state->received == expected;
  outcome.error = state->error;
  state->a->close();
  state->b->close();
  return outcome;
}

} // namespace

TEST_CASE("reliable tunnel stream survives packet loss") {
  const auto outcome = run_transfer(LinkConfig{.drop_every = 5});
  CHECK(outcome.error.empty());
  CHECK_FALSE(outcome.timed_out);
  CHECK(outcome.completed);
  CHECK(outcome.received == k_transfer_total);
  CHECK(outcome.data_ok);
}

TEST_CASE("reliable tunnel stream survives reordering and duplicates") {
  // No loss: only reordering/duplication. With the old implicit AEAD counter the
  // first reordered datagram desynchronised the nonce stream and the transfer
  // stalled forever; the explicit counter + replay window must absorb it.
  const auto outcome = run_transfer(LinkConfig{.drop_every = 0, .reorder = true, .duplicate_every = 5});
  CHECK(outcome.error.empty());
  CHECK_FALSE(outcome.timed_out);
  CHECK(outcome.completed);
  CHECK(outcome.received == k_transfer_total);
  CHECK(outcome.data_ok);
}

TEST_CASE("tunnel frames fit the tunnel MTU") {
  // Regression: a stream write must be split so that the encrypted packet sent
  // to the direct UDP path is at most k_max_udp_datagram (tailcat's 1232-byte
  // MaxUDPPayload). A 64 KiB datagram is rejected by the kernel / dropped by
  // every firewall and NAT.
  auto engine_result = dojio::RingEngine::create();
  REQUIRE(engine_result.has_value());
  auto engine = std::move(*engine_result);

  const auto key_a = NodePrivate::generate();
  const auto key_b = NodePrivate::generate();
  const auto psk = PresharedKey::generate();

  // Drive the Noise handshake and the measured write through the same
  // asynchronous LossyLink used by the reliable-stream tests (its delivery is
  // deferred to a zero timer, so the two sessions never re-enter each other on
  // the stack).
  auto peer_a = std::make_shared<std::weak_ptr<TunnelSession>>();
  auto peer_b = std::make_shared<std::weak_ptr<TunnelSession>>();
  auto link_a = std::make_shared<LossyLink>(*engine, peer_b, LinkConfig{});
  auto link_b = std::make_shared<LossyLink>(*engine, peer_a, LinkConfig{});
  auto sizes = std::make_shared<std::vector<std::size_t>>();
  link_a->sizes = sizes;
  auto session_a = std::make_shared<TunnelSession>(*engine, link_a, key_a, key_b.public_key(), psk);
  auto session_b = std::make_shared<TunnelSession>(*engine, link_b, key_b, key_a.public_key(), psk);
  *peer_a = session_a;
  *peer_b = session_b;
  // Keep the accepted stream alive on the peer side: otherwise it is reset and
  // A never sends the measured data frames.
  auto accepted = std::make_shared<std::vector<TcpStream>>();
  session_b->set_handlers([accepted](std::uint16_t, TcpStream stream) { accepted->push_back(std::move(stream)); },
                          [](std::uint16_t, UdpFlow flow) { flow.close(); },
                          [](IpEndpoint, TcpStream stream) { stream.close(); },
                          [](IpEndpoint, UdpFlow flow) { flow.close(); });

  auto stream = session_a->open_tcp(1234);
  REQUIRE(stream.has_value());

  auto payload = std::vector<std::byte>(k_transfer_chunk, std::byte{0x42});
  stream->write(std::move(payload), [](dojio::RingEngine&, Result<dojio::WriteResult<std::vector<std::byte>>>) {});

  // Pump until full-size data frames have been emitted (the handshake and the
  // initial congestion window both need ring turns).
  std::size_t largest = 0;
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{5};
  while (std::chrono::steady_clock::now() < deadline) {
    engine->process(dojio::RingEngine::ProcessMode::WaitOnce);
    largest = 0;
    for (const auto size : *sizes) {
      largest = std::max(largest, size);
    }
    if (largest > k_max_udp_datagram / 2U) {
      break;
    }
  }

  REQUIRE(sizes->size() >= 2U); // the 64 KiB write was segmented
  CHECK(largest <= k_max_udp_datagram);
  // Full-size frames, not a degenerate tiny segmentation.
  CHECK(largest > k_max_udp_datagram / 2U);

  session_a->close();
  session_b->close();
}

namespace {

/// Synchronous loopback transport: delivers each packet straight to the peer
/// session, following a re-created peer through a shared weak_ptr holder.
class DirectLink : public PacketTransport {
public:
  void set_peer(const std::shared_ptr<std::weak_ptr<TunnelSession>>& peer) { peer_ = peer; }
  /// Optional tap: every packet sent is copied here before delivery.
  void set_capture(std::shared_ptr<std::vector<std::vector<std::uint8_t>>> capture) { capture_ = std::move(capture); }
  void send_packet(PmrVector<std::uint8_t> payload) override {
    if (capture_) {
      capture_->emplace_back(payload.begin(), payload.end());
    }
    if (peer_) {
      if (auto session = peer_->lock()) {
        session->handle_payload(std::move(payload));
      }
    }
  }
  void close() override {}

private:
  std::shared_ptr<std::weak_ptr<TunnelSession>> peer_;
  std::shared_ptr<std::vector<std::vector<std::uint8_t>>> capture_;
};

} // namespace

TEST_CASE("a recreated tunnel session resynchronises the peer replay window") {
  // Regression: when one end recreates its TunnelSession (e.g. after a DERP
  // flap), its AEAD counter restarts at 0. The peer must notice the session
  // epoch change and reset its replay window, otherwise every frame of the new
  // session is silently dropped and the tunnel deadlocks.
  auto engine_result = dojio::RingEngine::create();
  REQUIRE(engine_result.has_value());
  auto engine = std::move(*engine_result);

  const auto key_a = NodePrivate::generate();
  const auto key_b = NodePrivate::generate();
  const auto psk = PresharedKey::generate();

  auto server_holder = std::make_shared<std::weak_ptr<TunnelSession>>();
  auto peer_a = std::make_shared<std::weak_ptr<TunnelSession>>();
  auto link_b = std::make_shared<DirectLink>();
  link_b->set_peer(peer_a);
  auto server = std::make_shared<TunnelSession>(*engine, link_b, key_b, key_a.public_key(), psk);
  *server_holder = server;

  std::string received;
  server->set_handlers(
      [&received](std::uint16_t, TcpStream stream) {
        auto stream_ptr = std::make_shared<TcpStream>(stream);
        stream_ptr->read(
            std::vector<std::byte>(64),
            [stream_ptr, &received](dojio::RingEngine&, Result<dojio::ReadResult<std::vector<std::byte>>> result) {
              if (!result) {
                return;
              }
              auto data = std::move(result->buffer);
              data.resize(static_cast<std::size_t>(result->size));
              for (const auto byte : data) {
                received.push_back(static_cast<char>(byte));
              }
            });
      },
      [](std::uint16_t, UdpFlow flow) { flow.close(); }, [](IpEndpoint, TcpStream stream) { stream.close(); },
      [](IpEndpoint, UdpFlow flow) { flow.close(); });

  auto pump = [&engine](const auto& done) {
    auto timed_out = dojio::SharedValue<bool>::make(std::pmr::new_delete_resource(), false);
    engine->submit(dojio::Timer{std::chrono::seconds(5)},
                   [timed_out](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult>) { *timed_out = true; });
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(6);
    while (!done() && !*timed_out && std::chrono::steady_clock::now() < deadline) {
      engine->process(dojio::RingEngine::ProcessMode::WaitOnce);
    }
    return done();
  };

  // First session: one round trip advances the server's replay window.
  auto link_a1 = std::make_shared<DirectLink>();
  link_a1->set_peer(server_holder);
  auto client1 = std::make_shared<TunnelSession>(*engine, link_a1, key_a, key_b.public_key(), psk);
  *peer_a = client1;
  auto stream1 = client1->open_tcp(1234);
  REQUIRE(stream1.has_value());
  stream1->write(std::vector<std::byte>{std::byte{'o'}, std::byte{'n'}, std::byte{'e'}},
                 [](dojio::RingEngine&, Result<dojio::WriteResult<std::vector<std::byte>>>) {});
  CHECK(pump([&received] { return received.size() >= 3U; }));
  CHECK(received == "one");

  // Second session with the same keys/PSK: a fresh epoch and a counter starting
  // at 0 again. The server must accept it instead of treating it as a replay.
  client1->close();
  auto link_a2 = std::make_shared<DirectLink>();
  link_a2->set_peer(server_holder);
  auto client2 = std::make_shared<TunnelSession>(*engine, link_a2, key_a, key_b.public_key(), psk);
  *peer_a = client2;
  auto stream2 = client2->open_tcp(1234);
  REQUIRE(stream2.has_value());
  stream2->write(std::vector<std::byte>{std::byte{'t'}, std::byte{'w'}, std::byte{'o'}},
                 [](dojio::RingEngine&, Result<dojio::WriteResult<std::vector<std::byte>>>) {});
  CHECK(pump([&received] { return received.size() >= 6U; }));
  CHECK(received == "onetwo");

  client2->close();
  server->close();
}

/// One datagram read iteration; resubmits through this free function directly
/// (no std::function self-reference, DOJIO_USAGE_GUIDELINE.md rule #4).
void udp_read_next(std::vector<std::string>* datagrams, UdpFlow flow) {
  flow.recv_datagram(
      std::vector<std::byte>(64),
      [datagrams, flow](dojio::RingEngine&, Result<dojio::ReadResult<std::vector<std::byte>>> result) mutable {
        if (!result) {
          return;
        }
        std::string text;
        for (std::size_t i = 0; i < static_cast<std::size_t>(result->size); i += 1U) {
          text.push_back(static_cast<char>(result->buffer[i]));
        }
        datagrams->push_back(std::move(text));
        udp_read_next(datagrams, std::move(flow));
      });
}

TEST_CASE("a forged tunnel epoch cannot reset replay protection") {
  // The clear epoch||counter header is authenticated as AEAD associated data and
  // the receiver must not mutate its replay window before the tag verifies.
  // Otherwise a forged packet (or a flip of the unauthenticated high epoch
  // bits) resets the window and lets a captured packet be replayed.
  auto engine_result = dojio::RingEngine::create();
  REQUIRE(engine_result.has_value());
  auto engine = std::move(*engine_result);

  const auto key_a = NodePrivate::generate();
  const auto key_b = NodePrivate::generate();
  const auto psk = PresharedKey::generate();

  auto captured = std::make_shared<std::vector<std::vector<std::uint8_t>>>();
  auto server_holder = std::make_shared<std::weak_ptr<TunnelSession>>();
  auto peer_a = std::make_shared<std::weak_ptr<TunnelSession>>();
  auto link_b = std::make_shared<DirectLink>();
  link_b->set_peer(peer_a);
  auto server = std::make_shared<TunnelSession>(*engine, link_b, key_b, key_a.public_key(), psk);
  *server_holder = server;

  std::vector<std::string> datagrams;
  server->set_handlers(
      [](std::uint16_t, TcpStream stream) { stream.close(); },
      [datagrams = &datagrams](std::uint16_t, UdpFlow flow) { udp_read_next(datagrams, std::move(flow)); },
      [](IpEndpoint, TcpStream stream) { stream.close(); }, [](IpEndpoint, UdpFlow flow) { flow.close(); });

  auto link_a = std::make_shared<DirectLink>();
  link_a->set_peer(server_holder);
  link_a->set_capture(captured);
  auto client = std::make_shared<TunnelSession>(*engine, link_a, key_a, key_b.public_key(), psk);
  *peer_a = client;

  auto flow = client->open_udp(1234);
  REQUIRE(flow.has_value());
  auto send = [&flow](const std::string& text) {
    std::vector<std::byte> bytes(text.size());
    std::transform(text.begin(), text.end(), bytes.begin(), [](char c) { return static_cast<std::byte>(c); });
    flow->send_datagram(std::move(bytes),
                        [](dojio::RingEngine&, Result<dojio::WriteResult<std::vector<std::byte>>>) {});
  };
  auto pump = [&engine](const auto& done) {
    auto timed_out = dojio::SharedValue<bool>::make(std::pmr::new_delete_resource(), false);
    engine->submit(dojio::Timer{std::chrono::seconds(5)},
                   [timed_out](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult>) { *timed_out = true; });
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(6);
    while (!done() && !*timed_out && std::chrono::steady_clock::now() < deadline) {
      engine->process(dojio::RingEngine::ProcessMode::WaitOnce);
    }
    return done();
  };

  send("x");
  send("y");
  CHECK(pump([&datagrams] { return datagrams.size() >= 2U; }));
  REQUIRE(datagrams.size() == 2U);
  CHECK(datagrams[0] == "x");
  CHECK(datagrams[1] == "y");
  REQUIRE(captured->size() >= 3U); // OpenUdp + "x" + "y"

  // Flip a high bit of the captured "x" datagram's epoch. The nonce only uses
  // the low 32 bits, so this is precisely the case an unauthenticated header
  // would accept.
  auto forged = (*captured)[1];
  REQUIRE(forged.size() > 8U);
  forged[0] = static_cast<std::uint8_t>(forged[0] ^ 0x01U);
  server->handle_payload(PmrVector<std::uint8_t>(forged.begin(), forged.end()));

  // Replay the genuine captured packet: it must be rejected as a duplicate, i.e.
  // the forgery above must not have reset the replay window.
  auto replay = (*captured)[1];
  server->handle_payload(PmrVector<std::uint8_t>(replay.begin(), replay.end()));

  send("z");
  CHECK(pump([&datagrams] { return datagrams.size() >= 3U; }));
  REQUIRE(datagrams.size() == 3U);
  CHECK(datagrams[2] == "z");

  client->close();
  server->close();
}

TEST_CASE("a relay PeerGone NotHere during bootstrap keeps a queued dial pending") {
  // Regression: a real DERP relay answers SendPacket for an unknown peer with
  // PeerGone(NotHere). During bootstrap that race is normal (the server has not
  // logged in yet) and must not fail the caller's pending dial or restart the
  // Meow handshake into a 1s retransmit loop.
  auto engine_result = dojio::RingEngine::create();
  REQUIRE(engine_result.has_value());
  auto engine = std::move(*engine_result);

  auto relay = test_support::TestRelay::create(*engine);
  REQUIRE(relay != nullptr);

  const auto server_key = NodePrivate::generate();
  const auto psk = PresharedKey::generate();

  ConnInfo info;
  info.server_public = server_key.public_key();
  info.server_disco_public = server_key.disco_public_key();
  info.preshared_key = psk;
  info.region_id = relay->region().region_id;
  info.region.push_back(relay->region());

  ClientOptions client_options;
  client_options.server = Addr{info.to_addr()};
  client_options.allow_plaintext_relay = true;
  auto client_result = Client::create(*engine, client_options);
  REQUIRE(client_result.has_value());
  auto client = std::move(*client_result);

  bool dial_done = false;
  bool dial_failed = false;
  std::string echoed;
  client->dial_tcp_port(1234, [&dial_done, &dial_failed, &echoed](dojio::RingEngine&, Result<TcpStream> result) {
    dial_done = true;
    if (!result) {
      dial_failed = true;
      return;
    }
    auto stream = std::make_shared<TcpStream>(std::move(*result));
    const std::string text = "one";
    std::vector<std::byte> bytes(text.size());
    std::transform(text.begin(), text.end(), bytes.begin(), [](char c) { return static_cast<std::byte>(c); });
    stream->write(std::move(bytes), [stream, &echoed](dojio::RingEngine&,
                                                      Result<dojio::WriteResult<std::vector<std::byte>>> wrote) {
      if (!wrote) {
        return;
      }
      stream->read(std::vector<std::byte>(64),
                   [&echoed](dojio::RingEngine&, Result<dojio::ReadResult<std::vector<std::byte>>> read_result) {
                     if (!read_result) {
                       return;
                     }
                     auto data = std::move(read_result->buffer);
                     data.resize(static_cast<std::size_t>(read_result->size));
                     for (const auto byte : data) {
                       echoed.push_back(static_cast<char>(byte));
                     }
                   });
    });
  });

  // The relay keeps answering "not here" until the server logs in.
  for (int i = 0; i < 20; i += 1) {
    engine->submit(dojio::Timer{std::chrono::milliseconds{10 * (i + 1)}},
                   [relay = relay.get(), server_key](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult>) {
                     relay->send_peer_gone(server_key.public_key(), 1U); // PeerGoneReasonNotHere
                   });
  }

  ServerOptions server_options;
  server_options.key = server_key;
  server_options.preshared_key = psk;
  server_options.region = relay->region();
  server_options.allow_plaintext_relay = true;
  auto server_result = Server::create(*engine, server_options);
  REQUIRE(server_result.has_value());
  auto server = std::move(*server_result);
  server->set_on_tcp(echo_handler);

  engine->submit(dojio::Timer{std::chrono::milliseconds{150}},
                 [server = server.get()](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult>) {
                   server->start([](dojio::RingEngine&, Result<Addr>) {});
                 });

  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(8);
  while (!dial_done && std::chrono::steady_clock::now() < deadline) {
    engine->process(dojio::RingEngine::ProcessMode::WaitOnce);
  }
  CHECK(dial_done);
  CHECK_FALSE(dial_failed);
  while (echoed.empty() && std::chrono::steady_clock::now() < deadline) {
    engine->process(dojio::RingEngine::ProcessMode::WaitOnce);
  }
  CHECK(echoed == "one");

  client->close();
  server->close();
}
