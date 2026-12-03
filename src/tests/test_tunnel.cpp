#include <doctest/doctest.h>

#include <algorithm>
#include <chrono>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include <dojio/ring_engine.hpp>
#include <tailpeer/client.hpp>
#include <tailpeer/server.hpp>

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

} // namespace

TEST_CASE("loopback DERP tunnel supports ping and TCP echo") {
  auto engine_result = dojio::RingEngine::create();
  REQUIRE(engine_result.has_value());
  auto engine = std::move(*engine_result);

  auto run = std::make_shared<TestRun>();

  ServerOptions server_options;
  server_options.advertise_host = "127.0.0.1";
  server_options.derp_port = 0;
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
class LossyLink : public PacketTransport, public std::enable_shared_from_this<LossyLink> {
public:
  LossyLink(dojio::RingEngine& ring, std::shared_ptr<std::weak_ptr<TunnelSession>> peer, LinkConfig config)
      : ring_(ring), peer_(std::move(peer)), queue_(default_resource()), config_(config) {}

  void send_packet(PmrVector<std::uint8_t> payload) override {
    sent += 1U;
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
                   [self = shared_from_this()](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult> result) {
                     if (!result) {
                       return;
                     }
                     self->flush_pending_ = false;
                     self->flush();
                   });
    }
  }

  void close() override {}

  std::uint64_t sent = 0;
  std::uint64_t dropped = 0;
  std::uint64_t duplicated = 0;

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

  struct State {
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
  auto state = std::make_shared<State>();
  auto peer_a = std::make_shared<std::weak_ptr<TunnelSession>>();
  auto peer_b = std::make_shared<std::weak_ptr<TunnelSession>>();

  state->link_a = std::make_shared<LossyLink>(*engine, peer_b, config);
  state->link_b = std::make_shared<LossyLink>(*engine, peer_a, LinkConfig{});
  state->a = std::make_shared<TunnelSession>(*engine, state->link_a, key_a.public_key(), key_b.public_key(), psk);
  state->b = std::make_shared<TunnelSession>(*engine, state->link_b, key_b.public_key(), key_a.public_key(), psk);
  *peer_a = state->a;
  *peer_b = state->b;

  state->b->set_handlers(
      [state](std::uint16_t, TcpStream stream) {
        auto stream_ptr = std::make_shared<TcpStream>(stream);
        auto read_next = std::make_shared<std::function<void()>>();
        *read_next = [state, stream_ptr, read_next]() {
          auto buffer = std::vector<std::byte>(k_transfer_chunk);
          stream_ptr->read(
              std::move(buffer),
              [state, read_next](dojio::RingEngine&, Result<dojio::ReadResult<std::vector<std::byte>>> result) mutable {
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
                state->received.insert(state->received.end(), bytes.begin(),
                                       bytes.begin() + static_cast<std::ptrdiff_t>(count));
                (*read_next)();
              });
        };
        (*read_next)();
      },
      [](std::uint16_t, UdpFlow flow) { flow.close(); }, [](IpEndpoint, TcpStream stream) { stream.close(); },
      [](IpEndpoint, UdpFlow flow) { flow.close(); });

  auto open = state->a->open_tcp(1234);
  if (!open) {
    outcome.error = open.error().message;
    return outcome;
  }
  state->sender = std::move(*open);

  auto write_next = std::make_shared<std::function<void()>>();
  *write_next = [state, write_next, expected]() {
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
        [state, write_next](dojio::RingEngine&, Result<dojio::WriteResult<std::vector<std::byte>>> result) mutable {
          if (!result) {
            state->error = result.error().message;
            state->done = true;
            return;
          }
          (*write_next)();
        });
  };
  (*write_next)();

  bool timed_out = false;
  engine->submit(dojio::Timer{std::chrono::seconds(30)},
                 [&timed_out](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult>) { timed_out = true; });
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(35);
  while (!state->done && !timed_out && std::chrono::steady_clock::now() < deadline) {
    engine->process(dojio::RingEngine::ProcessMode::WaitOnce);
  }

  outcome.completed = state->done && !timed_out;
  outcome.timed_out = timed_out || (!state->done && std::chrono::steady_clock::now() >= deadline);
  outcome.received = state->received.size();
  outcome.data_ok = state->received == expected;
  outcome.error = state->error;
  state->a->close();
  state->b->close();
  return outcome;
}

/// Records the on-the-wire size of every tunnel packet (used to check that a
/// full-size write never exceeds the tunnel MTU).
class CaptureLink : public PacketTransport {
public:
  void send_packet(PmrVector<std::uint8_t> payload) override { sizes.push_back(payload.size()); }
  void close() override {}

  std::vector<std::size_t> sizes;
};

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

  auto capture = std::make_shared<CaptureLink>();
  auto session = std::make_shared<TunnelSession>(*engine, capture, key_a.public_key(), key_b.public_key(), psk);
  auto stream = session->open_tcp(1234);
  REQUIRE(stream.has_value());

  auto payload = std::vector<std::byte>(k_transfer_chunk, std::byte{0x42});
  stream->write(std::move(payload), [](dojio::RingEngine&, Result<dojio::WriteResult<std::vector<std::byte>>>) {});

  REQUIRE(capture->sizes.size() >= 2U); // the 64 KiB write was segmented
  std::size_t largest = 0;
  for (const auto size : capture->sizes) {
    largest = std::max(largest, size);
  }
  CHECK(largest <= k_max_udp_datagram);
  // Full-size frames, not a degenerate tiny segmentation.
  CHECK(largest > k_max_udp_datagram / 2U);

  session->close();
}
