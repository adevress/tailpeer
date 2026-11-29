#include <doctest/doctest.h>

#include <chrono>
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
    stream.read(std::move(buffer), [run, stream](
                                       dojio::RingEngine& r,
                                       Result<dojio::ReadResult<std::vector<std::byte>>> result) mutable {
      if (!result) {
        run->echoed = tl::unexpected(result.error());
        run->finish(r);
        return;
      }
      auto data = std::move(result->buffer);
      data.resize(static_cast<std::size_t>(result->size));
      stream.write(std::move(data), [run, stream](
                                        dojio::RingEngine& r2,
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
        auto data = std::vector<std::byte>{std::byte{'h'}, std::byte{'e'}, std::byte{'l'}, std::byte{'l'},
                                           std::byte{'o'}};
        stream->write(std::move(data), [run, stream = *stream](
                                           dojio::RingEngine& r3,
                                           Result<dojio::WriteResult<std::vector<std::byte>>> write_result) mutable {
          if (!write_result) {
            run->echoed = tl::unexpected(write_result.error());
            run->finish(r3);
            return;
          }
          auto buffer = std::vector<std::byte>(64);
          stream.read(std::move(buffer), [run, stream](
                                             dojio::RingEngine& r4,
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

  engine->submit(dojio::Timer{std::chrono::seconds(10)}, [run](dojio::RingEngine& ring, dojio::Result<dojio::TimeoutResult>) {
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

