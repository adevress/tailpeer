#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include <dojio/ring_engine.hpp>
#include <fmt/format.h>
#include <tailpeer/client.hpp>
#include <tailpeer/server.hpp>

namespace {

struct DemoState {
  std::shared_ptr<tailpeer::Server> server;
  std::shared_ptr<tailpeer::Client> client;
  bool failed = false;
};

void fail(dojio::RingEngine& ring, const tailpeer::TailpeerError& error) {
  fmt::print(stderr, "error: {}\n", error.message);
  ring.request_stop();
}

} // namespace

int main() {
  auto engine_result = dojio::RingEngine::create();
  if (!engine_result) {
    fmt::print(stderr, "failed to create RingEngine\n");
    return 1;
  }
  auto engine = std::move(*engine_result);
  auto state = std::make_shared<DemoState>();

  tailpeer::ServerOptions server_options;
  server_options.advertise_host = "127.0.0.1";
  auto server_result = tailpeer::Server::create(*engine, server_options);
  if (!server_result) {
    fmt::print(stderr, "server create failed: {}\n", server_result.error().message);
    return 1;
  }
  state->server = std::shared_ptr<tailpeer::Server>(std::move(*server_result));

  state->server->set_on_tcp([](dojio::RingEngine&, std::uint16_t, tailpeer::TcpStream stream) {
    auto stream_state = std::make_shared<tailpeer::TcpStream>(std::move(stream));
    auto buffer = std::vector<std::byte>(4096);
    stream_state->read(std::move(buffer),
                       [stream_state](dojio::RingEngine&,
                                      tailpeer::Result<dojio::ReadResult<std::vector<std::byte>>> result) {
                         if (!result || result->size == 0) {
                           stream_state->close();
                           return;
                         }
                         auto data = std::move(result->buffer);
                         data.resize(static_cast<std::size_t>(result->size));
                         stream_state->write(std::move(data),
                                             [stream_state](dojio::RingEngine&,
                                                            tailpeer::Result<dojio::WriteResult<std::vector<std::byte>>> wr) {
                                               if (!wr) {
                                                 stream_state->close();
                                                 return;
                                               }
                                               stream_state->close_write([](dojio::RingEngine&, tailpeer::Result<void>) {});
                                             });
                       });
  });

  state->server->start([state](dojio::RingEngine& ring, tailpeer::Result<tailpeer::Addr> addr) {
    if (!addr) {
      fail(ring, addr.error());
      return;
    }
    fmt::print("server address: {}\n", addr->str());
    tailpeer::ClientOptions client_options;
    client_options.server = *addr;
    auto client_result = tailpeer::Client::create(ring, client_options);
    if (!client_result) {
      fail(ring, client_result.error());
      return;
    }
    state->client = std::shared_ptr<tailpeer::Client>(std::move(*client_result));
    state->client->ping([state](dojio::RingEngine& r, tailpeer::Result<tailpeer::PingResult> ping) {
      if (!ping) {
        fail(r, ping.error());
        return;
      }
      fmt::print("ping latency: {} us\n", std::chrono::duration_cast<std::chrono::microseconds>(ping->latency).count());
      state->client->dial_tcp_port(1234, [state](dojio::RingEngine& r2, tailpeer::Result<tailpeer::TcpStream> stream) {
        if (!stream) {
          fail(r2, stream.error());
          return;
        }
        auto stream_state = std::make_shared<tailpeer::TcpStream>(std::move(*stream));
        std::string message = "hello over the tailpeer tunnel\n";
        auto bytes = std::vector<std::byte>(message.size());
        std::memcpy(bytes.data(), message.data(), message.size());
        stream_state->write(std::move(bytes),
                            [stream_state](dojio::RingEngine& r3,
                                           tailpeer::Result<dojio::WriteResult<std::vector<std::byte>>> wr) {
                              if (!wr) {
                                fail(r3, wr.error());
                                return;
                              }
                              stream_state->close_write([](dojio::RingEngine&, tailpeer::Result<void>) {});
                              auto buffer = std::vector<std::byte>(4096);
                              stream_state->read(
                                  std::move(buffer),
                                  [stream_state](dojio::RingEngine& r4,
                                                 tailpeer::Result<dojio::ReadResult<std::vector<std::byte>>> result) {
                                    if (!result) {
                                      fail(r4, result.error());
                                      return;
                                    }
                                    auto data = std::move(result->buffer);
                                    data.resize(static_cast<std::size_t>(result->size));
                                    std::string text;
                                    text.reserve(data.size());
                                    for (const auto byte : data) {
                                      text.push_back(static_cast<char>(byte));
                                    }
                                    fmt::print("echo: {}", text);
                                    stream_state->close();
                                    r4.request_stop();
                                  });
                            });
      });
    });
  });

  engine->process(dojio::RingEngine::ProcessMode::Forever);
  if (state->client) {
    state->client->close();
  }
  state->server->close();
  return 0;
}
