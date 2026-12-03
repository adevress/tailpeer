// Tailpeer listen/connect example -- client side.
//
//   ./listen_connect_client <server-address> [port] [message]
//
// Creates a tailpeer Client pointed at the `tc...` address printed by
// `listen_connect_server`, then performs the "connect" half of the API with
// `Client::dial_tcp_port()`.  The returned TcpStream is a plain bidirectional
// byte stream: we write a message, half-close, and print whatever the server
// echoes back.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

#include <dojio/ring_engine.hpp>
#include <fmt/format.h>
#include <tailpeer/client.hpp>

namespace {

using namespace tailpeer;

void fail(dojio::RingEngine& ring, const TailpeerError& error) {
  fmt::print(stderr, "error: {}\n", error.message);
  ring.request_stop();
}

} // namespace

int main(int argc, char** argv) {
  if (argc < 2) {
    fmt::print(stderr, "usage: {} <tc-address> [port] [message]\n", argv[0]);
    return EXIT_FAILURE;
  }
  const std::uint16_t port =
      argc > 2 ? static_cast<std::uint16_t>(std::stoul(argv[2])) : static_cast<std::uint16_t>(1234);
  const std::string message = argc > 3 ? argv[3] : std::string{"hello over tailpeer"};

  auto engine_result = dojio::RingEngine::create();
  if (!engine_result) {
    fmt::print(stderr, "failed to create RingEngine\n");
    return EXIT_FAILURE;
  }
  auto engine = std::move(*engine_result);

  ClientOptions options;
  options.server = Addr{argv[1]};
  auto client_result = Client::create(*engine, options);
  if (!client_result) {
    fmt::print(stderr, "failed to create client: {}\n", client_result.error().message);
    return EXIT_FAILURE;
  }
  auto client = std::shared_ptr<Client>(std::move(*client_result));

  // ---- connect side -----------------------------------------------
  // `client` must outlive the dial: capture it in the completion handler.
  client->dial_tcp_port(
      port, [client, message, port](dojio::RingEngine& ring, Result<TcpStream> stream_result) {
        if (!stream_result) {
          fail(ring, stream_result.error());
          return;
        }
        auto stream = std::make_shared<TcpStream>(std::move(*stream_result));
        fmt::print(stderr, "connected to tailnet port {}\n", port);

        auto bytes = std::vector<std::byte>(message.size());
        std::memcpy(bytes.data(), message.data(), message.size());

        stream->write(
            std::move(bytes),
            [stream](dojio::RingEngine& r2, Result<dojio::WriteResult<std::vector<std::byte>>> write_result) {
              if (!write_result) {
                fail(r2, write_result.error());
                return;
              }
              // Half-close: the server sees EOF once it has drained our bytes.
              stream->close_write([stream](dojio::RingEngine&, Result<void>) {
                auto buffer = std::vector<std::byte>(16 * 1024);
                stream->read(
                    std::move(buffer),
                    [stream](dojio::RingEngine& r4,
                             Result<dojio::ReadResult<std::vector<std::byte>>> read_result) {
                      if (!read_result) {
                        fail(r4, read_result.error());
                        return;
                      }
                      auto data = std::move(read_result->buffer);
                      data.resize(static_cast<std::size_t>(read_result->size));
                      std::string text;
                      text.reserve(data.size());
                      for (const auto byte : data) {
                        text.push_back(static_cast<char>(byte));
                      }
                      fmt::print("echoed back: {}\n", text);
                      stream->close();
                      r4.request_stop();
                    });
              });
            });
      });

  // Guard against a wedged network so the example always exits.
  engine->submit(dojio::Timer{std::chrono::seconds(15)},
                 [](dojio::RingEngine& ring, dojio::Result<dojio::TimeoutResult>) {
                   fmt::print(stderr, "timed out\n");
                   ring.request_stop();
                 });

  engine->process(dojio::RingEngine::ProcessMode::Forever);
  client->close();
  return EXIT_SUCCESS;
}
