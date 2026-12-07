// Tailpeer listen/connect example -- server side.
//
//   ./listen_connect_server [port]
//
// Creates a tailpeer Server, reserves a userspace TCP port with
// `Server::listen_tcp()` (the "listen" half of the API), prints its `tc...`
// address, and then accepts connections one at a time.  Every accepted
// connection is treated as a byte stream and echoed straight back until the
// peer half-closes.
//
// Run it first, copy the printed address, then in another terminal:
//
//   ./listen_connect_client <server-address> [port] [message]
//
// Both processes must be able to reach the public DERP relay selected from
// the DERP map (https://tailcat.dev/derpmap.json by default).

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include <dojio/ring_engine.hpp>
#include <fmt/format.h>
#include <tailpeer/server.hpp>

namespace {

using namespace tailpeer;

// Per-connection application logic: read a chunk, write it straight back, and
// re-arm.  dojio never blocks the ring thread, so every step is a callback.
void echo(TcpStream stream) {
  auto buffer = std::vector<std::byte>(16 * 1024);
  stream.read(std::move(buffer), [stream](dojio::RingEngine&,
                                          Result<dojio::ReadResult<std::vector<std::byte>>> result) mutable {
    if (!result || result->size == 0) {
      // Read error or clean EOF (peer called close_write): drop the stream.
      stream.close();
      return;
    }
    auto data = std::move(result->buffer);
    data.resize(static_cast<std::size_t>(result->size));
    stream.write(std::move(data),
                 [stream](dojio::RingEngine&, Result<dojio::WriteResult<std::vector<std::byte>>> write_result) mutable {
                   if (!write_result) {
                     stream.close();
                     return;
                   }
                   echo(stream); // arm the next read
                 });
  });
}

/// One accept iteration; re-arms through this free function directly (no
/// std::function self-reference, DOJIO_USAGE_GUIDELINE.md rule #4). The
/// listener handle is captured by value (SharedValue-based, rule #2).
void accept_next(Listener listener) {
  listener.accept_tcp([listener](dojio::RingEngine&, Result<TcpStream> stream) mutable {
    if (!stream) {
      if (stream.error().opcode != ErrorOpcode::Closed) {
        fmt::print(stderr, "accept failed: {}\n", stream.error().message);
      }
      return;
    }
    fmt::print("accepted connection from {}\n", stream->peer_key().to_string());
    echo(std::move(*stream));
    accept_next(listener); // ready for the next connection
  });
}

} // namespace

int main(int argc, char** argv) {
  const std::uint16_t port =
      argc > 1 ? static_cast<std::uint16_t>(std::stoul(argv[1])) : static_cast<std::uint16_t>(1234);

  auto engine_result = dojio::RingEngine::create();
  if (!engine_result) {
    fmt::print(stderr, "failed to create RingEngine\n");
    return EXIT_FAILURE;
  }
  auto engine = std::move(*engine_result);

  ServerOptions options;
  auto server_result = Server::create(*engine, options);
  if (!server_result) {
    fmt::print(stderr, "failed to create server: {}\n", server_result.error().message);
    return EXIT_FAILURE;
  }
  auto server = std::shared_ptr<Server>(std::move(*server_result));

  // ---- listen side ------------------------------------------------
  // Reserve a port on the server's tailnet address.  A Listener takes
  // precedence over `Server::set_on_tcp` for that port.
  auto listener_result = server->listen_tcp(port);
  if (!listener_result) {
    fmt::print(stderr, "listen_tcp({}) failed: {}\n", port, listener_result.error().message);
    return EXIT_FAILURE;
  }
  Listener listener{std::move(*listener_result)};

  // Accept loop: the listener holds at most one pending accept, so re-arm
  // after every connection (or after an error).
  accept_next(listener);

  // `start()` completes once the server is reachable and yields the address a
  // peer needs in order to connect.
  server->start([port](dojio::RingEngine& ring, Result<Addr> addr) {
    if (!addr) {
      fmt::print(stderr, "server failed to start: {}\n", addr.error().message);
      ring.request_stop();
      return;
    }
    fmt::print("listening on tailnet port {}\n", port);
    fmt::print("server address: {}\n", addr->str());
    fmt::print("run: ./listen_connect_client {} {}\n", addr->str(), port);
    std::fflush(stdout); // make the address visible even when stdout is a pipe
  });

  engine->process(dojio::RingEngine::ProcessMode::Forever);
  server->close();
  return EXIT_SUCCESS;
}
