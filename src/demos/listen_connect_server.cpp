// Tailpeer listen/connect example -- direct-style server side.

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <vector>

#include <dojio/fiber.hpp>
#include <fmt/format.h>

#include <tailpeer/server.hpp>

namespace {

using namespace tailpeer;

} // namespace

int main(int argc, char** argv) {
  const auto port = argc > 1 ? static_cast<std::uint16_t>(std::atoi(argv[1])) : static_cast<std::uint16_t>(1234);
  int exit_code = 0;
  std::shared_ptr<Server> keep_server;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 1024}}, [&] {
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      auto server_result = Server::start(sw, ServerOptions{});
      if (!server_result) {
        fmt::print(stderr, "server failed to start: {}\n", server_result.error().message);
        exit_code = 1;
        return;
      }
      keep_server = std::make_shared<Server>(std::move(*server_result));
      auto listener_result = keep_server->listen_tcp(port);
      if (!listener_result) {
        fmt::print(stderr, "listen_tcp({}) failed: {}\n", port, listener_result.error().message);
        exit_code = 1;
        return;
      }
      auto listener = std::make_shared<Listener>(std::move(*listener_result));
      fmt::print("listening on tailnet port {}\n", port);
      fmt::print("server address: {}\n", keep_server->tailcat_addr().str());
      std::fflush(stdout);
      dojio::effio::Switch* sw_ptr = &sw;
      sw_ptr->fork([listener, sw_ptr] {
        while (true) {
          auto accepted = listener->accept_tcp();
          if (!accepted) {
            return;
          }
          sw_ptr->fork([stream = std::move(*accepted)]() mutable {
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
          });
        }
      });
    });
  });
  if (!run) {
    fmt::print(stderr, "scheduler error: {}\n", run.error().message);
    return EXIT_FAILURE;
  }
  return exit_code;
}
