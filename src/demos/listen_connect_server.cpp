// Tailpeer listen/connect example -- direct-style server side.

#include <charconv>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string_view>
#include <vector>

#include <dojio/dojio_memory.hpp>
#include <dojio/fiber.hpp>
#include <fmt/format.h>

#include <tailpeer/server.hpp>

namespace {

using namespace tailpeer;

} // namespace

int main(int argc, char** argv) {
  std::uint16_t port = 1234;
  if (argc > 1) {
    const std::string_view port_text(argv[1]);
    std::uint32_t parsed = 0;
    const auto [ptr, ec] = std::from_chars(port_text.data(), port_text.data() + port_text.size(), parsed);
    if (ec != std::errc{} || ptr != port_text.data() + port_text.size() || parsed > 65535U) {
      fmt::print(stderr, "invalid port: {}\n", port_text);
      return EXIT_FAILURE;
    }
    port = static_cast<std::uint16_t>(parsed);
  }
  int exit_code = 0;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 1024}}, [&] {
    dojio::SharedValue<Server> keep_server;
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      auto server_result = Server::start(sw, ServerOptions{});
      if (!server_result) {
        fmt::print(stderr, "server failed to start: {}\n", server_result.error().message);
        exit_code = 1;
        return;
      }
      keep_server = dojio::SharedValue<Server>::make(std::move(*server_result));
      auto listener_result = keep_server->listen_tcp(port);
      if (!listener_result) {
        fmt::print(stderr, "listen_tcp({}) failed: {}\n", port, listener_result.error().message);
        keep_server->close();
        sw.cancel();
        exit_code = 1;
        return;
      }
      auto listener = dojio::SharedValue<Listener>::make(std::move(*listener_result));
      fmt::print("listening on tailnet port {}\n", port);
      fmt::print("server address: {}\n", keep_server->tailcat_addr().str());
      std::fflush(stdout);
      auto active = dojio::SharedValue<std::uint64_t>::make(0U);
      constexpr std::uint64_t k_max_connections = 64U;
      dojio::effio::Switch* sw_ptr = &sw;
      sw_ptr->fork([listener, sw_ptr, active] {
        while (true) {
          auto accepted = listener->accept_tcp();
          if (!accepted) {
            return;
          }
          if (*active >= k_max_connections) {
            accepted->close();
            continue;
          }
          *active += 1U;
          sw_ptr->fork([stream = std::move(*accepted), active]() mutable {
            struct Guard {
              dojio::SharedValue<std::uint64_t> count;
              ~Guard() {
                if (*count > 0U) {
                  *count -= 1U;
                }
              }
            } guard{active};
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
