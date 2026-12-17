// Tailpeer listen/connect example -- direct-style client side.

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <dojio/fiber.hpp>
#include <fmt/format.h>

#include <tailpeer/client.hpp>

namespace {

using namespace tailpeer;

} // namespace

int main(int argc, char** argv) {
  if (argc < 2) {
    fmt::print(stderr, "usage: {} <tc-address> [port] [message]\n", argv[0]);
    return EXIT_FAILURE;
  }
  const auto port = argc > 2 ? static_cast<std::uint16_t>(std::atoi(argv[2])) : static_cast<std::uint16_t>(1234);
  const std::string message = argc > 3 ? argv[3] : std::string{"hello over tailpeer"};
  int exit_code = 0;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 1024}}, [&] {
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      ClientOptions options;
      options.server = Addr{argv[1]};
      auto client_result = Client::connect(sw, options);
      if (!client_result) {
        fmt::print(stderr, "failed to create client: {}\n", client_result.error().message);
        exit_code = 1;
        return;
      }
      Client client = std::move(*client_result);
      auto stream_result = client.dial_tcp_port(port);
      if (!stream_result) {
        fmt::print(stderr, "connect failed: {}\n", stream_result.error().message);
        exit_code = 1;
        return;
      }
      TcpStream stream = std::move(*stream_result);
      fmt::print(stderr, "connected to tailnet port {}\n", port);
      std::vector<std::byte> bytes(message.size());
      std::memcpy(bytes.data(), message.data(), message.size());
      if (!stream.write(bytes)) {
        fmt::print(stderr, "write failed\n");
        exit_code = 1;
        return;
      }
      static_cast<void>(stream.close_write());
      std::string echoed;
      std::vector<std::byte> buffer(16 * 1024);
      while (true) {
        auto read = stream.read(buffer);
        if (!read) {
          fmt::print(stderr, "read failed: {}\n", read.error().message);
          exit_code = 1;
          break;
        }
        if (*read == 0) {
          break;
        }
        echoed.append(reinterpret_cast<const char*>(buffer.data()), static_cast<std::size_t>(*read));
      }
      if (exit_code == 0) {
        fmt::print("echoed back: {}\n", echoed);
      }
      stream.close();
      client.close();
    });
  });
  if (!run) {
    fmt::print(stderr, "scheduler error: {}\n", run.error().message);
    return EXIT_FAILURE;
  }
  return exit_code;
}
