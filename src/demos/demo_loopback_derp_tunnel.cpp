// Loopback DERP tunnel demo: in-process DERP relay, server and client.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

#include <dojio/dojio_memory.hpp>
#include <dojio/fiber.hpp>
#include <fmt/format.h>

#include <tailpeer/client.hpp>
#include <tailpeer/server.hpp>

#include "../tests/test_relay_fixture.hpp"

int main() {
  int exit_code = 0;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 1024}}, [&] {
    dojio::SharedValue<tailpeer::Server> keep_server;
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      auto shutdown = [&]() {
        if (keep_server) {
          keep_server->close();
        }
        sw.cancel();
      };
      auto relay = tailpeer::test_support::TestRelay::create(sw, false);
      if (!relay) {
        fmt::print(stderr, "relay start failed\n");
        exit_code = 1;
        shutdown();
        return;
      }
      tailpeer::ServerOptions server_options;
      server_options.region = relay->region();
      auto server_result = tailpeer::Server::start(sw, server_options);
      if (!server_result) {
        fmt::print(stderr, "server start failed: {}\n", server_result.error().message);
        exit_code = 1;
        shutdown();
        return;
      }
      keep_server = dojio::SharedValue<tailpeer::Server>::make(std::move(*server_result));
      auto listener_result = keep_server->listen_tcp(1234);
      if (!listener_result) {
        fmt::print(stderr, "listen failed: {}\n", listener_result.error().message);
        exit_code = 1;
        shutdown();
        return;
      }
      auto listener = dojio::SharedValue<tailpeer::Listener>::make(std::move(*listener_result));
      fmt::print("server address: {}\n", keep_server->tailcat_addr().str());

      sw.fork([listener] {
        auto accepted = listener->accept_tcp();
        if (!accepted) {
          return;
        }
        tailpeer::TcpStream stream = std::move(*accepted);
        std::vector<std::byte> buffer(4096);
        for (;;) {
          auto read = stream.read(buffer);
          if (!read || *read == 0) {
            break;
          }
          if (!stream.write(std::span<const std::byte>(buffer.data(), static_cast<std::size_t>(*read)))) {
            stream.close();
            return;
          }
        }
        static_cast<void>(stream.close_write());
      });

      tailpeer::ClientOptions client_options;
      client_options.server = keep_server->tailcat_addr();
      auto client_result = tailpeer::Client::connect(sw, client_options);
      if (!client_result) {
        fmt::print(stderr, "client connect failed: {}\n", client_result.error().message);
        exit_code = 1;
        shutdown();
        return;
      }
      tailpeer::Client client = std::move(*client_result);
      auto ping = client.ping();
      if (!ping) {
        fmt::print(stderr, "ping failed: {}\n", ping.error().message);
        exit_code = 1;
        client.close();
        shutdown();
        return;
      }
      fmt::print("ping latency: {} us\n", std::chrono::duration_cast<std::chrono::microseconds>(ping->latency).count());
      auto stream_result = client.dial_tcp_port(1234);
      if (!stream_result) {
        fmt::print(stderr, "dial failed: {}\n", stream_result.error().message);
        exit_code = 1;
        client.close();
        shutdown();
        return;
      }
      tailpeer::TcpStream stream = std::move(*stream_result);
      const std::string message = "hello over the tailpeer tunnel\n";
      std::vector<std::byte> bytes(message.size());
      std::memcpy(bytes.data(), message.data(), message.size());
      if (!stream.write(bytes)) {
        fmt::print(stderr, "write failed\n");
        exit_code = 1;
        stream.close();
        client.close();
        shutdown();
        return;
      }
      static_cast<void>(stream.close_write());
      std::string echoed;
      std::vector<std::byte> buffer(4096);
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
        fmt::print("echo: {}", echoed);
      }
      stream.close();
      client.close();
      keep_server->close();
      sw.cancel();
    });
  });
  if (!run) {
    fmt::print(stderr, "scheduler error: {}\n", run.error().message);
    return 1;
  }
  return exit_code;
}
