#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include <dojio/ring_engine.hpp>
#include <fmt/format.h>
#include <tailpeer/addr.hpp>
#include <tailpeer/client.hpp>
#include <tailpeer/server.hpp>
#include <tailpeer/services/files.hpp>
#include <tailpeer/services/send_recv.hpp>

namespace {

using namespace tailpeer;

void print_usage() {
  fmt::print("usage:\n"
             "  tailpeer parse <tc-address>\n"
             "  tailpeer ping <tc-address>\n"
             "  tailpeer echo <tc-address> <port> <message>\n"
             "  tailpeer serve <port>\n"
             "  tailpeer files <directory:ro|rw|wo|wo+> [port]\n"
             "  tailpeer ls <tc-address> <path>\n"
             "  tailpeer cp <tc-address> <source> <target>\n"
             "  tailpeer send <tc-address> [port]\n"
             "  tailpeer recv [port]\n");
}

int run_engine_until_done(dojio::RingEngine& engine, std::chrono::seconds timeout) {
  bool done = false;
  engine.submit(dojio::Timer{timeout}, [&done, &engine](dojio::RingEngine& r, dojio::Result<dojio::TimeoutResult>) {
    if (!done) {
      fmt::print(stderr, "operation timed out\n");
      r.request_stop();
    }
  });
  engine.process(dojio::RingEngine::ProcessMode::Forever);
  done = true;
  return 0;
}

} // namespace

int main(int argc, char** argv) {
  if (argc < 2) {
    print_usage();
    return 1;
  }
  const std::string_view command = argv[1];

  if (command == "parse") {
    if (argc < 3) {
      print_usage();
      return 1;
    }
    auto json = parse_addr_raw_json(argv[2]);
    if (!json) {
      fmt::print(stderr, "{}\n", json.error().message);
      return 1;
    }
    fmt::print("{}\n", *json);
    return 0;
  }

  auto engine_result = dojio::RingEngine::create();
  if (!engine_result) {
    fmt::print(stderr, "failed to create RingEngine\n");
    return 1;
  }
  auto engine = std::move(*engine_result);

  if (command == "ping") {
    if (argc < 3) {
      print_usage();
      return 1;
    }
    ClientOptions options;
    options.server = Addr{argv[2]};
    auto client_result = Client::create(*engine, options);
    if (!client_result) {
      fmt::print(stderr, "{}\n", client_result.error().message);
      return 1;
    }
    auto client = std::shared_ptr<Client>(std::move(*client_result));
    client->ping([client](dojio::RingEngine& r, Result<PingResult> result) {
      if (!result) {
        fmt::print(stderr, "{}\n", result.error().message);
      } else {
        fmt::print("ping: {} us\n", std::chrono::duration_cast<std::chrono::microseconds>(result->latency).count());
      }
      r.request_stop();
    });
    run_engine_until_done(*engine, std::chrono::seconds(10));
    client->close();
    return 0;
  }

  if (command == "echo") {
    if (argc < 5) {
      print_usage();
      return 1;
    }
    ClientOptions options;
    options.server = Addr{argv[2]};
    const auto port = static_cast<std::uint16_t>(std::stoul(argv[3]));
    const std::string message = argv[4];
    auto client_result = Client::create(*engine, options);
    if (!client_result) {
      fmt::print(stderr, "{}\n", client_result.error().message);
      return 1;
    }
    auto client = std::shared_ptr<Client>(std::move(*client_result));
    client->dial_tcp_port(port, [client, message](dojio::RingEngine& r, Result<TcpStream> stream_result) {
      if (!stream_result) {
        fmt::print(stderr, "{}\n", stream_result.error().message);
        r.request_stop();
        return;
      }
      auto stream = std::make_shared<TcpStream>(std::move(*stream_result));
      auto bytes = std::vector<std::byte>(message.size());
      std::memcpy(bytes.data(), message.data(), message.size());
      stream->write(std::move(bytes), [stream](dojio::RingEngine& r2,
                                               Result<dojio::WriteResult<std::vector<std::byte>>> wr) {
        if (!wr) {
          fmt::print(stderr, "{}\n", wr.error().message);
          r2.request_stop();
          return;
        }
        stream->close_write([](dojio::RingEngine&, Result<void>) {});
        auto buffer = std::vector<std::byte>(4096);
        stream->read(std::move(buffer), [stream](dojio::RingEngine& r3,
                                                 Result<dojio::ReadResult<std::vector<std::byte>>> result) {
          if (!result) {
            fmt::print(stderr, "{}\n", result.error().message);
            r3.request_stop();
            return;
          }
          auto data = std::move(result->buffer);
          data.resize(static_cast<std::size_t>(result->size));
          std::string text;
          for (const auto byte : data) {
            text.push_back(static_cast<char>(byte));
          }
          fmt::print("{}", text);
          stream->close();
          r3.request_stop();
        });
      });
    });
    run_engine_until_done(*engine, std::chrono::seconds(10));
    client->close();
    return 0;
  }

  if (command == "serve") {
    if (argc < 3) {
      print_usage();
      return 1;
    }
    ServerOptions options;
    options.advertise_host = "127.0.0.1";
    options.derp_port = static_cast<std::uint16_t>(std::stoul(argv[2]));
    auto server_result = Server::create(*engine, options);
    if (!server_result) {
      fmt::print(stderr, "{}\n", server_result.error().message);
      return 1;
    }
    auto server = std::shared_ptr<Server>(std::move(*server_result));
    server->set_on_tcp([](dojio::RingEngine&, std::uint16_t, TcpStream stream) {
      auto stream_state = std::make_shared<TcpStream>(std::move(stream));
      auto buffer = std::vector<std::byte>(4096);
      stream_state->read(std::move(buffer),
                         [stream_state](dojio::RingEngine&,
                                        Result<dojio::ReadResult<std::vector<std::byte>>> result) {
                           if (!result || result->size == 0) {
                             stream_state->close();
                             return;
                           }
                           auto data = std::move(result->buffer);
                           data.resize(static_cast<std::size_t>(result->size));
                           stream_state->write(std::move(data),
                                               [stream_state](dojio::RingEngine&,
                                                              Result<dojio::WriteResult<std::vector<std::byte>>> wr) {
                                                 if (!wr) {
                                                   stream_state->close();
                                                   return;
                                                 }
                                                 stream_state->close_write([](dojio::RingEngine&, Result<void>) {});
                                               });
                         });
    });
    server->start([](dojio::RingEngine&, Result<Addr> addr) {
      if (addr) {
        fmt::print("server address: {}\n", addr->str());
      }
    });
    engine->process(dojio::RingEngine::ProcessMode::Forever);
    server->close();
    return 0;
  }

  if (command == "files") {
    if (argc < 3) {
      print_usage();
      return 1;
    }
    auto config = services::FileServiceConfig::parse(argv[2]);
    if (!config) {
      fmt::print(stderr, "{}\n", config.error().message);
      return 1;
    }
    if (argc >= 4) {
      config->port = static_cast<std::uint16_t>(std::stoul(argv[3]));
    }
    ServerOptions options;
    options.advertise_host = "127.0.0.1";
    auto server_result = Server::create(*engine, options);
    if (!server_result) {
      fmt::print(stderr, "{}\n", server_result.error().message);
      return 1;
    }
    auto server = std::shared_ptr<Server>(std::move(*server_result));
    auto attached = services::attach_file_service(*engine, *server, *config);
    if (!attached) {
      fmt::print(stderr, "{}\n", attached.error().message);
      return 1;
    }
    server->start([](dojio::RingEngine&, Result<Addr> addr) {
      if (addr) {
        fmt::print("server address: {}\n", addr->str());
      }
    });
    engine->process(dojio::RingEngine::ProcessMode::Forever);
    server->close();
    return 0;
  }

  if (command == "ls") {
    if (argc < 4) {
      print_usage();
      return 1;
    }
    services::LsOptions options;
    options.client.server = Addr{argv[2]};
    options.remote_path = argv[3];
    bool done = false;
    services::list_files(*engine, options, [&done](dojio::RingEngine& r, Result<std::vector<services::RemoteFileEntry>> entries) {
      if (!entries) {
        fmt::print(stderr, "{}\n", entries.error().message);
      } else {
        for (const auto& entry : *entries) {
          fmt::print("{}\n", services::format_ls_entry(entry, true));
        }
      }
      done = true;
      r.request_stop();
    });
    engine->submit(dojio::Timer{std::chrono::seconds(10)}, [&done](dojio::RingEngine& r, dojio::Result<dojio::TimeoutResult>) {
      if (!done) {
        r.request_stop();
      }
    });
    engine->process(dojio::RingEngine::ProcessMode::Forever);
    return 0;
  }

  if (command == "cp") {
    if (argc < 5) {
      print_usage();
      return 1;
    }
    services::CpOptions options;
    options.client.server = Addr{argv[2]};
    options.sources.push_back(argv[3]);
    options.target = argv[4];
    bool done = false;
    services::copy_files(*engine, options, [&done](dojio::RingEngine& r, Result<services::CopyStats> stats) {
      if (!stats) {
        fmt::print(stderr, "{}\n", stats.error().message);
      } else {
        fmt::print("copied {} bytes\n", stats->bytes_copied);
      }
      done = true;
      r.request_stop();
    });
    engine->submit(dojio::Timer{std::chrono::seconds(30)}, [&done](dojio::RingEngine& r, dojio::Result<dojio::TimeoutResult>) {
      if (!done) {
        r.request_stop();
      }
    });
    engine->process(dojio::RingEngine::ProcessMode::Forever);
    return 0;
  }

  if (command == "send") {
    if (argc < 3) {
      print_usage();
      return 1;
    }
    services::SendOptions options;
    options.client.server = Addr{argv[2]};
    if (argc >= 4) {
      options.port = static_cast<std::uint16_t>(std::stoul(argv[3]));
    }
    bool done = false;
    services::send_stream(*engine, options, [&done](dojio::RingEngine& r, Result<services::TransferStats> stats) {
      if (!stats) {
        fmt::print(stderr, "{}\n", stats.error().message);
      } else {
        fmt::print("sent {} bytes\n", stats->bytes);
      }
      done = true;
      r.request_stop();
    });
    engine->submit(dojio::Timer{std::chrono::seconds(30)}, [&done](dojio::RingEngine& r, dojio::Result<dojio::TimeoutResult>) {
      if (!done) {
        r.request_stop();
      }
    });
    engine->process(dojio::RingEngine::ProcessMode::Forever);
    return 0;
  }

  if (command == "recv") {
    services::RecvOptions options;
    options.server.advertise_host = "127.0.0.1";
    if (argc >= 3) {
      options.server.derp_port = static_cast<std::uint16_t>(std::stoul(argv[2]));
    }
    bool done = false;
    services::recv_stream(
        *engine, options,
        [](dojio::RingEngine&, Result<Addr> addr) {
          if (addr) {
            fmt::print("server address: {}\n", addr->str());
          }
        },
        [&done](dojio::RingEngine& r, Result<services::TransferStats> stats) {
          if (!stats) {
            fmt::print(stderr, "{}\n", stats.error().message);
          } else {
            fmt::print("received {} bytes\n", stats->bytes);
          }
          done = true;
          r.request_stop();
        });
    engine->process(dojio::RingEngine::ProcessMode::Forever);
    return 0;
  }

  print_usage();
  return 1;
}
