#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include <dojio/ring_engine.hpp>
#include <dojio/timer.hpp>
#include <fmt/format.h>
#include <tailpeer/addr.hpp>
#include <tailpeer/client.hpp>
#include <tailpeer/diagnostics.hpp>
#include <tailpeer/magicsock.hpp>
#include <tailpeer/server.hpp>
#include <tailpeer/services/files.hpp>
#include <tailpeer/services/send_recv.hpp>

namespace {

using namespace tailpeer;

void print_usage() {
  fmt::print("usage:\n"
             "  tailpeer parse <tc-address>\n"
             "  tailpeer ping <tc-address> [--debug-path]\n"
             "  tailpeer echo <tc-address> <port> <message> [--debug-path]\n"
             "  tailpeer serve <port> [--advertise-host <host>] [--bind-host <host>] [--stun-port <port>]\n"
             "                    [--stun-server <host:port>]...\n"
             "  tailpeer serve files [<directory>] [--advertise-host <host>] [--bind-host <host>]\n"
             "                      [--derp-port <port>] [--stun-port <port>] [--no-stun]\n"
             "  tailpeer stun <port>\n"
             "  tailpeer ls [-l] <tc-address>[:path]\n"
             "  tailpeer cp [-r] [-p] [-P <port>] <source> <target>\n"
             "  tailpeer send <tc-address> [port]\n"
             "  tailpeer recv [port]\n"
             "\n"
             "--verbose (or TAILPEER_VERBOSE=1) traces every tunnel setup phase for both\n"
             "the client and the server: DERP relay connection, Meow handshake, endpoint\n"
             "advertisement, UDP hole punching (STUN/Disco Ping-Pong), path promotion and\n"
             "the file-service queries. Diagnostics go to stderr.\n"
             "\n"
             "serve files advertises the DERP relay on a reachable address by default; pass\n"
             "--advertise-host when the auto-detected address is not the one peers can use.\n"
             "\n"
             "--debug-path (or TAILPEER_DEBUG_PATH=1) is an internal debug flag: after the\n"
             "operation it waits for the UDP hole punch and prints a machine-readable line\n"
             "  path=direct-udp|derp endpoint=<ip:port> state=<...> direct_sends=<n> ...\n");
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

/// First positional argument (skipping --flags) in argv[2..].
/// True when --verbose is present on the command line or TAILPEER_VERBOSE is set.
bool verbose_enabled(int argc, char** argv) {
  for (int i = 0; i < argc; i += 1) {
    if (std::strcmp(argv[i], "--verbose") == 0) {
      return true;
    }
  }
  const char* env = std::getenv("TAILPEER_VERBOSE");
  return env != nullptr && std::strcmp(env, "0") != 0;
}

/// Routes tailpeer diagnostics to stderr. Always installed so that warnings and
/// errors reach the user; --verbose lowers the threshold to LogLevel::Debug.
void install_diagnostics(bool verbose) {
  set_log_level(verbose ? LogLevel::Debug : LogLevel::Warn);
  const auto start = std::chrono::steady_clock::now();
  set_log_handler([start](LogLevel level, std::string_view message) {
    // Relative timestamps make the ordering of tunnel phases and hole-punch
    // attempts readable (e.g. "how long did promotion take?").
    const auto elapsed =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start);
    const double seconds = static_cast<double>(elapsed.count()) / 1000.0;
    fmt::print(stderr, "[{:>8.3f}s] [tailpeer {}] {}\n", seconds, to_string(level), message);
  });
}

std::uint16_t parse_port(const char* text, const char* what) {
  try {
    const auto value = std::stoul(text);
    if (value > 65535U) {
      throw std::out_of_range("port");
    }
    return static_cast<std::uint16_t>(value);
  } catch (const std::exception&) {
    fmt::print(stderr, "invalid {}: {}\n", what, text);
    std::exit(1);
  }
}

std::string_view first_positional(int argc, char** argv, int from = 2) {
  for (int i = from; i < argc; i += 1) {
    if (argv[i][0] != '-') {
      return argv[i];
    }
  }
  return {};
}

/// True when --debug-path is present on the command line or TAILPEER_DEBUG_PATH is set.
bool debug_path_enabled(int argc, char** argv) {
  for (int i = 0; i < argc; i += 1) {
    if (std::strcmp(argv[i], "--debug-path") == 0) {
      return true;
    }
  }
  const char* env = std::getenv("TAILPEER_DEBUG_PATH");
  return env != nullptr && std::strcmp(env, "0") != 0;
}

const char* path_state_name(PeerPathState state) {
  switch (state) {
  case PeerPathState::NoPath:
    return "NoPath";
  case PeerPathState::Probing:
    return "Probing";
  case PeerPathState::DirectActive:
    return "DirectActive";
  case PeerPathState::Degraded:
    return "Degraded";
  }
  return "?";
}

/// Prints the internal debug line describing which path carries the data.
void print_path_debug(const Client& client) {
  const auto state = client.server_path_state();
  const auto stats = client.magicsock_stats();
  const auto endpoint = client.server_direct_endpoint();
  fmt::print("path={} endpoint={} state={} direct_sends={} derp_fallback_sends={} derp_fallback_dropped={} "
             "udp_packets_sent={} udp_packets_received={} disco_pings_sent={} disco_pongs_received={} "
             "stun_responses={}\n",
             state == PeerPathState::DirectActive ? "direct-udp" : "derp",
             endpoint ? endpoint_to_string(*endpoint) : std::string("-"), path_state_name(state), stats.direct_sends,
             stats.derp_fallback_sends, stats.derp_fallback_dropped, stats.udp_packets_sent, stats.udp_packets_received,
             stats.disco_pings_sent, stats.disco_pongs_received, stats.stun_responses);
}

/// Waits (on the ring) until the direct UDP path is active or the deadline passes,
/// then runs `next`.
void wait_punch_then(dojio::RingEngine& engine, const std::shared_ptr<Client>& client,
                     std::chrono::steady_clock::time_point deadline, std::function<void(dojio::RingEngine&)> next) {
  if (client->server_path_state() == PeerPathState::DirectActive || std::chrono::steady_clock::now() >= deadline) {
    next(engine);
    return;
  }
  engine.submit(dojio::Timer{std::chrono::milliseconds{100}},
                [&engine, client, deadline, next = std::move(next)](dojio::RingEngine&,
                                                                    dojio::Result<dojio::TimeoutResult>) mutable {
                  wait_punch_then(engine, client, deadline, std::move(next));
                });
}

/// Waits for the hole punch, prints the debug path line, and stops the engine.
void report_path_when_punched(dojio::RingEngine& engine, const std::shared_ptr<Client>& client,
                              std::chrono::steady_clock::time_point deadline) {
  wait_punch_then(engine, client, deadline, [engine_ptr = &engine, client](dojio::RingEngine&) {
    print_path_debug(*client);
    engine_ptr->request_stop();
  });
}

} // namespace

int main(int argc, char** argv) {
  install_diagnostics(verbose_enabled(argc, argv));
  // Drop --verbose so the per-subcommand positional parsing stays unchanged.
  std::vector<char*> filtered;
  filtered.reserve(static_cast<std::size_t>(argc));
  for (int i = 0; i < argc; i += 1) {
    if (std::strcmp(argv[i], "--verbose") != 0) {
      filtered.push_back(argv[i]);
    }
  }
  argc = static_cast<int>(filtered.size());
  argv = filtered.data();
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
    const bool debug_path = debug_path_enabled(argc, argv);
    const auto addr_arg = first_positional(argc, argv);
    if (addr_arg.empty()) {
      print_usage();
      return 1;
    }
    ClientOptions options;
    options.server = Addr{std::string(addr_arg)};
    auto client_result = Client::create(*engine, options);
    if (!client_result) {
      fmt::print(stderr, "{}\n", client_result.error().message);
      return 1;
    }
    auto client = std::shared_ptr<Client>(std::move(*client_result));
    client->ping([client, debug_path](dojio::RingEngine& r, Result<PingResult> result) {
      if (!result) {
        fmt::print(stderr, "{}\n", result.error().message);
        r.request_stop();
        return;
      }
      fmt::print("ping: {} us\n", std::chrono::duration_cast<std::chrono::microseconds>(result->latency).count());
      if (debug_path) {
        // Internal debug flag: wait for the hole punch, then report the data path.
        report_path_when_punched(r, client, std::chrono::steady_clock::now() + std::chrono::seconds{5});
      } else {
        r.request_stop();
      }
    });
    run_engine_until_done(*engine, std::chrono::seconds(15));
    client->close();
    return 0;
  }

  if (command == "stun") {
    if (argc < 3) {
      print_usage();
      return 1;
    }
    auto stun_result = StunServer::create(*engine, static_cast<std::uint16_t>(std::stoul(argv[2])));
    if (!stun_result) {
      fmt::print(stderr, "{}\n", stun_result.error().message);
      return 1;
    }
    auto stun = std::move(*stun_result);
    fmt::print(stderr, "stun: listening on 0.0.0.0:{}\n", stun->port());
    engine->process(dojio::RingEngine::ProcessMode::Forever);
    stun->close();
    return 0;
  }

  if (command == "echo") {
    if (argc < 5) {
      print_usage();
      return 1;
    }
    const bool debug_path = debug_path_enabled(argc, argv);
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
    // The actual echo exchange, started either immediately or (with --debug-path)
    // once the UDP hole punch is active so the data provably travels direct.
    auto run_echo = [client, port, message, debug_path](dojio::RingEngine& r) {
      client->dial_tcp_port(port, [client, message, debug_path](dojio::RingEngine& r, Result<TcpStream> stream_result) {
        if (!stream_result) {
          fmt::print(stderr, "{}\n", stream_result.error().message);
          r.request_stop();
          return;
        }
        auto stream = std::make_shared<TcpStream>(std::move(*stream_result));
        auto bytes = std::vector<std::byte>(message.size());
        std::memcpy(bytes.data(), message.data(), message.size());
        stream->write(
            std::move(bytes),
            [stream, client, debug_path](dojio::RingEngine& r2, Result<dojio::WriteResult<std::vector<std::byte>>> wr) {
              if (!wr) {
                fmt::print(stderr, "{}\n", wr.error().message);
                r2.request_stop();
                return;
              }
              stream->close_write([](dojio::RingEngine&, Result<void>) {});
              auto buffer = std::vector<std::byte>(4096);
              stream->read(std::move(buffer), [stream, client,
                                               debug_path](dojio::RingEngine& r3,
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
                if (debug_path) {
                  report_path_when_punched(r3, client, std::chrono::steady_clock::now() + std::chrono::seconds{3});
                } else {
                  r3.request_stop();
                }
              });
            });
      });
    };
    if (debug_path) {
      // Establish the control channel, then wait for the hole punch before sending.
      client->ping([client, run_echo = std::move(run_echo)](dojio::RingEngine& r, Result<PingResult> result) mutable {
        if (!result) {
          fmt::print(stderr, "{}\n", result.error().message);
          r.request_stop();
          return;
        }
        wait_punch_then(r, client, std::chrono::steady_clock::now() + std::chrono::seconds{5},
                        [run_echo = std::move(run_echo)](dojio::RingEngine& r2) mutable { run_echo(r2); });
      });
    } else {
      run_echo(*engine);
    }
    run_engine_until_done(*engine, std::chrono::seconds(20));
    client->close();
    return 0;
  }

  if (command == "serve") {
    if (argc < 3) {
      print_usage();
      return 1;
    }
    if (std::string_view(argv[2]) == "files") {
      std::string directory = ".";
      ServerOptions options;
      // Hole punching needs a reachable DERP relay (control channel) and a STUN
      // responder so NAT'd peers learn their externally mapped endpoint, so both
      // are enabled by default here.
      options.enable_stun = true;
      for (int index = 3; index < argc; index += 1) {
        const std::string_view flag = argv[index];
        if (flag == "--advertise-host" && index + 1 < argc) {
          options.advertise_host = argv[++index];
        } else if (flag == "--bind-host" && index + 1 < argc) {
          options.derp_bind_host = argv[++index];
        } else if (flag == "--derp-port" && index + 1 < argc) {
          options.derp_port = parse_port(argv[++index], "DERP port");
        } else if (flag == "--stun-port" && index + 1 < argc) {
          options.stun_port = parse_port(argv[++index], "STUN port");
        } else if (flag == "--no-stun") {
          options.enable_stun = false;
        } else if (flag.starts_with("-")) {
          fmt::print(stderr, "unknown serve files option: {}\n", flag);
          print_usage();
          return 1;
        } else {
          directory = argv[index];
        }
      }
      // The CLI always serves read-only; a trailing :ro/:rw/:wo/:wo+ suffix is
      // accepted for compatibility but ignored.
      const auto colon = directory.rfind(':');
      if (colon != std::string::npos) {
        const auto suffix = directory.substr(colon + 1);
        if (suffix == "ro" || suffix == "rw" || suffix == "wo" || suffix == "wo+") {
          directory = directory.substr(0, colon);
        }
      }
      services::FileServiceConfig config;
      config.directory = directory;
      config.mode = services::FileServeMode::ReadOnly;
      auto server_result = Server::create(*engine, options);
      if (!server_result) {
        fmt::print(stderr, "{}\n", server_result.error().message);
        return 1;
      }
      auto server = std::shared_ptr<Server>(std::move(*server_result));
      auto attached = services::attach_file_service(*engine, *server, config);
      if (!attached) {
        fmt::print(stderr, "{}\n", attached.error().message);
        return 1;
      }
      server->start([directory](dojio::RingEngine&, Result<Addr> addr) {
        if (!addr) {
          fmt::print(stderr, "{}\n", addr.error().message);
          return;
        }
        fmt::print(stderr, "serving {} read-only\nserver address: {}\n", directory, addr->str());
      });
      engine->process(dojio::RingEngine::ProcessMode::Forever);
      server->close();
      return 0;
    }

    // Any other `serve` argument is the DERP port for the echo demo server.
    ServerOptions options;
    options.enable_stun = true;
    options.derp_port = parse_port(argv[2], "DERP port");
    for (int i = 3; i < argc; i += 1) {
      const std::string_view flag = argv[i];
      if (flag == "--advertise-host" && i + 1 < argc) {
        options.advertise_host = argv[++i];
      } else if (flag == "--bind-host" && i + 1 < argc) {
        options.derp_bind_host = argv[++i];
      } else if (flag == "--stun-port" && i + 1 < argc) {
        options.stun_port = parse_port(argv[++i], "STUN port");
      } else if (flag == "--stun-server" && i + 1 < argc) {
        options.stun_servers.emplace_back(argv[++i]);
      } else {
        fmt::print(stderr, "unknown serve option: {}\n", flag);
        print_usage();
        return 1;
      }
    }
    auto server_result = Server::create(*engine, options);
    if (!server_result) {
      fmt::print(stderr, "{}\n", server_result.error().message);
      return 1;
    }
    auto server = std::shared_ptr<Server>(std::move(*server_result));
    server->set_on_tcp([](dojio::RingEngine&, std::uint16_t, TcpStream stream) {
      auto stream_state = std::make_shared<TcpStream>(std::move(stream));
      auto buffer = std::vector<std::byte>(4096);
      stream_state->read(std::move(buffer), [stream_state](dojio::RingEngine&,
                                                           Result<dojio::ReadResult<std::vector<std::byte>>> result) {
        if (!result || result->size == 0) {
          stream_state->close();
          return;
        }
        auto data = std::move(result->buffer);
        data.resize(static_cast<std::size_t>(result->size));
        stream_state->write(std::move(data),
                            [stream_state](dojio::RingEngine&, Result<dojio::WriteResult<std::vector<std::byte>>> wr) {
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
        fmt::print(stderr, "server address: {}\n", addr->str());
      }
    });
    engine->process(dojio::RingEngine::ProcessMode::Forever);
    server->close();
    return 0;
  }

  if (command == "ls") {
    bool long_format = false;
    int index = 2;
    if (index < argc && std::strcmp(argv[index], "-l") == 0) {
      long_format = true;
      ++index;
    }
    if (index >= argc) {
      print_usage();
      return 1;
    }
    std::string host;
    std::string path;
    if (!services::split_remote_arg(argv[index], host, path)) {
      host = argv[index];
      path = ".";
    }
    if (path.empty()) {
      path = ".";
    }
    services::LsOptions options;
    options.client.server = Addr{host};
    options.remote_path = path;
    bool done = false;
    bool ok = true;
    services::list_files(
        *engine, options,
        [&done, &ok, long_format](dojio::RingEngine& r, Result<PmrVector<services::RemoteFileEntry>> entries) {
          if (!entries) {
            ok = false;
            fmt::print(stderr, "{}\n", entries.error().message);
          } else {
            for (const auto& entry : *entries) {
              fmt::print("{}\n", services::format_ls_entry(entry, long_format));
            }
          }
          done = true;
          r.request_stop();
        });
    if (!done) {
      engine->submit(dojio::Timer{std::chrono::seconds(10)},
                     [&done, &ok](dojio::RingEngine& r, dojio::Result<dojio::TimeoutResult>) {
                       if (!done) {
                         ok = false;
                         fmt::print(stderr, "operation timed out\n");
                         r.request_stop();
                       }
                     });
      engine->process(dojio::RingEngine::ProcessMode::Forever);
    }
    return ok ? 0 : 1;
  }

  if (command == "cp") {
    bool recursive = false;
    bool preserve = false;
    std::uint16_t port = services::k_default_files_port;
    int index = 2;
    for (; index < argc; ++index) {
      const std::string_view flag = argv[index];
      if (flag == "-r") {
        recursive = true;
      } else if (flag == "-p") {
        preserve = true;
      } else if (flag == "-P" && index + 1 < argc) {
        port = static_cast<std::uint16_t>(std::stoul(argv[++index]));
      } else if (flag.starts_with("-P") && flag.size() > 2) {
        port = static_cast<std::uint16_t>(std::stoul(std::string(flag.substr(2))));
      } else {
        break;
      }
    }
    if (argc - index != 2) {
      fmt::print(stderr, "cp requires exactly one source and one target\n");
      return 1;
    }
    const std::string_view source_arg = argv[index];
    const std::string_view target_arg = argv[index + 1];
    std::string source_host;
    std::string source_path;
    std::string target_host;
    std::string target_path;
    const bool source_remote = services::split_remote_arg(source_arg, source_host, source_path);
    const bool target_remote = services::split_remote_arg(target_arg, target_host, target_path);
    if (source_remote == target_remote) {
      fmt::print(stderr, "cp needs exactly one remote <tc-address>[:path] argument\n");
      return 1;
    }
    services::CpOptions options;
    options.port = port;
    options.recursive = recursive;
    options.preserve_attrs = preserve;
    if (target_remote) {
      options.direction = services::CopyDirection::Upload;
      options.client.server = Addr{target_host};
      options.sources.push_back(std::string(source_arg));
      if (target_path.empty()) {
        target_path = std::filesystem::path(source_arg).filename().string();
      }
      options.target = std::move(target_path);
    } else {
      options.direction = services::CopyDirection::Download;
      options.client.server = Addr{source_host};
      options.sources.push_back(source_path.empty() ? "." : std::move(source_path));
      std::filesystem::path local_target(target_arg);
      if (std::filesystem::is_directory(local_target)) {
        local_target /= std::filesystem::path(options.sources.front()).filename();
      }
      options.target = local_target.string();
    }
    bool done = false;
    bool ok = true;
    services::copy_files(*engine, options, [&done, &ok](dojio::RingEngine& r, Result<services::CopyStats> stats) {
      if (!stats) {
        ok = false;
        fmt::print(stderr, "{}\n", stats.error().message);
      } else {
        fmt::print("copied {} bytes\n", stats->bytes_copied);
      }
      done = true;
      r.request_stop();
    });
    if (!done) {
      engine->submit(dojio::Timer{std::chrono::seconds(30)},
                     [&done, &ok](dojio::RingEngine& r, dojio::Result<dojio::TimeoutResult>) {
                       if (!done) {
                         ok = false;
                         fmt::print(stderr, "operation timed out\n");
                         r.request_stop();
                       }
                     });
      engine->process(dojio::RingEngine::ProcessMode::Forever);
    }
    return ok ? 0 : 1;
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
    engine->submit(dojio::Timer{std::chrono::seconds(30)},
                   [&done](dojio::RingEngine& r, dojio::Result<dojio::TimeoutResult>) {
                     if (!done) {
                       r.request_stop();
                     }
                   });
    engine->process(dojio::RingEngine::ProcessMode::Forever);
    return 0;
  }

  if (command == "recv") {
    services::RecvOptions options;
    options.server.enable_stun = true;
    if (argc >= 3) {
      options.server.derp_port = parse_port(argv[2], "DERP port");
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
