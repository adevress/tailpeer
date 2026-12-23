#include <charconv>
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
#include <vector>

#include <dojio/dojio_memory.hpp>
#include <dojio/fiber.hpp>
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
             "  tailpeer tool ping <tc-address> [--debug-path] [--timeout <seconds>]\n"
             "  tailpeer tool stun <port>\n"
             "  tailpeer serve [--port <port>] [--region <id>] [--derp-map <url>] [--derp-map-url <url>]\n"
             "  tailpeer serve files [<directory>] [--region <id>] [--derp-map <url>]\n"
             "  tailpeer ls [-l] <tc-address>[:path]\n"
             "  tailpeer cp [-P <port>] <source> <target>\n"
             "  tailpeer pipe send <tc-address> [port]\n"
             "  tailpeer pipe recv [port]\n"
             "\n"
             "--verbose (or TAILPEER_VERBOSE=1) enables debug tracing on stderr.\n"
             "Commands are direct-style fibers on dojio::effio; there are no callbacks.\n");
}

bool verbose_enabled(int argc, char** argv) {
  for (int i = 0; i < argc; i += 1) {
    if (std::strcmp(argv[i], "--verbose") == 0) {
      return true;
    }
  }
  const char* env = std::getenv("TAILPEER_VERBOSE");
  return env != nullptr && std::strcmp(env, "0") != 0;
}

bool allow_insecure_for_tests_env() noexcept {
  const char* env = std::getenv("TAILPEER_ALLOW_INSECURE_FOR_TESTS");
  return env != nullptr && std::strcmp(env, "1") == 0;
}

void install_diagnostics(bool verbose) {
  set_log_level(verbose ? LogLevel::Debug : LogLevel::Warn);
  const auto start = std::chrono::steady_clock::now();
  set_log_handler([start](LogLevel level, std::string_view message) {
    const auto elapsed =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start);
    const double seconds = static_cast<double>(elapsed.count()) / 1000.0;
    fmt::print(stderr, "[{:>8.3f}s] [tailpeer {}] {}\n", seconds, to_string(level), message);
  });
}

std::optional<std::uint16_t> parse_port(std::string_view text) noexcept {
  std::uint32_t port = 0;
  const auto [ptr, ec] = std::from_chars(text.data(), text.data() + text.size(), port);
  if (ec != std::errc{} || ptr != text.data() + text.size() || port > 65535U) {
    return std::nullopt;
  }
  return static_cast<std::uint16_t>(port);
}

std::optional<std::int64_t> parse_positive_int(std::string_view text) noexcept {
  std::int64_t value = 0;
  const auto [ptr, ec] = std::from_chars(text.data(), text.data() + text.size(), value);
  if (ec != std::errc{} || ptr != text.data() + text.size() || value <= 0) {
    return std::nullopt;
  }
  return value;
}

std::optional<IpEndpoint> parse_nat_gateway_env() {
  const char* env = std::getenv("TAILPEER_NAT_GATEWAY");
  if (env == nullptr || env[0] == '\0') {
    return std::nullopt;
  }
  const std::string_view text(env);
  const auto colon = text.rfind(':');
  if (colon == std::string_view::npos) {
    return std::nullopt;
  }
  const auto host = text.substr(0, colon);
  const auto port_text = text.substr(colon + 1);
  std::uint32_t port = 0;
  const auto [ptr, ec] = std::from_chars(port_text.data(), port_text.data() + port_text.size(), port);
  if (ec != std::errc{} || ptr != port_text.data() + port_text.size() || port > 65535U) {
    return std::nullopt;
  }
  auto parsed = dojio::Ipv4Endpoint::parse(host, static_cast<std::uint16_t>(port));
  if (!parsed) {
    return std::nullopt;
  }
  return IpEndpoint{*parsed};
}

std::string_view first_positional(int argc, char** argv, int from = 2) {
  for (int i = from; i < argc; i += 1) {
    const std::string_view arg = argv[i];
    if (arg == "--timeout" || arg == "--region" || arg == "--derp-map" || arg == "--derp-map-url" || arg == "-P") {
      i += 1;
      continue;
    }
    if (!arg.starts_with('-')) {
      return arg;
    }
  }
  return {};
}

void print_path_debug(const Client& client) {
  const auto state = client.server_path_state();
  const auto endpoint = client.server_direct_endpoint();
  const auto stats = client.magicsock_stats();
  const char* path = state == PeerPathState::DirectActive ? "direct-udp" : "derp";
  const std::string endpoint_text = endpoint ? endpoint_to_string(*endpoint) : "none";
  fmt::print("path={} endpoint={} state={} direct_sends={} derp_fallback_sends={} stun_responses={} "
             "call_me_maybe_received={}\n",
             path, endpoint_text, to_string(state), stats.direct_sends, stats.derp_fallback_sends, stats.stun_responses,
             stats.call_me_maybe_received);
}

} // namespace

int main(int argc, char** argv) {
  install_diagnostics(verbose_enabled(argc, argv));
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

  if (std::string_view(argv[1]) == "tool" || std::string_view(argv[1]) == "pipe") {
    const std::string_view group = argv[1];
    if (argc < 3) {
      fmt::print(stderr, "{} requires a subcommand\n", group);
      print_usage();
      return 1;
    }
    const std::string_view subcommand = argv[2];
    const bool known =
        group == "tool" ? subcommand == "ping" || subcommand == "stun" : subcommand == "send" || subcommand == "recv";
    if (!known) {
      fmt::print(stderr, "unknown {} subcommand: {}\n", group, subcommand);
      print_usage();
      return 1;
    }
    filtered.erase(filtered.begin() + 1);
    argc -= 1;
    argv = filtered.data();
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

  int exit_code = 0;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 2048}}, [&] {
    dojio::SharedValue<Server> keep_server;
    dojio::SharedValue<StunServer> keep_stun;
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      if (command == "ping") {
        if (argc < 3) {
          print_usage();
          exit_code = 1;
          return;
        }
        const std::string_view addr_arg = first_positional(argc, argv);
        if (addr_arg.empty()) {
          print_usage();
          exit_code = 1;
          return;
        }
        bool debug_path = false;
        auto timeout = std::chrono::seconds{15};
        for (int i = 2; i < argc; i += 1) {
          const std::string_view flag = argv[i];
          if (flag == "--debug-path") {
            debug_path = true;
          } else if (flag == "--timeout" && i + 1 < argc) {
            const auto secs = parse_positive_int(argv[i + 1]);
            if (!secs) {
              fmt::print(stderr, "invalid --timeout value: {}\n", argv[i + 1]);
              exit_code = 1;
              return;
            }
            timeout = std::chrono::seconds{*secs};
            i += 1;
          }
        }
        ClientOptions options;
        options.server = Addr{std::string(addr_arg)};
        options.udp_nat_gateway = parse_nat_gateway_env();
        options.allow_insecure_for_tests = allow_insecure_for_tests_env();
        auto client_result = Client::connect(sw, options);
        if (!client_result) {
          fmt::print(stderr, "{}\n", client_result.error().message);
          exit_code = 1;
          return;
        }
        Client client = std::move(*client_result);
        auto ping_result = client.ping(timeout);
        if (!ping_result) {
          fmt::print(stderr, "{}\n", ping_result.error().message);
          exit_code = 1;
          return;
        }
        fmt::print("ping: {} us\n",
                   std::chrono::duration_cast<std::chrono::microseconds>(ping_result->latency).count());
        if (debug_path) {
          const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{4};
          while (client.server_path_state() != PeerPathState::DirectActive &&
                 std::chrono::steady_clock::now() < deadline) {
            static_cast<void>(dojio::effio::sleep(std::chrono::milliseconds{20}));
          }
          print_path_debug(client);
        }
        client.close();
        return;
      }

      if (command == "stun") {
        if (argc < 3) {
          print_usage();
          exit_code = 1;
          return;
        }
        const auto port = parse_port(argv[2]);
        if (!port) {
          fmt::print(stderr, "invalid stun port: {}\n", argv[2]);
          exit_code = 1;
          return;
        }
        auto stun = StunServer::start(sw, *port);
        if (!stun) {
          fmt::print(stderr, "{}\n", stun.error().message);
          exit_code = 1;
          return;
        }
        keep_stun = dojio::SharedValue<StunServer>::make(std::move(*stun));
        fmt::print(stderr, "stun: listening on 0.0.0.0:{}\n", keep_stun->port());
        return;
      }

      if (command == "serve") {
        const bool files_mode = argc >= 3 && std::string_view(argv[2]) == "files";
        ServerOptions options;
        options.udp_nat_gateway = parse_nat_gateway_env();
        std::uint16_t echo_port = 1234;
        std::string directory = ".";
        for (int index = files_mode ? 3 : 2; index < argc; index += 1) {
          const std::string_view flag = argv[index];
          if (flag == "--region" && index + 1 < argc) {
            const std::string_view value = argv[index + 1];
            std::int64_t region_id = 0;
            const auto [ptr, ec] = std::from_chars(value.data(), value.data() + value.size(), region_id);
            if (ec != std::errc{} || ptr != value.data() + value.size()) {
              fmt::print(stderr, "invalid --region value: {}\n", value);
              exit_code = 1;
              return;
            }
            options.region_id = region_id;
            index += 1;
          } else if ((flag == "--derp-map" || flag == "--derp-map-url") && index + 1 < argc) {
            options.derp_map_url = argv[index + 1];
            index += 1;
          } else if (!files_mode && flag == "--port" && index + 1 < argc) {
            const auto parsed_port = parse_port(argv[index + 1]);
            if (!parsed_port) {
              fmt::print(stderr, "invalid --port value: {}\n", argv[index + 1]);
              exit_code = 1;
              return;
            }
            echo_port = *parsed_port;
            index += 1;
          } else if (files_mode && !flag.starts_with("-")) {
            directory = argv[index];
          } else {
            fmt::print(stderr, "unknown serve{} option: {}\n", files_mode ? " files" : "", flag);
            print_usage();
            exit_code = 1;
            return;
          }
        }

        auto server_result = Server::start(sw, options);
        if (!server_result) {
          fmt::print(stderr, "{}\n", server_result.error().message);
          exit_code = 1;
          return;
        }
        keep_server = dojio::SharedValue<Server>::make(std::move(*server_result));
        auto server = keep_server;

        if (files_mode) {
          auto parsed_config = services::FileServiceConfig::parse(directory);
          if (!parsed_config) {
            fmt::print(stderr, "{}\n", parsed_config.error().message);
            server->close();
            sw.cancel();
            exit_code = 1;
            return;
          }
          services::FileServiceConfig config = std::move(*parsed_config);
          auto attached = services::attach_file_service(sw, *server, config);
          if (!attached) {
            fmt::print(stderr, "{}\n", attached.error().message);
            server->close();
            sw.cancel();
            exit_code = 1;
            return;
          }
          const char* mode_name = "read-only";
          switch (config.mode) {
          case services::FileServeMode::ReadOnly:
            mode_name = "read-only";
            break;
          case services::FileServeMode::ReadWrite:
            mode_name = "read-write";
            break;
          case services::FileServeMode::WriteOnly:
            mode_name = "write-only";
            break;
          case services::FileServeMode::WriteOnlyPlus:
            mode_name = "write-only+";
            break;
          }
          fmt::print(stderr, "serving {} {}\nserver address: {}\n", config.directory, mode_name,
                     server->tailcat_addr().str());
          return;
        }

        auto listener = server->listen_tcp(echo_port);
        if (!listener) {
          fmt::print(stderr, "{}\n", listener.error().message);
          server->close();
          sw.cancel();
          exit_code = 1;
          return;
        }
        fmt::print(stderr, "server address: {}\n", server->tailcat_addr().str());
        auto listener_state = dojio::SharedValue<Listener>::make(std::move(*listener));
        auto active_echo = dojio::SharedValue<std::uint64_t>::make(0U);
        constexpr std::uint64_t k_max_echo_connections = 64U;
        dojio::effio::Switch* sw_ptr = &sw;
        sw.fork([listener_state, server, sw_ptr, active_echo] {
          while (true) {
            auto accepted = listener_state->accept_tcp();
            if (!accepted) {
              return;
            }
            if (*active_echo >= k_max_echo_connections) {
              accepted->close();
              continue;
            }
            *active_echo += 1U;
            sw_ptr->fork([stream = std::move(*accepted), active_echo]() mutable {
              struct Guard {
                dojio::SharedValue<std::uint64_t> count;
                ~Guard() {
                  if (*count > 0U) {
                    *count -= 1U;
                  }
                }
              } guard{active_echo};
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
        return;
      }

      if (command == "ls") {
        bool long_format = false;
        int index = 2;
        if (index < argc && std::strcmp(argv[index], "-l") == 0) {
          long_format = true;
          index += 1;
        }
        if (index >= argc) {
          print_usage();
          exit_code = 1;
          return;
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
        ClientOptions client_options;
        client_options.server = Addr{host};
        client_options.udp_nat_gateway = parse_nat_gateway_env();
        client_options.allow_insecure_for_tests = allow_insecure_for_tests_env();
        auto client_result = Client::connect(sw, client_options);
        if (!client_result) {
          fmt::print(stderr, "{}\n", client_result.error().message);
          exit_code = 1;
          return;
        }
        Client client = std::move(*client_result);
        services::LsOptions options;
        options.remote_path = path;
        auto entries = services::list_files(client, options);
        if (!entries) {
          fmt::print(stderr, "{}\n", entries.error().message);
          exit_code = 1;
          return;
        }
        for (const auto& entry : *entries) {
          fmt::print("{}\n", services::format_ls_entry(entry, long_format));
        }
        client.close();
        return;
      }

      if (command == "cp") {
        std::uint16_t port = services::k_default_files_port;
        int index = 2;
        for (; index < argc; ++index) {
          const std::string_view flag = argv[index];
          if (flag == "-r" || flag == "-p") {
            fmt::print(stderr, "cp option {} is not supported\n", flag);
            exit_code = 1;
            return;
          } else if (flag == "-P" && index + 1 < argc) {
            const auto parsed_port = parse_port(argv[++index]);
            if (!parsed_port) {
              fmt::print(stderr, "invalid -P port: {}\n", argv[index]);
              exit_code = 1;
              return;
            }
            port = *parsed_port;
          } else if (flag.starts_with("-P") && flag.size() > 2) {
            const auto parsed_port = parse_port(flag.substr(2));
            if (!parsed_port) {
              fmt::print(stderr, "invalid -P port: {}\n", flag.substr(2));
              exit_code = 1;
              return;
            }
            port = *parsed_port;
          } else {
            break;
          }
        }
        if (argc - index != 2) {
          fmt::print(stderr, "cp requires exactly one source and one target\n");
          exit_code = 1;
          return;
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
          exit_code = 1;
          return;
        }
        ClientOptions client_options;
        client_options.udp_nat_gateway = parse_nat_gateway_env();
        client_options.allow_insecure_for_tests = allow_insecure_for_tests_env();
        services::CpOptions options;
        options.port = port;
        if (target_remote) {
          options.direction = services::CopyDirection::Upload;
          client_options.server = Addr{target_host};
          options.sources.push_back(std::string(source_arg));
          if (target_path.empty()) {
            target_path = std::filesystem::path(source_arg).filename().string();
          }
          options.target = std::move(target_path);
        } else {
          options.direction = services::CopyDirection::Download;
          client_options.server = Addr{source_host};
          options.sources.push_back(source_path.empty() ? "." : std::move(source_path));
          std::filesystem::path local_target(target_arg);
          if (std::filesystem::is_directory(local_target)) {
            const auto fname = std::filesystem::path(options.sources.front()).filename();
            if (fname.empty() || fname == "." || fname == "..") {
              fmt::print(stderr, "invalid remote filename for directory target\n");
              exit_code = 1;
              return;
            }
            local_target /= fname;
          }
          options.target = local_target.string();
        }
        auto client_result = Client::connect(sw, client_options);
        if (!client_result) {
          fmt::print(stderr, "{}\n", client_result.error().message);
          exit_code = 1;
          return;
        }
        Client client = std::move(*client_result);
        auto stats = services::copy_files(client, options);
        if (!stats) {
          fmt::print(stderr, "{}\n", stats.error().message);
          client.close();
          sw.cancel();
          exit_code = 1;
          return;
        }
        fmt::print("copied {} bytes\n", stats->bytes_copied);
        client.close();
        return;
      }

      if (command == "send") {
        if (argc < 3) {
          print_usage();
          exit_code = 1;
          return;
        }
        ClientOptions client_options;
        client_options.server = Addr{argv[2]};
        client_options.udp_nat_gateway = parse_nat_gateway_env();
        client_options.allow_insecure_for_tests = allow_insecure_for_tests_env();
        services::SendOptions options;
        if (argc >= 4) {
          const auto parsed_port = parse_port(argv[3]);
          if (!parsed_port) {
            fmt::print(stderr, "invalid port: {}\n", argv[3]);
            exit_code = 1;
            return;
          }
          options.port = *parsed_port;
        }
        auto client_result = Client::connect(sw, client_options);
        if (!client_result) {
          fmt::print(stderr, "{}\n", client_result.error().message);
          exit_code = 1;
          return;
        }
        Client client = std::move(*client_result);
        auto stats = services::send_stream(client, options);
        if (!stats) {
          fmt::print(stderr, "{}\n", stats.error().message);
          client.close();
          sw.cancel();
          exit_code = 1;
          return;
        }
        fmt::print("sent {} bytes\n", stats->bytes);
        client.close();
        return;
      }

      if (command == "recv") {
        ServerOptions server_options;
        server_options.udp_nat_gateway = parse_nat_gateway_env();
        for (int index = 2; index < argc; index += 1) {
          const std::string_view flag = argv[index];
          if (flag == "--region" && index + 1 < argc) {
            const std::string_view value = argv[index + 1];
            std::int64_t region_id = 0;
            const auto [ptr, ec] = std::from_chars(value.data(), value.data() + value.size(), region_id);
            if (ec != std::errc{} || ptr != value.data() + value.size()) {
              fmt::print(stderr, "invalid --region value: {}\n", value);
              exit_code = 1;
              return;
            }
            server_options.region_id = region_id;
            index += 1;
          } else if ((flag == "--derp-map" || flag == "--derp-map-url") && index + 1 < argc) {
            server_options.derp_map_url = argv[index + 1];
            index += 1;
          } else if (!flag.starts_with("-")) {
            // Legacy positional port argument is accepted and ignored.
          } else {
            fmt::print(stderr, "unknown pipe recv option: {}\n", flag);
            exit_code = 1;
            return;
          }
        }
        auto server_result = Server::start(sw, server_options);
        if (!server_result) {
          fmt::print(stderr, "{}\n", server_result.error().message);
          exit_code = 1;
          return;
        }
        auto server = dojio::SharedValue<Server>::make(std::move(*server_result));
        fmt::print(stderr, "server address: {}\n", server->tailcat_addr().str());
        services::RecvOptions options;
        auto stats = services::recv_stream(*server, options);
        if (!stats) {
          fmt::print(stderr, "{}\n", stats.error().message);
          server->close();
          sw.cancel();
          exit_code = 1;
          return;
        }
        fmt::print(stderr, "received {} bytes\n", stats->bytes);
        server->close();
        return;
      }

      print_usage();
      exit_code = 1;
    });
  });
  if (!run) {
    fmt::print(stderr, "scheduler error: {}\n", run.error().message);
    return 1;
  }
  return exit_code;
}
