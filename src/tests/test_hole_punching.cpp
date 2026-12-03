#include <doctest/doctest.h>

#include <chrono>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include <arpa/inet.h>
#include <cerrno>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <dojio/ring_engine.hpp>
#include <dojio/socket.hpp>
#include <dojio/timer.hpp>
#include <fmt/format.h>
#include <tailpeer/client.hpp>
#include <tailpeer/diagnostics.hpp>
#include <tailpeer/server.hpp>
#include <tailpeer/stun.hpp>

#include "../tailpeer/log.hpp"

using namespace tailpeer;

namespace {

/// First non-loopback IPv4 address of this host, or an empty string when the
/// host only has loopback (some sandboxes).
std::string non_loopback_ipv4() {
  ifaddrs* interfaces = nullptr;
  if (::getifaddrs(&interfaces) != 0) {
    return {};
  }
  std::string choice;
  for (ifaddrs* it = interfaces; it != nullptr; it = it->ifa_next) {
    if (it->ifa_addr == nullptr || it->ifa_addr->sa_family != AF_INET) {
      continue;
    }
    const auto* address = reinterpret_cast<const sockaddr_in*>(it->ifa_addr);
    const std::uint32_t host = ntohl(address->sin_addr.s_addr);
    if (host == 0U || (host >> 24U) == 127U) {
      continue;
    }
    choice =
        fmt::format("{}.{}.{}.{}", (host >> 24U) & 0xFFU, (host >> 16U) & 0xFFU, (host >> 8U) & 0xFFU, host & 0xFFU);
    break;
  }
  ::freeifaddrs(interfaces);
  return choice;
}

/// Runs the ring until `predicate()` is true, a timeout fires, or `timeout`
/// elapses. The timeout timer keeps `process(WaitOnce)` from blocking forever
/// when nothing else is pending.
template <typename Predicate>
bool wait_for(dojio::RingEngine& engine, Predicate predicate, std::chrono::nanoseconds timeout) {
  bool timed_out = false;
  engine.submit(dojio::Timer{timeout}, [&timed_out](dojio::RingEngine& ring, dojio::Result<dojio::TimeoutResult>) {
    timed_out = true;
    ring.request_stop();
  });
  // Evaluate the predicate once per iteration and cache it: predicates are
  // allowed to have side effects (e.g. receiving a datagram), so the final
  // answer must not be a second, fresh call.
  bool satisfied = predicate();
  while (!satisfied && !timed_out) {
    engine.process(dojio::RingEngine::ProcessMode::WaitOnce);
    satisfied = predicate();
  }
  return satisfied;
}

struct ParsedAddress {
  std::string host_name;
  std::int32_t derp_port = 0;
  std::int32_t stun_port = 0;
};

ParsedAddress parse_server_address(const Addr& addr) {
  const auto info = addr.parse();
  if (!info || info->region.empty() || info->region.front().nodes.empty()) {
    return {};
  }
  const auto& node = info->region.front().nodes.front();
  return ParsedAddress{node.host_name, node.derp_port, node.stun_port};
}

/// Captures diagnostic messages for the lifetime of the object and restores the
/// default (quiet) library state afterwards.
class LogCapture {
public:
  explicit LogCapture(LogLevel level) {
    set_log_handler([this](LogLevel message_level, std::string_view message) {
      messages.emplace_back(std::string(to_string(message_level)) + ": " + std::string(message));
    });
    set_log_level(level);
  }
  ~LogCapture() {
    set_log_handler({});
    set_log_level(LogLevel::Warn);
  }
  LogCapture(const LogCapture&) = delete;
  LogCapture& operator=(const LogCapture&) = delete;

  std::vector<std::string> messages;
};

} // namespace

TEST_CASE("server advertises a reachable DERP relay by default") {
  auto engine_result = dojio::RingEngine::create();
  REQUIRE(engine_result.has_value());
  auto engine = std::move(*engine_result);

  // Defaults: advertise_host and derp_bind_host empty (auto).
  ServerOptions options;
  options.derp_port = 0;
  auto server = Server::create(*engine, options);
  REQUIRE(server.has_value());

  const auto parsed = parse_server_address((*server)->tailcat_addr());
  CHECK_FALSE(parsed.host_name.empty());
  CHECK(parsed.derp_port > 0);

  if (non_loopback_ipv4().empty()) {
    MESSAGE("host has no non-loopback IPv4: auto-detection falls back to loopback");
  } else {
    // Regression: `serve files` used to advertise 127.0.0.1, so every remote
    // client connected to its own loopback and got ECONNREFUSED.
    CHECK(parsed.host_name != "127.0.0.1");
    CHECK(parsed.host_name.rfind("127.", 0) != 0);
  }
  (*server)->close();
}

TEST_CASE("advertised DERP relay is reachable on its advertised address") {
  const auto host = non_loopback_ipv4();
  if (host.empty()) {
    MESSAGE("skipping: host has no non-loopback IPv4");
    return;
  }
  auto engine_result = dojio::RingEngine::create();
  REQUIRE(engine_result.has_value());
  auto engine = std::move(*engine_result);

  ServerOptions options;
  options.advertise_host = host;
  options.derp_port = 0;
  auto server = Server::create(*engine, options);
  REQUIRE(server.has_value());

  const auto addr = (*server)->tailcat_addr();
  const auto parsed = parse_server_address(addr);
  REQUIRE(parsed.host_name == host);
  REQUIRE(parsed.derp_port > 0);

  // The relay must be bound on the advertised interface, not just loopback.
  // With the old INADDR_LOOPBACK bind this connect failed with ECONNREFUSED.
  const auto endpoint = dojio::Ipv4Endpoint::parse(host, static_cast<std::uint16_t>(parsed.derp_port));
  REQUIRE(endpoint.has_value());
  const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  REQUIRE(fd >= 0);
  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(endpoint->address);
  address.sin_port = htons(endpoint->port);
  const int rc = ::connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address));
  const int saved_errno = errno;
  ::close(fd);
  CHECK_MESSAGE(rc == 0, "connect to the advertised relay failed: ", std::strerror(saved_errno));

  // And the full tunnel bootstrap (the `serve files` + `ls` scenario) works
  // through that advertised address.
  auto client_result = Client::create(*engine, ClientOptions{.server = addr});
  REQUIRE(client_result.has_value());
  auto client = std::shared_ptr<Client>(std::move(*client_result));
  bool done = false;
  bool pinged = false;
  std::string error;
  client->ping([&done, &pinged, &error](dojio::RingEngine&, Result<PingResult> result) {
    done = true;
    pinged = result.has_value();
    if (!result) {
      error = result.error().message;
    }
  });
  REQUIRE(wait_for(*engine, [&done] { return done; }, std::chrono::seconds{15}));
  CHECK_MESSAGE(pinged, error);

  client->close();
  (*server)->close();
}

TEST_CASE("server advertises a working STUN responder when enabled") {
  auto engine_result = dojio::RingEngine::create();
  REQUIRE(engine_result.has_value());
  auto engine = std::move(*engine_result);

  ServerOptions options;
  options.advertise_host = "127.0.0.1";
  options.enable_stun = true;
  options.derp_port = 0;
  auto server = Server::create(*engine, options);
  REQUIRE(server.has_value());

  const auto parsed = parse_server_address((*server)->tailcat_addr());
  // Regression: serve files advertised STUNPort 0, so NAT'd peers never learned
  // their reflexive endpoint.
  REQUIRE(parsed.stun_port > 0);

  const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  REQUIRE(fd >= 0);
  sockaddr_in local{};
  local.sin_family = AF_INET;
  local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  local.sin_port = 0;
  REQUIRE(::bind(fd, reinterpret_cast<sockaddr*>(&local), sizeof(local)) == 0);
  socklen_t length = sizeof(local);
  REQUIRE(::getsockname(fd, reinterpret_cast<sockaddr*>(&local), &length) == 0);
  const auto source_port = ntohs(local.sin_port);

  const auto request = make_stun_binding_request();
  const auto packet = encode_stun_binding_request(request, "tailpeer-test");
  sockaddr_in responder{};
  responder.sin_family = AF_INET;
  responder.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  responder.sin_port = htons(static_cast<std::uint16_t>(parsed.stun_port));
  REQUIRE(::sendto(fd, packet.data(), packet.size(), 0, reinterpret_cast<sockaddr*>(&responder), sizeof(responder)) ==
          static_cast<ssize_t>(packet.size()));

  std::vector<std::uint8_t> response(2048);
  ssize_t received = -1;
  const bool answered = wait_for(
      *engine,
      [&received, &response, fd]() {
        received = ::recv(fd, response.data(), response.size(), MSG_DONTWAIT);
        return received > 0;
      },
      std::chrono::seconds{5});
  if (!answered) {
    MESSAGE("stun port=", parsed.stun_port, " received=", received, " errno=", errno);
  }
  REQUIRE(answered);
  ::close(fd);

  const auto mapped = parse_stun_binding_response(
      std::span<const std::uint8_t>(response.data(), static_cast<std::size_t>(received)), request.tx_id);
  REQUIRE(mapped.has_value());
  CHECK_FALSE(mapped->is_ipv6);
  // The responder reports the observed source: our loopback socket.
  CHECK(mapped->ipv4.address == 0x7F000001U);
  CHECK(mapped->ipv4.port == source_port);

  (*server)->close();
}

TEST_CASE("server does not advertise STUN when it is disabled") {
  auto engine_result = dojio::RingEngine::create();
  REQUIRE(engine_result.has_value());
  auto engine = std::move(*engine_result);

  ServerOptions options;
  options.advertise_host = "127.0.0.1";
  options.enable_stun = false;
  options.stun_port = 0;
  auto server = Server::create(*engine, options);
  REQUIRE(server.has_value());
  CHECK(parse_server_address((*server)->tailcat_addr()).stun_port == 0);
  (*server)->close();
}

TEST_CASE("invalid DERP bind host is rejected") {
  auto engine_result = dojio::RingEngine::create();
  REQUIRE(engine_result.has_value());
  auto engine = std::move(*engine_result);

  ServerOptions options;
  options.derp_bind_host = "not-an-ip";
  auto server = Server::create(*engine, options);
  REQUIRE_FALSE(server.has_value());
  CHECK(server.error().opcode == ErrorOpcode::InvalidAddress);
  CHECK(server.error().message.find("not-an-ip") != std::string::npos);
}

TEST_CASE("connection failure explains a loopback DERP relay") {
  auto engine_result = dojio::RingEngine::create();
  REQUIRE(engine_result.has_value());
  auto engine = std::move(*engine_result);

  std::string address_text;
  {
    ServerOptions options;
    options.advertise_host = "127.0.0.1";
    options.derp_port = 0;
    auto server = Server::create(*engine, options);
    REQUIRE(server.has_value());
    address_text = (*server)->tailcat_addr().str();
    (*server)->close(); // frees the port: connecting now yields ECONNREFUSED
  }
  REQUIRE(!address_text.empty());

  auto client_result = Client::create(*engine, ClientOptions{.server = Addr{address_text}});
  REQUIRE(client_result.has_value());
  auto client = std::shared_ptr<Client>(std::move(*client_result));

  bool done = false;
  std::string message;
  client->ping([&done, &message](dojio::RingEngine&, Result<PingResult> result) {
    done = true;
    message = result ? std::string("<unexpected success>") : result.error().message;
  });
  REQUIRE(wait_for(*engine, [&done] { return done; }, std::chrono::seconds{10}));
  MESSAGE(message);

  // Regression: the error used to be the bare "Connection refused". It must now
  // name the relay, the errno, explain the loopback cause and how to fix it.
  CHECK(message.find("DERP relay") != std::string::npos);
  CHECK(message.find("127.0.0.1:") != std::string::npos);
  CHECK(message.find("errno 111") != std::string::npos);
  CHECK(message.find("loopback") != std::string::npos);
  CHECK(message.find("--advertise-host") != std::string::npos);

  client->close();
}

TEST_CASE("diagnostics honour the configured level") {
  LogCapture capture(LogLevel::Warn);
  CHECK_FALSE(log_enabled(LogLevel::Debug));
  CHECK(log_enabled(LogLevel::Warn));
  CHECK(log_enabled(LogLevel::Error));

  detail::log(LogLevel::Debug, "hidden {}", 1);
  detail::log(LogLevel::Warn, "shown {}", 2);
  REQUIRE(capture.messages.size() == 1U);
  CHECK(capture.messages.front().find("warn: shown 2") != std::string::npos);

  set_log_level(LogLevel::Debug);
  CHECK(log_enabled(LogLevel::Debug));
  detail::log(LogLevel::Debug, "visible");
  REQUIRE(capture.messages.size() == 2U);
  CHECK(capture.messages.back().find("debug: visible") != std::string::npos);

  set_log_handler({});
  CHECK_FALSE(log_enabled(LogLevel::Error));
}
