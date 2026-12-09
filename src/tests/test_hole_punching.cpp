#include <doctest/doctest.h>

#include <chrono>
#include <cstdint>
#include <cstring>
#include <memory>
#include <memory_resource>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include <arpa/inet.h>
#include <cerrno>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <dojio/dojio_memory.hpp>
#include <dojio/ring_engine.hpp>
#include <dojio/socket.hpp>
#include <dojio/timer.hpp>
#include <fmt/format.h>
#include <tailpeer/client.hpp>
#include <tailpeer/diagnostics.hpp>
#include <tailpeer/server.hpp>
#include <tailpeer/stun.hpp>

#include "test_relay_fixture.hpp"

#include "../tailpeer/host_resolve.hpp"
#include "../tailpeer/log.hpp"

using namespace tailpeer;

namespace {

/// Runs the ring until `predicate()` is true, a timeout fires, or `timeout`
/// elapses. The timeout timer keeps `process(WaitOnce)` from blocking forever
/// when nothing else is pending.
template <typename Predicate>
bool wait_for(dojio::RingEngine& engine, Predicate predicate, std::chrono::nanoseconds timeout) {
  auto timed_out = dojio::SharedValue<bool>::make(std::pmr::new_delete_resource(), false);
  engine.submit(dojio::Timer{timeout}, [timed_out](dojio::RingEngine& ring, dojio::Result<dojio::TimeoutResult>) {
    *timed_out = true;
    ring.request_stop();
  });
  // Evaluate the predicate once per iteration and cache it: predicates are
  // allowed to have side effects (e.g. receiving a datagram), so the final
  // answer must not be a second, fresh call.
  bool satisfied = predicate();
  while (!satisfied && !*timed_out) {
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

TEST_CASE("explicit DERP region is embedded in the tailcat address") {
  auto engine_result = dojio::RingEngine::create();
  REQUIRE(engine_result.has_value());
  auto engine = std::move(*engine_result);

  auto relay = test_support::TestRelay::create(*engine, true);
  REQUIRE(relay != nullptr);

  ServerOptions options;
  options.region = relay->region();
  options.allow_plaintext_relay = true;
  auto server = Server::create(*engine, options);
  REQUIRE(server.has_value());

  bool done = false;
  Result<Addr> addr = tl::unexpected(make_error(ErrorOpcode::Timeout, "not started"));
  (*server)->start([&done, &addr](dojio::RingEngine&, Result<Addr> result) {
    done = true;
    addr = std::move(result);
  });
  REQUIRE(wait_for(*engine, [&done] { return done; }, std::chrono::seconds{10}));
  REQUIRE(addr.has_value());

  const auto parsed = parse_server_address(*addr);
  CHECK(parsed.host_name == "127.0.0.1");
  CHECK(parsed.derp_port == static_cast<std::int32_t>(relay->derp_port()));
  CHECK(parsed.stun_port == static_cast<std::int32_t>(relay->stun_port()));
  CHECK((*server)->tailcat_addr() == *addr);
  (*server)->close();
}

TEST_CASE("client bootstraps and pings through the advertised DERP relay") {
  auto engine_result = dojio::RingEngine::create();
  REQUIRE(engine_result.has_value());
  auto engine = std::move(*engine_result);

  auto relay = test_support::TestRelay::create(*engine);
  REQUIRE(relay != nullptr);

  ServerOptions options;
  options.region = relay->region();
  options.allow_plaintext_relay = true;
  auto server = Server::create(*engine, options);
  REQUIRE(server.has_value());
  std::string address_text;
  (*server)->start([&address_text](dojio::RingEngine&, Result<Addr> addr) {
    if (addr) {
      address_text = addr->str();
    }
  });
  REQUIRE(wait_for(*engine, [&address_text] { return !address_text.empty(); }, std::chrono::seconds{10}));

  auto client_result =
      Client::create(*engine, ClientOptions{.server = Addr{address_text}, .allow_plaintext_relay = true});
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

TEST_CASE("unknown explicit DERP region is rejected") {
  auto engine_result = dojio::RingEngine::create();
  REQUIRE(engine_result.has_value());
  auto engine = std::move(*engine_result);

  DerpMap map;
  DerpRegion region;
  region.region_id = 1;
  region.region_code = "one";
  DerpNode node;
  node.region_id = 1;
  node.host_name = "127.0.0.1";
  node.derp_port = 443;
  region.nodes.push_back(node);
  map.regions.emplace(1, region);

  ServerOptions options;
  options.derp_map = map;
  options.region_id = 99;
  auto server = Server::create(*engine, options);
  REQUIRE(server.has_value());

  bool done = false;
  Result<Addr> addr = tl::unexpected(make_error(ErrorOpcode::Timeout, "not started"));
  (*server)->start([&done, &addr](dojio::RingEngine&, Result<Addr> result) {
    done = true;
    addr = std::move(result);
  });
  REQUIRE(wait_for(*engine, [&done] { return done; }, std::chrono::seconds{5}));
  REQUIRE_FALSE(addr.has_value());
  CHECK(addr.error().opcode == ErrorOpcode::InvalidAddress);
  CHECK(addr.error().message.find("99") != std::string::npos);
  (*server)->close();
}

TEST_CASE("STUN servers are derived from the embedded DERP region") {
  auto engine_result = dojio::RingEngine::create();
  REQUIRE(engine_result.has_value());
  auto engine = std::move(*engine_result);

  DerpRegion region;
  region.region_id = 301;
  DerpNode node;
  node.host_name = "tc301a.ipn.dev";
  node.ipv4 = "199.38.181.166";
  node.stun_port = 3478;
  node.derp_port = 0; // default 443 at connect time
  region.nodes.push_back(node);

  node = DerpNode{};
  node.name = "stun-only";
  node.ipv4 = "199.38.181.167";
  node.stun_port = 0; // default 3478
  node.stun_only = true;
  region.nodes.push_back(node);

  node = DerpNode{};
  node.name = "stun-disabled";
  node.ipv4 = "199.38.181.168";
  node.stun_port = -1;
  region.nodes.push_back(node);

  node = DerpNode{};
  node.name = "dns-name";
  node.host_name = "localhost";
  node.stun_port = 3478;
  region.nodes.push_back(node);

  bool done = false;
  std::vector<IpEndpoint> servers;
  detail::resolve_stun_servers(
      *engine, region,
      [&done, &servers](std::vector<IpEndpoint> resolved) {
        done = true;
        servers = std::move(resolved);
      },
      default_resource());
  REQUIRE(wait_for(*engine, [&done] { return done; }, std::chrono::seconds{5}));

  // STUN-only nodes are included, stun_port == -1 is skipped, an empty
  // stun_port means 3478, and DNS host names are resolved.
  REQUIRE(servers.size() == 3U);
  const auto* first = std::get_if<dojio::Ipv4Endpoint>(&servers[0]);
  const auto* second = std::get_if<dojio::Ipv4Endpoint>(&servers[1]);
  const auto* third = std::get_if<dojio::Ipv4Endpoint>(&servers[2]);
  REQUIRE(first != nullptr);
  REQUIRE(second != nullptr);
  REQUIRE(third != nullptr);
  const auto expected_first = dojio::Ipv4Endpoint::parse("199.38.181.166", 3478);
  const auto expected_second = dojio::Ipv4Endpoint::parse("199.38.181.167", 3478);
  REQUIRE(expected_first.has_value());
  REQUIRE(expected_second.has_value());
  CHECK(first->address == expected_first->address);
  CHECK(first->port == 3478U);
  CHECK(second->address == expected_second->address);
  CHECK(second->port == 3478U);
  CHECK(third->address == dojio::Ipv4Endpoint::loopback(3478).address);
  CHECK(third->port == 3478U);
}

TEST_CASE("public tailcat DERP map JSON parses into regions and default ports") {
  constexpr std::string_view json =
      R"({"Regions":{"301":{"RegionID":301,"RegionCode":"nyc","RegionName":"New York City","Nodes":[{"Name":"301a","RegionID":301,"HostName":"tc301a.ipn.dev","IPv4":"199.38.181.166","IPv6":"2607:f740:f::26b","CanPort80":true}]}}})";
  auto map = parse_derp_map_json(json);
  REQUIRE(map.has_value());
  REQUIRE(map->regions.size() == 1U);
  const auto* region = map->region(301);
  REQUIRE(region != nullptr);
  REQUIRE(region->nodes.size() == 1U);
  CHECK(region->nodes.front().ipv4 == "199.38.181.166");
  CHECK(region->nodes.front().derp_port == 0); // 443 is the transport default
  CHECK(region->nodes.front().stun_port == 0); // 3478 is the transport default
}

TEST_CASE("a malformed DERP map number is rejected without throwing") {
  // Regression: the map is fetched over the network and parsed on the ring
  // thread, so a bad number must return an error, never escape as an exception
  // (the old code called std::stod).
  constexpr std::string_view overflow =
      R"({"Regions":{"301":{"RegionID":301,"Nodes":[{"Name":"301a","RegionID":301,"HostName":"h","DERPPort":1e99999}]}}})";
  const auto too_big = parse_derp_map_json(overflow);
  CHECK_FALSE(too_big.has_value());

  constexpr std::string_view incomplete = R"({"Regions":{"301":{"RegionID":-}}})";
  const auto minus = parse_derp_map_json(incomplete);
  CHECK_FALSE(minus.has_value());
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
