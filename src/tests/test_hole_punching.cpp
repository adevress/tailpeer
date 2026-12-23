#include <doctest/doctest.h>

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <memory_resource>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include <dojio/fiber.hpp>
#include <tailpeer/client.hpp>
#include <tailpeer/diagnostics.hpp>
#include <tailpeer/server.hpp>
#include <tailpeer/stun.hpp>

#include "test_relay_fixture.hpp"

#include "../tailpeer/host_resolve.hpp"
#include "../tailpeer/log.hpp"
#include "../tailpeer/peer_common.hpp"
#include "../tailpeer/region_select.hpp"

using namespace tailpeer;

namespace {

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
  std::optional<Addr> addr;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 1024}}, [&] {
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      auto relay = test_support::TestRelay::create(sw, true);
      REQUIRE(static_cast<bool>(relay));
      ServerOptions options;
      options.region = relay->region();
      auto server_result = Server::start(sw, options);
      REQUIRE(server_result.has_value());
      Server server = std::move(*server_result);
      addr = server.tailcat_addr();
      const auto parsed = parse_server_address(*addr);
      CHECK(parsed.host_name == "127.0.0.1");
      CHECK(parsed.derp_port == static_cast<std::int32_t>(relay->derp_port()));
      CHECK(parsed.stun_port == static_cast<std::int32_t>(relay->stun_port()));
      CHECK(server.tailcat_addr() == *addr);
      server.close();
      sw.cancel();
    });
  });
  REQUIRE(run.has_value());
  REQUIRE(addr.has_value());
}

TEST_CASE("client bootstraps and pings through the advertised DERP relay") {
  bool pinged = false;
  std::string error;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 1024}}, [&] {
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      auto relay = test_support::TestRelay::create(sw);
      REQUIRE(static_cast<bool>(relay));
      ServerOptions options;
      options.region = relay->region();
      auto server_result = Server::start(sw, options);
      REQUIRE(server_result.has_value());
      Server server = std::move(*server_result);
      ClientOptions client_options;
      client_options.server = server.tailcat_addr();
      auto client_result = Client::connect(sw, client_options);
      REQUIRE(client_result.has_value());
      Client client = std::move(*client_result);
      auto ping = client.ping();
      pinged = ping.has_value();
      if (!ping) {
        error = ping.error().message;
      }
      client.close();
      server.close();
      sw.cancel();
    });
  });
  REQUIRE(run.has_value());
  CHECK_MESSAGE(pinged, error);
}

TEST_CASE("unknown explicit DERP region is rejected") {
  Result<void> start_result = Result<void>{};
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 512}}, [&] {
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      DerpMap map;
      DerpRegion region;
      region.region_id = 1;
      region.region_code = "one";
      DerpNode node;
      node.region_id = 1;
      node.host_name = "127.0.0.1";
      node.derp_port = 443;
      node.insecure_for_tests = true;
      region.nodes.push_back(node);
      map.regions.emplace(1, region);
      ServerOptions options;
      options.derp_map = map;
      options.region_id = 99;
      auto started = Server::start(sw, options);
      if (!started) {
        start_result = tl::unexpected(started.error());
      } else {
        started->close();
        start_result = Result<void>{};
      }
      sw.cancel();
    });
  });
  REQUIRE(run.has_value());
  REQUIRE_FALSE(start_result.has_value());
  CHECK(start_result.error().opcode == ErrorOpcode::InvalidAddress);
  CHECK(start_result.error().message.find("99") != std::string::npos);
}

TEST_CASE("STUN servers are derived from the embedded DERP region") {
  std::vector<IpEndpoint> servers;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 512}}, [&] {
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      DerpRegion region;
      region.region_id = 301;
      DerpNode node;
      node.host_name = "tc301a.ipn.dev";
      node.ipv4 = "199.38.181.166";
      node.stun_port = 3478;
      node.derp_port = 0;
      region.nodes.push_back(node);
      node = DerpNode{};
      node.name = "stun-only";
      node.ipv4 = "199.38.181.167";
      node.stun_port = 0;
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
      auto resolved = detail::resolve_stun_servers(region, default_resource());
      REQUIRE(resolved.has_value());
      servers = std::move(*resolved);
      sw.cancel();
    });
  });
  REQUIRE(run.has_value());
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
  CHECK(region->nodes.front().derp_port == 0);
  CHECK(region->nodes.front().stun_port == 0);
}

TEST_CASE("a malformed DERP map number is rejected without throwing") {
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

TEST_CASE("region selection probes multiple STUN endpoints quickly without leaking fds") {
  std::int64_t selected = 0;
  std::chrono::milliseconds elapsed{0};
  std::size_t fds_before = 0;
  std::size_t fds_after = 0;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 512}}, [&] {
    dojio::SharedValue<StunServer> stun;
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      auto started = StunServer::start(sw, 0);
      REQUIRE(started.has_value());
      stun = dojio::SharedValue<StunServer>::make(std::move(*started));
      DerpMap map;
      for (std::int64_t region_id = 1; region_id <= 2; ++region_id) {
        DerpRegion region;
        region.region_id = region_id;
        region.region_code = "r";
        region.region_name = "R";
        for (int n = 0; n < 2; ++n) {
          DerpNode node;
          node.name = "n";
          node.host_name = "127.0.0.1";
          node.ipv4 = "127.0.0.1";
          node.stun_port = static_cast<std::int32_t>(stun->port());
          node.derp_port = 443;
          node.insecure_for_tests = true;
          region.nodes.push_back(node);
        }
        map.regions.emplace(region_id, region);
      }
      const auto count_fds = [] {
        std::size_t count = 0;
        std::error_code ec;
        for (const auto& entry : std::filesystem::directory_iterator("/proc/self/fd", ec)) {
          (void)entry;
          count += 1U;
        }
        return count;
      };
      fds_before = count_fds();
      const auto start = std::chrono::steady_clock::now();
      auto result = detail::select_region(map, -1, default_resource());
      elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start);
      REQUIRE(result.has_value());
      selected = result->region_id;
      fds_after = count_fds();
      stun->close();
      sw.cancel();
    });
  });
  REQUIRE(run.has_value());
  CHECK(selected >= 1);
  CHECK(elapsed < std::chrono::milliseconds{1000});
  CHECK(fds_after == fds_before);
}

TEST_CASE("resolve_stun_servers includes dual-stack IPv6 literals and skips none") {
  std::vector<IpEndpoint> servers;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 512}}, [&] {
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      DerpRegion region;
      region.region_id = 301;
      DerpNode dual;
      dual.host_name = "tc301a.ipn.dev";
      dual.ipv4 = "199.38.181.166";
      dual.ipv6 = "2607:f740:f::26b";
      dual.stun_port = 3478;
      region.nodes.push_back(dual);

      DerpNode v6_none;
      v6_none.host_name = "tc301b.ipn.dev";
      v6_none.ipv4 = "199.38.181.167";
      v6_none.ipv6 = "none";
      v6_none.stun_port = 3478;
      region.nodes.push_back(v6_none);

      auto resolved = detail::resolve_stun_servers(region, default_resource());
      REQUIRE(resolved.has_value());
      servers = std::move(*resolved);
      sw.cancel();
    });
  });
  REQUIRE(run.has_value());
  REQUIRE(servers.size() == 3U);
  CHECK(std::holds_alternative<dojio::Ipv4Endpoint>(servers[0]));
  CHECK(std::holds_alternative<dojio::Ipv6Endpoint>(servers[1]));
  CHECK(std::holds_alternative<dojio::Ipv4Endpoint>(servers[2]));
}

TEST_CASE("relay_node_for honors cert_name for TLS SNI and populates ipv6_host") {
  DerpNode node;
  node.host_name = "derp1.tailscale.com";
  node.cert_name = "custom-cert.example.com";
  node.ipv4 = "199.38.181.166";
  node.ipv6 = "2607:f740:f::26b";
  node.derp_port = 443;

  const auto relay = detail::relay_node_for(node);
  CHECK(relay.host == "199.38.181.166");
  CHECK(relay.ipv6_host == "2607:f740:f::26b");
  CHECK(relay.tls_name == "custom-cert.example.com");
  CHECK(relay.port == 443U);

  DerpNode fallback;
  fallback.host_name = "derp2.tailscale.com";
  fallback.ipv4 = "199.38.181.167";
  fallback.ipv6 = "none";
  const auto relay2 = detail::relay_node_for(fallback);
  CHECK(relay2.tls_name == "derp2.tailscale.com");
  CHECK(relay2.ipv6_host.empty());
}
