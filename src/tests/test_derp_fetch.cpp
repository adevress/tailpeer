#include <doctest/doctest.h>

#include <chrono>
#include <memory>
#include <string>

#include <dojio/dojio_memory.hpp>
#include <dojio/ring_engine.hpp>
#include <dojio/socket.hpp>
#include <dojio/timer.hpp>
#include <fmt/format.h>
#include <kiwaii/http/server.hpp>

#include "../tailpeer/derp_fetch.hpp"

using namespace tailpeer;

namespace {

constexpr std::string_view k_map_json =
    R"({"Regions":{"42":{"RegionID":42,"RegionCode":"test","RegionName":"Test","Nodes":[{"Name":"42a","RegionID":42,"HostName":"relay.example","IPv4":"192.0.2.10","STUNPort":3478,"DERPPort":443}]}}})";

Result<DerpMap> run_fetch(dojio::RingEngine& engine, detail::DerpMapFetchOptions options) {
  bool done = false;
  Result<DerpMap> result = tl::unexpected(make_error(ErrorOpcode::Timeout, "not started"));
  detail::fetch_derp_map(engine, std::move(options), [&done, &result](Result<DerpMap> fetched) {
    done = true;
    result = std::move(fetched);
  });
  auto timed_out = dojio::SharedValue<bool>::make(std::pmr::new_delete_resource(), false);
  engine.submit(dojio::Timer{std::chrono::seconds{5}},
                [timed_out](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult>) { *timed_out = true; });
  while (!done && !*timed_out) {
    engine.process(dojio::RingEngine::ProcessMode::WaitOnce);
  }
  if (!done) {
    result = tl::unexpected(make_error(ErrorOpcode::Timeout, "DERP map fetch did not complete"));
  }
  return result;
}

} // namespace

TEST_CASE("DERP map fetch goes through the kiwaii HTTP client and sends Tailcat-Mode") {
  auto engine_result = dojio::RingEngine::create();
  REQUIRE(engine_result.has_value());
  auto engine = std::move(*engine_result);

  std::string seen_mode;
  kiwaii::http::ServerOptions server_options;
  server_options.max_connections = 8;
  kiwaii::http::HttpServer http(
      *engine, dojio::Ipv4Endpoint::loopback(0),
      [&seen_mode](const kiwaii::http::Request& request, kiwaii::http::Response& response) {
        if (const auto mode = request.header("Tailcat-Mode")) {
          seen_mode = std::string(*mode);
        }
        response.status = kiwaii::http::Status::Ok;
        response.headers.set("Content-Type", "application/json");
        response.headers.set("ETag", "\"tailpeer-test\"");
        response.body = k_map_json;
      },
      server_options);
  REQUIRE(http.start());

  bool done = false;
  Result<DerpMap> fetched = tl::unexpected(make_error(ErrorOpcode::Timeout, "not started"));
  detail::DerpMapFetchOptions options;
  options.url = fmt::format("http://127.0.0.1:{}/derpmap.json", http.port());
  options.for_server = true;
  detail::fetch_derp_map(*engine, options, [&done, &fetched](Result<DerpMap> result) {
    done = true;
    fetched = std::move(result);
  });

  auto timed_out = dojio::SharedValue<bool>::make(std::pmr::new_delete_resource(), false);
  engine->submit(dojio::Timer{std::chrono::seconds{5}},
                 [timed_out, engine = engine.get()](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult>) {
                   *timed_out = true;
                   engine->request_stop();
                 });
  while (!done && !*timed_out) {
    engine->process(dojio::RingEngine::ProcessMode::WaitOnce);
  }

  REQUIRE(done);
  REQUIRE(fetched.has_value());
  CHECK(seen_mode == "server");
  const auto* region = fetched->region(42);
  REQUIRE(region != nullptr);
  REQUIRE(region->nodes.size() == 1U);
  CHECK(region->nodes.front().ipv4 == "192.0.2.10");
  CHECK(region->nodes.front().stun_port == 3478);
  http.stop();
}
TEST_CASE("DERP map fetch revalidates with If-None-Match and falls back to stale data") {
  auto engine_result = dojio::RingEngine::create();
  REQUIRE(engine_result.has_value());
  auto engine = std::move(*engine_result);

  int requests = 0;
  bool server_error = false;
  std::string if_none_match;
  kiwaii::http::ServerOptions server_options;
  server_options.max_connections = 8;
  kiwaii::http::HttpServer http(
      *engine, dojio::Ipv4Endpoint::loopback(0),
      [&](const kiwaii::http::Request& request, kiwaii::http::Response& response) {
        requests += 1;
        if_none_match.clear();
        if (const auto header = request.header("If-None-Match")) {
          if_none_match = std::string(*header);
        }
        if (server_error) {
          response.status = kiwaii::http::Status::InternalServerError;
          return;
        }
        if (!if_none_match.empty() && if_none_match == "\"tailpeer-test\"") {
          response.status = kiwaii::http::Status::NotModified;
          return;
        }
        response.status = kiwaii::http::Status::Ok;
        response.headers.set("Content-Type", "application/json");
        response.headers.set("ETag", "\"tailpeer-test\"");
        response.body = k_map_json;
      },
      server_options);
  REQUIRE(http.start());

  detail::DerpMapFetchOptions options;
  options.url = fmt::format("http://127.0.0.1:{}/derpmap.json", http.port());
  options.for_server = true;
  options.cache_max_age = std::chrono::hours{0};

  const auto first = run_fetch(*engine, options);
  REQUIRE(first.has_value());
  CHECK(requests == 1);
  CHECK(if_none_match.empty());

  // The stale cache entry is revalidated: If-None-Match carries the stored ETag
  // and a 304 restarts the freshness window without a full body transfer.
  const auto second = run_fetch(*engine, options);
  if (!second) {
    MESSAGE("second fetch error: " << second.error().message << " (requests=" << requests << ", inm='" << if_none_match
                                   << "')");
  }
  REQUIRE(second.has_value());
  CHECK(requests == 2);
  CHECK(if_none_match == "\"tailpeer-test\"");
  CHECK(second->region(42) != nullptr);

  // A failed revalidation falls back to the stale cached map.
  server_error = true;
  const auto third = run_fetch(*engine, options);
  REQUIRE(third.has_value());
  CHECK(requests == 3);
  CHECK(third->region(42) != nullptr);

  http.stop();
}
