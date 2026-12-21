#include <doctest/doctest.h>

#include <chrono>
#include <memory>
#include <optional>
#include <string>

#include <dojio/fiber.hpp>
#include <fmt/format.h>
#include <kiwaii/http/server.hpp>

#include "../tailpeer/derp_fetch.hpp"

using namespace tailpeer;

namespace {

constexpr std::string_view k_map_json =
    R"({"Regions":{"42":{"RegionID":42,"RegionCode":"test","RegionName":"Test","Nodes":[{"Name":"42a","RegionID":42,"HostName":"relay.example","IPv4":"192.0.2.10","STUNPort":3478,"DERPPort":443}]}}})";

kiwaii::http::ServerResponseBuilder make_response(const std::string& body, std::string_view etag = {}) {
  kiwaii::http::ServerResponseBuilder response;
  response.status = kiwaii::http::Status::Ok;
  response.headers.set(kiwaii::http::header_names::content_type, "application/json");
  if (!etag.empty()) {
    response.headers.set("ETag", etag);
  }
  response.body = std::pmr::string(body);
  return response;
}

Result<DerpMap> run_fetch_on_switch(dojio::effio::Switch& sw, detail::DerpMapFetchOptions options) {
  auto fetched = std::make_shared<std::optional<Result<DerpMap>>>();
  sw.fork([fetched, options]() mutable { *fetched = detail::fetch_derp_map(options); });
  // wait for the fetch fiber to complete by yielding until fetched is set
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{6};
  while (!fetched->has_value() && std::chrono::steady_clock::now() < deadline) {
    if (!dojio::effio::sleep(std::chrono::milliseconds{5})) {
      return tl::unexpected(make_error(ErrorOpcode::Cancelled, "DERP map fetch cancelled"));
    }
  }
  if (!fetched->has_value()) {
    return tl::unexpected(make_error(ErrorOpcode::Timeout, "DERP map fetch did not complete"));
  }
  if (!(*fetched)->has_value()) {
    return tl::unexpected((*fetched)->error());
  }
  return std::move(**fetched);
}

} // namespace

TEST_CASE("DERP map fetch goes through the kiwaii HTTP client and sends Tailcat-Mode") {
  std::string seen_mode;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 512}}, [&] {
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      std::optional<kiwaii::http::HttpServer> http;
      kiwaii::http::ServerOptions server_options;
      server_options.max_connections = 8;
      auto listen = kiwaii::http::HttpServer::listen(dojio::Ipv4Endpoint::loopback(0), server_options);
      REQUIRE(listen.has_value());
      http.emplace(std::move(*listen));
      const std::uint16_t port = http->port();
      auto* http_ptr = &*http;
      bool served_done = false;
      sw.fork([http_ptr, &served_done, &seen_mode] {
        static_cast<void>(http_ptr->serve([&seen_mode](const kiwaii::http::Request& req) {
          if (const auto mode = req.header("Tailcat-Mode")) {
            seen_mode = std::string(*mode);
          }
          return make_response(std::string(k_map_json));
        }));
        served_done = true;
      });
      detail::DerpMapFetchOptions options;
      options.url = fmt::format("http://127.0.0.1:{}/derpmap.json", port);
      options.for_server = true;
      auto fetched = run_fetch_on_switch(sw, options);
      REQUIRE(fetched.has_value());
      CHECK(seen_mode == "server");
      const auto* region = fetched->region(42);
      REQUIRE(region != nullptr);
      REQUIRE(region->nodes.size() == 1U);
      CHECK(region->nodes.front().ipv4 == "192.0.2.10");
      CHECK(region->nodes.front().stun_port == 3478);
      http_ptr->stop();
      const auto stop_deadline = std::chrono::steady_clock::now() + std::chrono::seconds{2};
      while (!served_done && std::chrono::steady_clock::now() < stop_deadline) {
        static_cast<void>(dojio::effio::sleep(std::chrono::milliseconds{2}));
      }
      sw.cancel();
    });
  });
  REQUIRE(run.has_value());
}

TEST_CASE("DERP map fetch revalidates with If-None-Match and falls back to stale data") {
  int requests = 0;
  bool server_error = false;
  std::string if_none_match;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 512}}, [&] {
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      std::optional<kiwaii::http::HttpServer> http;
      kiwaii::http::ServerOptions server_options;
      server_options.max_connections = 8;
      auto listen = kiwaii::http::HttpServer::listen(dojio::Ipv4Endpoint::loopback(0), server_options);
      REQUIRE(listen.has_value());
      http.emplace(std::move(*listen));
      const std::uint16_t port = http->port();
      auto* http_ptr = &*http;
      bool served_done = false;
      sw.fork([http_ptr, &requests, &server_error, &if_none_match, &served_done] {
        static_cast<void>(
            http_ptr->serve([&requests, &server_error, &if_none_match](const kiwaii::http::Request& request) {
              requests += 1;
              if_none_match.clear();
              if (const auto header = request.header("If-None-Match")) {
                if_none_match = std::string(*header);
              }
              if (server_error) {
                kiwaii::http::ServerResponseBuilder response;
                response.status = kiwaii::http::Status::InternalServerError;
                return response;
              }
              if (!if_none_match.empty() && if_none_match == "\"tailpeer-test\"") {
                kiwaii::http::ServerResponseBuilder response;
                response.status = kiwaii::http::Status::NotModified;
                return response;
              }
              return make_response(std::string(k_map_json), "\"tailpeer-test\"");
            }));
        served_done = true;
      });
      detail::DerpMapFetchOptions options;
      options.url = fmt::format("http://127.0.0.1:{}/derpmap.json", port);
      options.for_server = true;
      options.cache_max_age = std::chrono::hours{0};

      const auto first = run_fetch_on_switch(sw, options);
      REQUIRE(first.has_value());
      CHECK(requests == 1);
      CHECK(if_none_match.empty());

      const auto second = run_fetch_on_switch(sw, options);
      REQUIRE(second.has_value());
      CHECK(requests == 2);
      CHECK(if_none_match == "\"tailpeer-test\"");
      CHECK(second->region(42) != nullptr);

      server_error = true;
      const auto third = run_fetch_on_switch(sw, options);
      REQUIRE(third.has_value());
      CHECK(requests == 3);
      CHECK(third->region(42) != nullptr);

      http_ptr->stop();
      const auto stop_deadline = std::chrono::steady_clock::now() + std::chrono::seconds{2};
      while (!served_done && std::chrono::steady_clock::now() < stop_deadline) {
        static_cast<void>(dojio::effio::sleep(std::chrono::milliseconds{2}));
      }
      sw.cancel();
    });
  });
  REQUIRE(run.has_value());
}
