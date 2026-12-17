// Local test services for CLI end-to-end tests: a hermetic loopback DERP relay
// plus an HTTP server serving its DERP map. Prints `MAP_URL=...` and runs until
// killed.

#include <chrono>
#include <cstdio>
#include <memory>
#include <optional>
#include <string>

#include <dojio/fiber.hpp>
#include <fmt/format.h>
#include <kiwaii/http/server.hpp>

#include "test_relay_fixture.hpp"

int main() {
  int exit_code = 0;
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 1024}}, [&] {
    std::shared_ptr<tailpeer::test_support::TestRelay> relay;
    std::optional<kiwaii::http::HttpServer> http;
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      relay = tailpeer::test_support::TestRelay::create(sw, true);
      if (!relay) {
        std::fprintf(stderr, "helper: cannot create loopback relay\n");
        exit_code = 1;
        sw.cancel();
        return;
      }
      auto listen = kiwaii::http::HttpServer::listen(dojio::Ipv4Endpoint::loopback(0), kiwaii::http::ServerOptions{});
      if (!listen) {
        std::fprintf(stderr, "helper: cannot start HTTP map server\n");
        exit_code = 1;
        sw.cancel();
        return;
      }
      http.emplace(std::move(*listen));
      const auto port = http->port();
      const auto& region = relay->region();
      std::string map_json;
      if (!region.nodes.empty()) {
        const auto& node = region.nodes.front();
        map_json = fmt::format(
            R"({{"Regions":{{"{}":{{"RegionID":{},"RegionCode":"{}","RegionName":"{}","Nodes":[{{"Name":"{}","RegionID":{},"HostName":"{}","IPv4":"{}","STUNPort":{},"DERPPort":{},"InsecureForTests":true}}]}}}}}})",
            region.region_id, region.region_id, region.region_code, region.region_name, node.name, region.region_id,
            node.host_name, node.ipv4, node.stun_port, node.derp_port);
      }
      std::printf("MAP_URL=http://127.0.0.1:%u/derpmap.json\n", static_cast<unsigned>(port));
      std::fflush(stdout);
      auto* http_ptr = &*http;
      dojio::effio::Switch* sw_ptr = &sw;
      sw_ptr->fork([http_ptr, map_json] {
        static_cast<void>(http_ptr->serve([map_json](const kiwaii::http::Request&) {
          kiwaii::http::ServerResponseBuilder response;
          response.status = kiwaii::http::Status::Ok;
          response.headers.set(kiwaii::http::header_names::content_type, "application/json");
          response.body = std::pmr::string(map_json);
          return response;
        }));
      });
    });
  });
  if (!run) {
    std::fprintf(stderr, "helper: scheduler error: %s\n", run.error().message.c_str());
    return 1;
  }
  return exit_code;
}
