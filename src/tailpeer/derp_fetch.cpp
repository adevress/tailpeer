#include "derp_fetch.hpp"

#include <chrono>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <utility>

#include <dojio/dojio_memory.hpp>
#include <dojio/timer.hpp>
#include <fmt/format.h>

#include <kiwaii/http/client.hpp>
#include <kiwaii/http/url.hpp>

#include "host_resolve.hpp"
#include "log.hpp"

namespace tailpeer::detail {
namespace {

struct RawCacheEntry {
  std::string body;
  std::string etag;
  std::chrono::steady_clock::time_point fetched_at{};
};

// Single-threaded ring usage; the mutex only protects the process-wide cache
// from multiple RingEngine instances sharing the same address space.
std::mutex g_cache_mutex;
std::map<std::string, RawCacheEntry, std::less<>> g_cache;

/// A Server (`Tailcat-Mode: server`) and a Client (`Tailcat-Mode: client`) in the
/// same process get differently-filtered maps, so they must not share a cache
/// entry.
std::string cache_key(const DerpMapFetchOptions& options) {
  return options.for_server ? options.url + "|server" : options.url + "|client";
}

std::optional<RawCacheEntry> cache_get(const std::string& key) {
  std::lock_guard<std::mutex> lock(g_cache_mutex);
  const auto it = g_cache.find(key);
  if (it == g_cache.end()) {
    return std::nullopt;
  }
  return it->second;
}

void cache_put(const std::string& key, std::string body, std::string etag) {
  std::lock_guard<std::mutex> lock(g_cache_mutex);
  g_cache[key] = RawCacheEntry{std::move(body), std::move(etag), std::chrono::steady_clock::now()};
}

bool cache_fresh(const RawCacheEntry& entry, std::chrono::hours max_age) {
  // steady_clock: a wall-clock jump must not make a cached map look fresh or
  // stale indefinitely.
  return std::chrono::steady_clock::now() - entry.fetched_at < max_age;
}

std::string dojio_message(const dojio::ErrorCode& error) {
  if (std::holds_alternative<dojio::IoError>(error)) {
    return dojio::detail::describe(error);
  }
  return "operation failed";
}

/// Data of one DERP map fetch. It is owned by a dojio::SharedValue and kept
/// alive by the operations submitted to the ring (their callbacks capture the
/// handle by value); the state never references itself.
struct FetchState {
  FetchState(DerpMapFetchOptions fetch_options, DerpMapFetchCallback fetch_callback,
             std::pmr::memory_resource* fetch_resource)
      : options(std::move(fetch_options)), callback(std::move(fetch_callback)), resource(fetch_resource),
        url(resource) {}

  DerpMapFetchOptions options;
  DerpMapFetchCallback callback;
  std::pmr::memory_resource* resource;
  kiwaii::http::Url url;
  std::string stale_body;
  std::string stale_etag;
  dojio::OperationId timer{};
  bool done = false;
};

void fetch_start(dojio::RingEngine& ring, dojio::SharedValue<FetchState> self);
void fetch_resolved(dojio::RingEngine& ring, dojio::SharedValue<FetchState> self, Result<dojio::Ipv4Endpoint> endpoint);
void fetch_send_request(dojio::RingEngine& ring, dojio::SharedValue<FetchState> self,
                        dojio::SharedValue<kiwaii::http::HttpClient> http);
void fetch_on_response(dojio::RingEngine& ring, dojio::SharedValue<FetchState> self,
                       dojio::SharedValue<kiwaii::http::HttpClient> http, dojio::Result<kiwaii::http::Response> result);
void fetch_finish(dojio::RingEngine& ring, dojio::SharedValue<FetchState> self,
                  dojio::SharedValue<kiwaii::http::HttpClient> http, Result<DerpMap> map);

void fetch_resolved(dojio::RingEngine& ring, dojio::SharedValue<FetchState> self,
                    Result<dojio::Ipv4Endpoint> endpoint) {
  if (self->done) {
    return;
  }
  if (!endpoint) {
    fetch_finish(ring, self, {}, tl::unexpected(std::move(endpoint.error())));
    return;
  }
  kiwaii::http::ClientOptions options;
  options.tls = self->url.is_tls();
  options.server_name = std::string(self->url.host);
  options.timeout = self->options.timeout;
  options.resource = self->resource;
  options.user_agent = "tailpeer-derpmap/0.1";
  options.max_body_size = 8U * 1024U * 1024U;
  auto http = dojio::SharedValue<kiwaii::http::HttpClient>::make(self->resource, ring, options);

  const std::string target = endpoint_to_string(*endpoint);
  http->connect(*endpoint, [ring_ptr = &ring, self, http, target](dojio::Result<void> result) {
    if (self->done) {
      return;
    }
    if (!result) {
      fetch_finish(
          *ring_ptr, self, http,
          tl::unexpected(make_error(ErrorOpcode::DerpMapFetch, fmt::format("connect DERP map server {} failed: {}",
                                                                           target, dojio_message(result.error())))));
      return;
    }
    fetch_send_request(*ring_ptr, self, http);
  });
}

void fetch_send_request(dojio::RingEngine& ring, dojio::SharedValue<FetchState> self,
                        dojio::SharedValue<kiwaii::http::HttpClient> http) {
  auto request = kiwaii::http::make_request(kiwaii::http::Method::Get, self->url, {}, {}, self->resource);
  request.headers.set("Tailcat-Mode", self->options.for_server ? "server" : "client");
  if (!self->stale_etag.empty()) {
    request.headers.set("If-None-Match", self->stale_etag);
  }
  http->request(std::move(request), [ring_ptr = &ring, self, http](dojio::Result<kiwaii::http::Response> result) {
    fetch_on_response(*ring_ptr, self, http, std::move(result));
  });
}

void fetch_on_response(dojio::RingEngine& ring, dojio::SharedValue<FetchState> self,
                       dojio::SharedValue<kiwaii::http::HttpClient> http,
                       dojio::Result<kiwaii::http::Response> result) {
  if (self->done) {
    return;
  }
  if (!result) {
    fetch_finish(ring, self, http,
                 tl::unexpected(make_error(ErrorOpcode::DerpMapFetch,
                                           fmt::format("fetching DERP map from {} failed: {}", self->options.url,
                                                       dojio_message(result.error())))));
    return;
  }
  if (result->status == kiwaii::http::Status::NotModified && !self->stale_body.empty()) {
    auto map = parse_derp_map_json(self->stale_body, self->resource);
    if (map) {
      cache_put(cache_key(self->options), self->stale_body, self->stale_etag);
      fetch_finish(ring, self, http, std::move(*map));
    } else {
      fetch_finish(ring, self, http, tl::unexpected(std::move(map.error())));
    }
    return;
  }
  if (kiwaii::http::value(result->status) != 200U) {
    fetch_finish(ring, self, http,
                 tl::unexpected(make_error(ErrorOpcode::DerpMapFetch,
                                           fmt::format("fetching DERP map from {}: HTTP {}", self->options.url,
                                                       kiwaii::http::value(result->status)))));
    return;
  }
  std::string body(result->body);
  std::string etag;
  if (const auto header = result->header("etag")) {
    etag = std::string(*header);
  }
  auto map = parse_derp_map_json(body, self->resource);
  if (!map) {
    fetch_finish(ring, self, http, tl::unexpected(std::move(map.error())));
    return;
  }
  cache_put(cache_key(self->options), std::move(body), std::move(etag));
  fetch_finish(ring, self, http, std::move(*map));
}

void fetch_finish(dojio::RingEngine& ring, dojio::SharedValue<FetchState> self,
                  dojio::SharedValue<kiwaii::http::HttpClient> http, Result<DerpMap> map) {
  if (self->done) {
    return;
  }
  self->done = true;
  if (self->timer != dojio::k_invalid_operation_id) {
    ring.cancel(self->timer);
    self->timer = dojio::k_invalid_operation_id;
  }
  if (http) {
    http->close();
  }
  if (!map && !self->stale_body.empty()) {
    auto stale = parse_derp_map_json(self->stale_body, self->resource);
    if (stale) {
      log(LogLevel::Warn, "derp map: fetch failed ({}), using stale cached map", map.error().message);
      map = std::move(*stale);
    }
  }
  auto callback = std::move(self->callback);
  callback(std::move(map));
}

void fetch_start(dojio::RingEngine& ring, dojio::SharedValue<FetchState> self) {
  const auto cached = cache_get(cache_key(self->options));
  if (cached && cache_fresh(*cached, self->options.cache_max_age)) {
    auto map = parse_derp_map_json(cached->body, self->resource);
    if (map) {
      log(LogLevel::Debug, "derp map: using cached map from {}", self->options.url);
      fetch_finish(ring, self, {}, std::move(*map));
      return;
    }
  }
  if (cached) {
    self->stale_body = cached->body;
    self->stale_etag = cached->etag;
  }

  auto parsed = kiwaii::http::parse_url(self->options.url, self->resource);
  if (!parsed) {
    fetch_finish(ring, self, {},
                 tl::unexpected(make_error(
                     ErrorOpcode::DerpMapFetch,
                     fmt::format("invalid DERP map URL '{}': {}", self->options.url, dojio_message(parsed.error())))));
    return;
  }
  self->url = std::move(*parsed);

  self->timer = ring.submit(
      dojio::Timer{self->options.timeout}, [self](dojio::RingEngine& r, dojio::Result<dojio::TimeoutResult> result) {
        if (!result) {
          return; // cancelled: the fetch finished first
        }
        fetch_finish(r, self, {},
                     tl::unexpected(make_error(ErrorOpcode::DerpMapFetch,
                                               fmt::format("fetching DERP map from {} timed out", self->options.url))));
      });

  const std::string host{self->url.host};
  resolve_ipv4(
      ring, host, self->url.port,
      [ring_ptr = &ring, self](Result<dojio::Ipv4Endpoint> endpoint) {
        fetch_resolved(*ring_ptr, self, std::move(endpoint));
      },
      self->resource);
}

} // namespace

void fetch_derp_map(dojio::RingEngine& ring, DerpMapFetchOptions options, DerpMapFetchCallback callback,
                    std::pmr::memory_resource* resource) {
  auto self = dojio::SharedValue<FetchState>::make(resource, std::move(options), std::move(callback), resource);
  fetch_start(ring, std::move(self));
}

} // namespace tailpeer::detail
