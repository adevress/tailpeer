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

class FetchState {
public:
  FetchState(dojio::RingEngine& ring, DerpMapFetchOptions options, DerpMapFetchCallback callback,
             std::pmr::memory_resource* resource)
      : ring_(ring), options_(std::move(options)), callback_(std::move(callback)), resource_(resource) {}

  ~FetchState() { *alive_ = false; }

  /// The state is owned by a dojio::SharedValue (never a std::shared_ptr, per
  /// misc/DOJIO_USAGE_GUIDELINE.md rule #2); the dojio completion callbacks below
  /// capture a copy of it by value, which keeps the fetch state alive while
  /// operations are in flight.
  void start(dojio::SharedValue<FetchState> self) {
    self_ = std::move(self);
    const auto cached = cache_get(cache_key(options_));
    if (cached && cache_fresh(*cached, options_.cache_max_age)) {
      auto map = parse_derp_map_json(cached->body, resource_);
      if (map) {
        log(LogLevel::Debug, "derp map: using cached map from {}", options_.url);
        finish(std::move(*map));
        return;
      }
    }
    if (cached) {
      stale_body_ = cached->body;
      stale_etag_ = cached->etag;
    }

    auto parsed = kiwaii::http::parse_url(options_.url, resource_);
    if (!parsed) {
      finish(tl::unexpected(
          make_error(ErrorOpcode::DerpMapFetch,
                     fmt::format("invalid DERP map URL '{}': {}", options_.url, dojio_message(parsed.error())))));
      return;
    }
    url_ = std::move(*parsed);

    timer_ = ring_.submit(dojio::Timer{options_.timeout}, [self = self_](dojio::RingEngine&,
                                                                         dojio::Result<dojio::TimeoutResult> result) {
      if (!result) {
        return; // cancelled: the fetch finished first
      }
      self->finish(tl::unexpected(make_error(ErrorOpcode::DerpMapFetch,
                                             fmt::format("fetching DERP map from {} timed out", self->options_.url))));
    });

    const std::string host{url_.host};
    resolve_ipv4(
        ring_, host, url_.port,
        [self = self_](Result<dojio::Ipv4Endpoint> endpoint) { self->on_resolved(std::move(endpoint)); }, resource_);
  }

private:
  void on_resolved(Result<dojio::Ipv4Endpoint> endpoint) {
    if (done_) {
      return;
    }
    if (!endpoint) {
      finish(tl::unexpected(std::move(endpoint.error())));
      return;
    }
    kiwaii::http::ClientOptions options;
    options.tls = url_.is_tls();
    options.server_name = std::string(url_.host);
    options.timeout = options_.timeout;
    options.resource = resource_;
    options.user_agent = "tailpeer-derpmap/0.1";
    options.max_body_size = 8U * 1024U * 1024U;
    http_ = std::make_unique<kiwaii::http::HttpClient>(ring_, options);

    const std::string target = endpoint_to_string(*endpoint);
    http_->connect(*endpoint, [self = self_, alive = alive_, target](dojio::Result<void> result) {
      if (!*alive || self->done_) {
        return;
      }
      if (!result) {
        self->finish(
            tl::unexpected(make_error(ErrorOpcode::DerpMapFetch, fmt::format("connect DERP map server {} failed: {}",
                                                                             target, dojio_message(result.error())))));
        return;
      }
      self->send_request();
    });
  }

  void send_request() {
    auto request = kiwaii::http::make_request(kiwaii::http::Method::Get, url_, {}, {}, resource_);
    request.headers.set("Tailcat-Mode", options_.for_server ? "server" : "client");
    if (!stale_etag_.empty()) {
      request.headers.set("If-None-Match", stale_etag_);
    }
    http_->request(std::move(request), [self = self_, alive = alive_](dojio::Result<kiwaii::http::Response> result) {
      if (*alive && !self->done_) {
        self->on_response(std::move(result));
      }
    });
  }

  void on_response(dojio::Result<kiwaii::http::Response> result) {
    if (done_) {
      return;
    }
    if (!result) {
      finish(tl::unexpected(
          make_error(ErrorOpcode::DerpMapFetch, fmt::format("fetching DERP map from {} failed: {}", options_.url,
                                                            dojio_message(result.error())))));
      return;
    }
    if (result->status == kiwaii::http::Status::NotModified && !stale_body_.empty()) {
      auto map = parse_derp_map_json(stale_body_, resource_);
      if (map) {
        cache_put(cache_key(options_), stale_body_, stale_etag_);
        finish(std::move(*map));
      } else {
        finish(tl::unexpected(std::move(map.error())));
      }
      return;
    }
    if (kiwaii::http::value(result->status) != 200U) {
      finish(tl::unexpected(
          make_error(ErrorOpcode::DerpMapFetch, fmt::format("fetching DERP map from {}: HTTP {}", options_.url,
                                                            kiwaii::http::value(result->status)))));
      return;
    }
    std::string body(result->body);
    std::string etag;
    if (const auto header = result->header("etag")) {
      etag = std::string(*header);
    }
    auto map = parse_derp_map_json(body, resource_);
    if (!map) {
      finish(tl::unexpected(std::move(map.error())));
      return;
    }
    cache_put(cache_key(options_), std::move(body), std::move(etag));
    finish(std::move(*map));
  }

  void finish(Result<DerpMap> map) {
    if (done_) {
      return;
    }
    done_ = true;
    if (timer_ != dojio::k_invalid_operation_id) {
      ring_.cancel(timer_);
      timer_ = dojio::k_invalid_operation_id;
    }
    if (http_) {
      http_->close();
    }
    if (!map && !stale_body_.empty()) {
      auto stale = parse_derp_map_json(stale_body_, resource_);
      if (stale) {
        log(LogLevel::Warn, "derp map: fetch failed ({}), using stale cached map", map.error().message);
        map = std::move(*stale);
      }
    }
    // Break the self-reference cycle: self_ holds a strong reference to this
    // state, so a completed fetch would otherwise stay alive forever. The local
    // keeps this alive through the callback and drops the last reference on
    // scope exit (resetting the member directly would write to this object's
    // own freed storage).
    [[maybe_unused]] auto self = std::move(self_);
    auto callback = std::move(callback_);
    callback(std::move(map));
  }

  dojio::RingEngine& ring_;
  DerpMapFetchOptions options_;
  DerpMapFetchCallback callback_;
  std::pmr::memory_resource* resource_;
  kiwaii::http::Url url_{resource_};
  std::unique_ptr<kiwaii::http::HttpClient> http_;
  std::string stale_body_;
  std::string stale_etag_;
  dojio::OperationId timer_{};
  dojio::SharedValue<FetchState> self_;
  dojio::SharedValue<bool> alive_ = dojio::SharedValue<bool>::make(std::pmr::new_delete_resource(), true);
  bool done_ = false;
};

} // namespace

void fetch_derp_map(dojio::RingEngine& ring, DerpMapFetchOptions options, DerpMapFetchCallback callback,
                    std::pmr::memory_resource* resource) {
  auto state = dojio::SharedValue<FetchState>::make(resource, ring, std::move(options), std::move(callback), resource);
  state->start(state);
}

} // namespace tailpeer::detail
