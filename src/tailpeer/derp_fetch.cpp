#include "derp_fetch.hpp"

#include <chrono>
#include <cstdint>
#include <map>
#include <memory_resource>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include <dojio/error.hpp>
#include <dojio/fiber.hpp>
#include <dojio/result.hpp>
#include <fmt/format.h>

#include <kiwaii/http/client.hpp>
#include <kiwaii/http/message.hpp>
#include <kiwaii/http/url.hpp>

#include "log.hpp"
#include "net_util.hpp"
#include "tls_ca.hpp"

namespace tailpeer::detail {
namespace {

/// Hard cap on a fetched DERP map body; the real map is a few KiB. The kiwaii
/// client rejects larger bodies before they are buffered.
constexpr std::uint64_t k_max_derp_map_body = 8U * 1024U * 1024U;
constexpr std::size_t k_max_cache_entries = 64U;

struct RawCacheEntry {
  std::string body;
  std::string etag;
  std::chrono::steady_clock::time_point fetched_at{};
};

/// Process-wide map cache: a DERP map is shared by every client and server of the
/// process, so the ETag cache is global and guarded by a mutex (fibers of several
/// schedulers may share it).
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
  const auto entry = g_cache.find(key);
  if (entry == g_cache.end()) {
    return std::nullopt;
  }
  return entry->second;
}

void cache_put(const std::string& key, std::string body, std::string etag) {
  std::lock_guard<std::mutex> lock(g_cache_mutex);
  if (g_cache.find(key) == g_cache.end() && g_cache.size() >= k_max_cache_entries) {
    // Evict the oldest entry so the global cache stays bounded.
    auto oldest = g_cache.begin();
    for (auto it = g_cache.begin(); it != g_cache.end(); ++it) {
      if (it->second.fetched_at < oldest->second.fetched_at) {
        oldest = it;
      }
    }
    g_cache.erase(oldest);
  }
  g_cache[key] = RawCacheEntry{std::move(body), std::move(etag), std::chrono::steady_clock::now()};
}

bool cache_fresh(const RawCacheEntry& entry, std::chrono::hours max_age) {
  // steady_clock: a wall-clock jump must not make a cached map look fresh or
  // stale indefinitely.
  return std::chrono::steady_clock::now() - entry.fetched_at < max_age;
}

/// Body and validators returned by one conditional GET.
struct FetchedMap {
  std::string body{};
  std::string etag{};
  bool not_modified = false;
};

/// Issues one conditional GET for the DERP map and returns the raw body. The
/// caller owns parsing, caching and the stale fallback.
Result<FetchedMap> fetch_once(const DerpMapFetchOptions& options, std::string_view if_none_match) {
  kiwaii::http::ClientOptions client_options;
  // Resolve the trust store at runtime: OpenSSL's compiled-in default paths
  // describe the build host, not this one, and fail silently with an empty
  // store when they do not exist (Red Hat ships /etc/pki/tls, Debian /etc/ssl).
  client_options.ca_file = locate_ca_bundle(options.ca_file);
  if (client_options.ca_file.empty()) {
    log(LogLevel::Debug, "derp map: no system CA bundle found, relying on the OpenSSL defaults");
  } else {
    log(LogLevel::Debug, "derp map: verifying the DERP map server against {}", client_options.ca_file);
  }
  client_options.user_agent = "tailpeer-derpmap/0.1";
  client_options.max_body_size = k_max_derp_map_body;
  client_options.max_decompressed_body_size = k_max_derp_map_body;
  // The enclosing with_timeout() bounds the whole exchange; this is the per-socket
  // guard. A sub-millisecond timeout rounds to 0, which the client reads as
  // "disabled", leaving the outer timeout in charge.
  client_options.request_timeout = std::chrono::duration_cast<std::chrono::milliseconds>(options.timeout);
  client_options.resource = options.resource;
  auto client = kiwaii::http::Client::create(client_options);
  if (!client) {
    return tl::unexpected(
        from_dojio_error(client.error(), "cannot create the DERP map HTTP client", ErrorOpcode::DerpMapFetch));
  }

  auto url = kiwaii::http::parse_url(options.url, options.resource);
  if (!url) {
    return tl::unexpected(from_dojio_error(url.error(), fmt::format("invalid DERP map URL '{}'", options.url),
                                           ErrorOpcode::DerpMapFetch));
  }

  kiwaii::http::ClientRequestBuilder request{options.resource};
  request.url = std::move(*url);
  request.method = kiwaii::http::Method::Get;
  request.headers.set("Tailcat-Mode", options.for_server ? "server" : "client");
  if (!if_none_match.empty()) {
    request.headers.set(kiwaii::http::header_names::if_none_match, if_none_match);
  }

  auto response = client->send(std::move(request));
  if (!response) {
    return tl::unexpected(from_dojio_error(
        response.error(), fmt::format("fetching DERP map from {} failed", options.url), ErrorOpcode::DerpMapFetch));
  }
  FetchedMap fetched;
  if (response->status == kiwaii::http::Status::NotModified) {
    fetched.not_modified = true;
    return fetched;
  }
  if (kiwaii::http::value(response->status) != 200U) {
    return tl::unexpected(
        make_error(ErrorOpcode::DerpMapFetch, fmt::format("fetching DERP map from {}: HTTP {}", options.url,
                                                          kiwaii::http::value(response->status))));
  }
  fetched.body = std::string(response->body);
  if (const auto etag = response->header(kiwaii::http::header_names::etag)) {
    fetched.etag = std::string(*etag);
  }
  return fetched;
}

} // namespace

Result<DerpMap> fetch_derp_map(const DerpMapFetchOptions& options) {
  const std::string key = cache_key(options);
  const std::optional<RawCacheEntry> cached = cache_get(key);
  if (cached) {
    if (cache_fresh(*cached, options.cache_max_age)) {
      if (auto map = parse_derp_map_json(cached->body, options.resource)) {
        log(LogLevel::Debug, "derp map: using cached map from {}", options.url);
        return map;
      }
    }
  }
  const std::string stale_body = cached ? cached->body : std::string{};
  const std::string stale_etag = cached ? cached->etag : std::string{};

  Result<DerpMap> fetched = [&]() -> Result<DerpMap> {
    auto timed = dojio::effio::with_timeout(options.timeout, [&] { return fetch_once(options, stale_etag); });
    if (!timed) {
      return tl::unexpected(
          make_error(ErrorOpcode::DerpMapFetch, fmt::format("fetching DERP map from {} timed out", options.url)));
    }
    if (!*timed) {
      return tl::unexpected((*timed).error());
    }
    const FetchedMap& body = **timed;
    if (body.not_modified) {
      if (stale_body.empty()) {
        return tl::unexpected(
            make_error(ErrorOpcode::DerpMapFetch,
                       fmt::format("fetching DERP map from {}: 304 without a cached map", options.url)));
      }
      auto map = parse_derp_map_json(stale_body, options.resource);
      if (!map) {
        return tl::unexpected(map.error());
      }
      cache_put(key, stale_body, stale_etag);
      return map;
    }
    auto map = parse_derp_map_json(body.body, options.resource);
    if (!map) {
      return tl::unexpected(map.error());
    }
    cache_put(key, body.body, body.etag);
    return map;
  }();

  if (!fetched && !stale_body.empty()) {
    // A stale map beats no map: the relay list changes rarely and every region
    // in it stays reachable for a while.
    auto stale = parse_derp_map_json(stale_body, options.resource);
    if (stale) {
      log(LogLevel::Warn, "derp map: fetch failed ({}), using stale cached map", fetched.error().message);
      return stale;
    }
  }
  return fetched;
}

} // namespace tailpeer::detail
