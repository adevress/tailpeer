#pragma once

/// Direct-style DERP map fetch over the kiwaii effio HTTP client.

#include <chrono>
#include <memory_resource>
#include <string>

#include <tailpeer/derp_map.hpp>
#include <tailpeer/error.hpp>
#include <tailpeer/pmr.hpp>

namespace tailpeer::detail {

struct DerpMapFetchOptions {
  std::string url{};
  /// PEM CA bundle used to verify the DERP map server; empty probes the
  /// well-known system locations (see locate_ca_bundle()).
  std::string ca_file{};
  bool for_server = false;
  std::chrono::nanoseconds timeout = std::chrono::seconds{10};
  std::chrono::hours cache_max_age{1};
  std::pmr::memory_resource* resource = default_resource();
};

/// Fetches and parses the DERP map at options.url. Uses the process ETag cache
/// with fresh / 304 revalidation and stale fallback. Must be called inside a
/// dojio::effio fiber.
[[nodiscard]] Result<DerpMap> fetch_derp_map(const DerpMapFetchOptions& options);

} // namespace tailpeer::detail
