#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory_resource>
#include <string>

#include <dojio/ring_engine.hpp>

#include <tailpeer/derp_map.hpp>
#include <tailpeer/error.hpp>
#include <tailpeer/pmr.hpp>

namespace tailpeer::detail {

struct DerpMapFetchOptions {
  /// JSON DERP map URL. Defaults to tailcat's public map.
  std::string url = std::string(k_default_derp_map_url);
  /// Sent as the Tailcat-Mode header: "server" asks the map server to filter
  /// the map for the calling server's region (tailcat ExpandForServer).
  bool for_server = false;
  std::chrono::milliseconds timeout{10000};
  /// How long a cached map stays fresh before it is revalidated with an
  /// If-None-Match request (tests set this to 0 to force revalidation).
  std::chrono::hours cache_max_age = k_derp_map_max_age;
};

/// Asynchronously fetches and parses the JSON DERP map through kiwaii's HTTP
/// client. A process-wide in-memory cache honours tailcat's 1 hour freshness
/// window and revalidates with If-None-Match; a stale cached map is used when
/// the fetch fails or times out.
using DerpMapFetchCallback = std::function<void(Result<DerpMap>)>;

void fetch_derp_map(dojio::RingEngine& ring, DerpMapFetchOptions options, DerpMapFetchCallback callback,
                    std::pmr::memory_resource* resource = default_resource());

} // namespace tailpeer::detail
