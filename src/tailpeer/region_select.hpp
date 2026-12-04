#pragma once

#include <cstdint>
#include <functional>
#include <memory_resource>

#include <dojio/ring_engine.hpp>

#include <tailpeer/addr.hpp>
#include <tailpeer/derp_map.hpp>
#include <tailpeer/error.hpp>
#include <tailpeer/pmr.hpp>

namespace tailpeer::detail {

using RegionCallback = std::function<void(Result<DerpRegion>)>;

/// Selects the DERP region a tunnel peer will use, mirroring tailcat's
/// ConnInfo.Expand:
///  - requested_region_id > 0: use that region (error when absent);
///  - requested_region_id <= 0: STUN-probe every region's STUN endpoint and
///    pick the lowest-latency one, falling back to a random relay-capable
///    region in the map when no STUN response arrives (UDP blocked, local test
///    map, ...). STUN-only regions are never chosen.
void select_region(dojio::RingEngine& ring, DerpMap map, std::int64_t requested_region_id, RegionCallback callback,
                   std::pmr::memory_resource* resource = default_resource());

/// Deep-copies a region into resource (nodes included).
[[nodiscard]] DerpRegion copy_region(const DerpRegion& region, std::pmr::memory_resource* resource);

/// Shuffles a region's relay nodes in place, matching tailcat's Expand behavior
/// for automatically selected regions (RegionID -1).
void shuffle_region_nodes(DerpRegion& region);

} // namespace tailpeer::detail
