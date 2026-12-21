#pragma once

/// Direct-style DERP region selection (lowest STUN latency by default).

#include <cstdint>
#include <memory_resource>

#include <tailpeer/derp_map.hpp>
#include <tailpeer/error.hpp>
#include <tailpeer/pmr.hpp>

namespace tailpeer::detail {

/// Deep-copies a DerpRegion with its PmrVector allocated from resource.
[[nodiscard]] DerpRegion copy_region(const DerpRegion& region,
                                     std::pmr::memory_resource* resource = default_resource());

/// Shuffles a region's relay nodes once (auto-selected region expansion).
void shuffle_region_nodes(DerpRegion& region);

/// Selects a region from map: a positive requested_region_id is returned as-is
/// (or an InvalidAddress error when absent), otherwise the region with the
/// lowest STUN probe latency is chosen (random fallback when no probe answers).
[[nodiscard]] Result<DerpRegion> select_region(const DerpMap& map, std::int64_t requested_region_id,
                                               std::pmr::memory_resource* resource = default_resource());

} // namespace tailpeer::detail
