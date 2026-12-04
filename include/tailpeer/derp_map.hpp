#pragma once

#include <chrono>
#include <cstdint>
#include <memory_resource>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#include <tailpeer/addr.hpp>
#include <tailpeer/error.hpp>
#include <tailpeer/pmr.hpp>

namespace tailpeer {

inline constexpr std::string_view k_default_derp_map_url = "https://tailcat.dev/derpmap.json";
inline constexpr auto k_derp_map_max_age = std::chrono::hours{1};

/// A DERP map: region id -> region.
struct DerpMap {
  DerpMap() = default;
  explicit DerpMap(std::pmr::memory_resource* resource) : regions(resource) {}

  PmrMap<std::int64_t, DerpRegion> regions;

  [[nodiscard]] const DerpRegion* region(std::int64_t id) const;
  [[nodiscard]] const DerpRegion* find_region(std::int64_t id) const;
  [[nodiscard]] const DerpRegion* find_region_for_node(std::string_view host_name) const;
};

/// Parses the JSON DERP map format used by tailscale/tailcfg.
[[nodiscard]] Result<DerpMap> parse_derp_map_json(std::string_view json,
                                                  std::pmr::memory_resource* resource = default_resource());

/// In-memory ETag cache with the 1-hour max age from the Go implementation.
class DerpMapCache {
public:
  struct Entry {
    DerpMap map;
    std::string etag;
    std::chrono::system_clock::time_point fetched_at{};
  };

  [[nodiscard]] bool fresh(std::chrono::system_clock::time_point now = std::chrono::system_clock::now()) const;
  [[nodiscard]] const Entry* get() const noexcept { return entry_ ? &*entry_ : nullptr; }
  [[nodiscard]] const DerpMap* cached() const noexcept { return entry_ ? &entry_->map : nullptr; }
  void store(DerpMap map, std::string etag,
             std::chrono::system_clock::time_point now = std::chrono::system_clock::now());
  void clear() noexcept { entry_.reset(); }

private:
  std::optional<Entry> entry_{};
};

/// A latency sample for a region (milliseconds).
struct RegionLatency {
  std::int64_t region_id = 0;
  std::chrono::nanoseconds rtt{};
};

/// Picks the lowest-latency region id.  Returns 0 when no sample is available.
[[nodiscard]] std::int64_t pick_best_region(std::span<const RegionLatency> samples) noexcept;

} // namespace tailpeer
