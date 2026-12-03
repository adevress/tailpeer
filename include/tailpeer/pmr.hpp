#pragma once

#include <deque>
#include <map>
#include <memory_resource>
#include <vector>

namespace tailpeer {

/// Memory resource handed to every pmr container tailpeer creates when the
/// caller does not pass one explicitly.  Defaults to the global polymorphic
/// allocator (std::pmr::get_default_resource()), i.e. ordinary new/delete.
[[nodiscard]] inline std::pmr::memory_resource* default_resource() noexcept {
  return std::pmr::get_default_resource();
}

/// pmr-enabled aliases used across the public API.  Every vector/map/deque
/// that tailpeer allocates internally is one of these, so a caller can plug
/// in an arena or monotonic resource by passing it as the last argument of a
/// function (or to a constructor); the default is default_resource().
template <typename T> using PmrVector = std::pmr::vector<T>;
template <typename K, typename V> using PmrMap = std::pmr::map<K, V>;
template <typename T> using PmrDeque = std::pmr::deque<T>;

} // namespace tailpeer
