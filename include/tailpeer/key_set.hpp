#pragma once

#include <set>
#include <string_view>

#include <tailpeer/key.hpp>

namespace tailpeer {

/// Single-threaded allowlist of NodePublic keys.
class KeySet {
public:
  KeySet() = default;

  void insert(const NodePublic& key) { keys_.insert(key); }
  void erase(const NodePublic& key) { keys_.erase(key); }
  [[nodiscard]] bool contains(const NodePublic& key) const { return keys_.contains(key); }
  [[nodiscard]] bool empty() const noexcept { return keys_.empty(); }
  [[nodiscard]] std::size_t size() const noexcept { return keys_.size(); }
  void clear() noexcept { keys_.clear(); }

  /// Parses a comma-separated list of "nodekey:<hex>" entries. "none" and the
  /// empty string produce an empty set.
  static Result<KeySet> parse(std::string_view text);

private:
  std::set<NodePublic> keys_{};
};

} // namespace tailpeer
