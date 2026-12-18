#include <tailpeer/key_set.hpp>

#include <string>

namespace tailpeer {

Result<KeySet> KeySet::parse(std::string_view text) {
  KeySet set;
  if (text.empty() || text == "none") {
    return set;
  }
  std::size_t start = 0;
  while (start <= text.size()) {
    const std::size_t comma = text.find(',', start);
    const std::string_view piece =
        text.substr(start, comma == std::string_view::npos ? std::string_view::npos : comma - start);
    if (!piece.empty()) {
      const auto key = NodePublic::parse(piece);
      if (!key) {
        return tl::unexpected(key.error());
      }
      set.insert(*key);
    }
    if (comma == std::string_view::npos) {
      break;
    }
    start = comma + 1U;
  }
  return set;
}

} // namespace tailpeer
