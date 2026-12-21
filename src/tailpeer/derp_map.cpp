#include <tailpeer/derp_map.hpp>

#include <cctype>
#include <charconv>
#include <cmath>
#include <limits>
#include <variant>

namespace tailpeer {
namespace {

struct JsonValue;
using JsonObject = PmrMap<std::string, JsonValue>;
using JsonArray = PmrVector<JsonValue>;

struct JsonValue {
  std::variant<std::nullptr_t, bool, double, std::string, JsonArray, JsonObject> value{nullptr};

  [[nodiscard]] bool is_object() const { return std::holds_alternative<JsonObject>(value); }
  [[nodiscard]] bool is_array() const { return std::holds_alternative<JsonArray>(value); }
  [[nodiscard]] bool is_string() const { return std::holds_alternative<std::string>(value); }
  [[nodiscard]] bool is_number() const { return std::holds_alternative<double>(value); }
  [[nodiscard]] bool is_bool() const { return std::holds_alternative<bool>(value); }
  [[nodiscard]] bool is_null() const { return std::holds_alternative<std::nullptr_t>(value); }

  [[nodiscard]] const JsonObject& object() const { return std::get<JsonObject>(value); }
  [[nodiscard]] const JsonArray& array() const { return std::get<JsonArray>(value); }
  [[nodiscard]] const std::string& string() const { return std::get<std::string>(value); }
  [[nodiscard]] double number() const { return std::get<double>(value); }
  [[nodiscard]] bool boolean() const { return std::get<bool>(value); }

  [[nodiscard]] const JsonValue* get(std::string_view key) const {
    if (!is_object()) {
      return nullptr;
    }
    const auto it = object().find(std::string(key));
    return it == object().end() ? nullptr : &it->second;
  }
};

class JsonParser {
public:
  explicit JsonParser(std::string_view text, std::pmr::memory_resource* resource = default_resource())
      : text_(text), resource_(resource) {}

  Result<JsonValue> parse() {
    skip_ws();
    auto value = parse_value();
    if (!value) {
      return value;
    }
    skip_ws();
    if (pos_ != text_.size()) {
      return tl::unexpected(fail("trailing JSON data"));
    }
    return value;
  }

private:
  TailpeerError fail(std::string_view message) { return make_error(ErrorOpcode::DerpMapFetch, std::string(message)); }

  void skip_ws() {
    while (pos_ < text_.size() && std::isspace(static_cast<unsigned char>(text_[pos_])) != 0) {
      pos_ += 1;
    }
  }

  Result<char> take() {
    if (pos_ >= text_.size()) {
      return tl::unexpected(fail("unexpected end of JSON"));
    }
    return text_[pos_++];
  }

  Result<JsonValue> parse_value() {
    if (depth_ >= k_max_json_depth) {
      return tl::unexpected(fail("JSON nesting depth exceeded"));
    }
    skip_ws();
    if (pos_ >= text_.size()) {
      return tl::unexpected(fail("unexpected end of JSON"));
    }
    const char c = text_[pos_];
    if (c == '{') {
      return parse_object();
    }
    if (c == '[') {
      return parse_array();
    }
    if (c == '"') {
      auto s = parse_string();
      if (!s) {
        return tl::unexpected(s.error());
      }
      JsonValue v;
      v.value = std::move(*s);
      return v;
    }
    if (c == 't' || c == 'f') {
      return parse_bool();
    }
    if (c == 'n') {
      return parse_null();
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
      return parse_number();
    }
    return tl::unexpected(fail("invalid JSON value"));
  }

  Result<JsonValue> parse_object() {
    depth_ += 1U;
    struct DepthGuard {
      std::uint32_t& depth;
      ~DepthGuard() { depth -= 1U; }
    } guard{depth_};
    pos_ += 1;
    JsonObject object(resource_);
    skip_ws();
    if (pos_ < text_.size() && text_[pos_] == '}') {
      pos_ += 1;
      JsonValue v;
      v.value = std::move(object);
      return v;
    }
    while (true) {
      skip_ws();
      auto key = parse_string();
      if (!key) {
        return tl::unexpected(key.error());
      }
      skip_ws();
      if (pos_ >= text_.size() || text_[pos_] != ':') {
        return tl::unexpected(fail("expected ':' in JSON object"));
      }
      pos_ += 1;
      auto value = parse_value();
      if (!value) {
        return value;
      }
      object.emplace(std::move(*key), std::move(*value));
      skip_ws();
      if (pos_ >= text_.size()) {
        return tl::unexpected(fail("unterminated JSON object"));
      }
      if (text_[pos_] == '}') {
        pos_ += 1;
        break;
      }
      if (text_[pos_] != ',') {
        return tl::unexpected(fail("expected ',' in JSON object"));
      }
      pos_ += 1;
    }
    JsonValue v;
    v.value = std::move(object);
    return v;
  }

  Result<JsonValue> parse_array() {
    depth_ += 1U;
    struct DepthGuard {
      std::uint32_t& depth;
      ~DepthGuard() { depth -= 1U; }
    } guard{depth_};
    pos_ += 1;
    JsonArray array(resource_);
    skip_ws();
    if (pos_ < text_.size() && text_[pos_] == ']') {
      pos_ += 1;
      JsonValue v;
      v.value = std::move(array);
      return v;
    }
    while (true) {
      auto value = parse_value();
      if (!value) {
        return value;
      }
      array.push_back(std::move(*value));
      skip_ws();
      if (pos_ >= text_.size()) {
        return tl::unexpected(fail("unterminated JSON array"));
      }
      if (text_[pos_] == ']') {
        pos_ += 1;
        break;
      }
      if (text_[pos_] != ',') {
        return tl::unexpected(fail("expected ',' in JSON array"));
      }
      pos_ += 1;
    }
    JsonValue v;
    v.value = std::move(array);
    return v;
  }

  Result<std::string> parse_string() {
    if (pos_ >= text_.size() || text_[pos_] != '"') {
      return tl::unexpected(fail("expected JSON string"));
    }
    pos_ += 1;
    std::string out;
    while (pos_ < text_.size()) {
      const char c = text_[pos_++];
      if (c == '"') {
        return out;
      }
      if (c == '\\') {
        if (pos_ >= text_.size()) {
          return tl::unexpected(fail("truncated JSON escape"));
        }
        const char escape = text_[pos_++];
        switch (escape) {
        case '"':
          out.push_back('"');
          break;
        case '\\':
          out.push_back('\\');
          break;
        case '/':
          out.push_back('/');
          break;
        case 'b':
          out.push_back('\b');
          break;
        case 'f':
          out.push_back('\f');
          break;
        case 'n':
          out.push_back('\n');
          break;
        case 'r':
          out.push_back('\r');
          break;
        case 't':
          out.push_back('\t');
          break;
        case 'u': {
          if (pos_ + 4 > text_.size()) {
            return tl::unexpected(fail("truncated JSON unicode escape"));
          }
          std::uint32_t codepoint = 0;
          for (int i = 0; i < 4; i += 1) {
            const char h = text_[pos_++];
            codepoint <<= 4U;
            if (h >= '0' && h <= '9') {
              codepoint |= static_cast<std::uint32_t>(h - '0');
            } else if (h >= 'a' && h <= 'f') {
              codepoint |= static_cast<std::uint32_t>(h - 'a' + 10);
            } else if (h >= 'A' && h <= 'F') {
              codepoint |= static_cast<std::uint32_t>(h - 'A' + 10);
            } else {
              return tl::unexpected(fail("invalid JSON unicode escape"));
            }
          }
          if (codepoint < 0x80U) {
            out.push_back(static_cast<char>(codepoint));
          } else if (codepoint < 0x800U) {
            out.push_back(static_cast<char>(0xC0U | (codepoint >> 6U)));
            out.push_back(static_cast<char>(0x80U | (codepoint & 0x3FU)));
          } else {
            out.push_back(static_cast<char>(0xE0U | (codepoint >> 12U)));
            out.push_back(static_cast<char>(0x80U | ((codepoint >> 6U) & 0x3FU)));
            out.push_back(static_cast<char>(0x80U | (codepoint & 0x3FU)));
          }
          break;
        }
        default:
          return tl::unexpected(fail("invalid JSON escape"));
        }
      } else {
        out.push_back(c);
      }
    }
    return tl::unexpected(fail("unterminated JSON string"));
  }

  Result<JsonValue> parse_bool() {
    if (text_.substr(pos_, 4) == "true") {
      pos_ += 4;
      JsonValue v;
      v.value = true;
      return v;
    }
    if (text_.substr(pos_, 5) == "false") {
      pos_ += 5;
      JsonValue v;
      v.value = false;
      return v;
    }
    return tl::unexpected(fail("invalid JSON boolean"));
  }

  Result<JsonValue> parse_null() {
    if (text_.substr(pos_, 4) == "null") {
      pos_ += 4;
      JsonValue v;
      v.value = nullptr;
      return v;
    }
    return tl::unexpected(fail("invalid JSON null"));
  }

  Result<JsonValue> parse_number() {
    const std::size_t start = pos_;
    if (pos_ < text_.size() && text_[pos_] == '-') {
      pos_ += 1;
    }
    while (pos_ < text_.size() && std::isdigit(static_cast<unsigned char>(text_[pos_])) != 0) {
      pos_ += 1;
    }
    if (pos_ < text_.size() && text_[pos_] == '.') {
      pos_ += 1;
      while (pos_ < text_.size() && std::isdigit(static_cast<unsigned char>(text_[pos_])) != 0) {
        pos_ += 1;
      }
    }
    if (pos_ < text_.size() && (text_[pos_] == 'e' || text_[pos_] == 'E')) {
      pos_ += 1;
      if (pos_ < text_.size() && (text_[pos_] == '+' || text_[pos_] == '-')) {
        pos_ += 1;
      }
      while (pos_ < text_.size() && std::isdigit(static_cast<unsigned char>(text_[pos_])) != 0) {
        pos_ += 1;
      }
    }
    if (pos_ == start) {
      return tl::unexpected(fail("invalid JSON number"));
    }
    const std::string text(text_.substr(start, pos_ - start));
    // Never throw on untrusted input: the DERP map is fetched over the network.
    double value = 0.0;
    const char* first = text.data();
    const char* last = first + text.size();
    const auto [end, error] = std::from_chars(first, last, value, std::chars_format::general);
    if (error != std::errc{} || end != last) {
      return tl::unexpected(fail("invalid JSON number"));
    }
    JsonValue v;
    v.value = value;
    return v;
  }

  static constexpr std::uint32_t k_max_json_depth = 64;

  std::string_view text_;
  std::pmr::memory_resource* resource_;
  std::size_t pos_ = 0;
  std::uint32_t depth_ = 0;
};

std::int64_t json_int(const JsonValue& value, std::int64_t fallback = 0) {
  if (!value.is_number()) {
    return fallback;
  }
  const double n = value.number();
  // Guard against undefined behavior (float-cast-overflow) when converting an
  // out-of-range or non-finite double to int64_t.
  constexpr double k_min = -9223372036854775808.0; // -2^63 (exact in IEEE 754)
  constexpr double k_max = 9223372036854774784.0;  // largest double strictly < 2^63
  if (!std::isfinite(n) || n < k_min || n > k_max) {
    return fallback;
  }
  return static_cast<std::int64_t>(n);
}

std::string json_string(const JsonValue& value, std::string fallback = {}) {
  if (value.is_string()) {
    return value.string();
  }
  return fallback;
}

bool json_bool(const JsonValue& value, bool fallback = false) {
  if (value.is_bool()) {
    return value.boolean();
  }
  return fallback;
}

Result<DerpNode> parse_node(const JsonValue& value) {
  if (!value.is_object()) {
    return tl::unexpected(make_error(ErrorOpcode::DerpMapFetch, "DERP node is not an object"));
  }
  DerpNode node;
  if (const auto* v = value.get("Name")) {
    node.name = json_string(*v);
  }
  if (const auto* v = value.get("RegionID")) {
    node.region_id = json_int(*v);
  }
  if (const auto* v = value.get("HostName")) {
    node.host_name = json_string(*v);
  }
  if (const auto* v = value.get("CertName")) {
    node.cert_name = json_string(*v);
  }
  if (const auto* v = value.get("IPv4")) {
    node.ipv4 = json_string(*v);
  }
  if (const auto* v = value.get("IPv6")) {
    node.ipv6 = json_string(*v);
  }
  if (const auto* v = value.get("STUNPort")) {
    node.stun_port = static_cast<std::int32_t>(json_int(*v));
  }
  if (const auto* v = value.get("DERPPort")) {
    node.derp_port = static_cast<std::int32_t>(json_int(*v));
  }
  if (const auto* v = value.get("STUNOnly")) {
    node.stun_only = json_bool(*v);
  }
  if (const auto* v = value.get("InsecureForTests")) {
    node.insecure_for_tests = json_bool(*v);
  }
  return node;
}

Result<DerpRegion> parse_region(const JsonValue& value, std::int64_t fallback_id, std::pmr::memory_resource* resource) {
  if (!value.is_object()) {
    return tl::unexpected(make_error(ErrorOpcode::DerpMapFetch, "DERP region is not an object"));
  }
  DerpRegion region(resource);
  region.region_id = fallback_id;
  if (const auto* v = value.get("RegionID")) {
    region.region_id = json_int(*v);
  }
  if (const auto* v = value.get("RegionCode")) {
    region.region_code = json_string(*v);
  }
  if (const auto* v = value.get("RegionName")) {
    region.region_name = json_string(*v);
  }
  if (const auto* nodes = value.get("Nodes")) {
    if (!nodes->is_array()) {
      return tl::unexpected(make_error(ErrorOpcode::DerpMapFetch, "DERP Nodes is not an array"));
    }
    for (const auto& node_value : nodes->array()) {
      if (node_value.is_null()) {
        continue; // untrusted maps may carry JSON nulls; tailcat drops them
      }
      auto node = parse_node(node_value);
      if (!node) {
        return tl::unexpected(node.error());
      }
      region.nodes.push_back(std::move(*node));
    }
  }
  return region;
}

} // namespace

const DerpRegion* DerpMap::region(std::int64_t id) const {
  const auto it = regions.find(id);
  return it == regions.end() ? nullptr : &it->second;
}

const DerpRegion* DerpMap::find_region(std::int64_t id) const { return region(id); }

Result<DerpMap> parse_derp_map_json(std::string_view json, std::pmr::memory_resource* resource) {
  JsonParser parser(json, resource);
  auto root = parser.parse();
  if (!root) {
    return tl::unexpected(root.error());
  }
  if (!root->is_object()) {
    return tl::unexpected(make_error(ErrorOpcode::DerpMapFetch, "DERP map root is not an object"));
  }
  const auto* regions = root->get("Regions");
  if (regions == nullptr) {
    return tl::unexpected(make_error(ErrorOpcode::DerpMapFetch, "DERP map has no Regions"));
  }
  DerpMap map(resource);
  if (regions->is_object()) {
    for (const auto& [key, value] : regions->object()) {
      std::int64_t id = 0;
      const char* first = key.data();
      const char* last = first + key.size();
      const auto [ptr, ec] = std::from_chars(first, last, id);
      if (ec != std::errc{} || ptr != last) {
        id = 0;
      }
      if (value.is_null()) {
        continue;
      }
      auto region = parse_region(value, id, resource);
      if (!region) {
        return tl::unexpected(region.error());
      }
      map.regions.emplace(region->region_id, std::move(*region));
    }
  } else if (regions->is_array()) {
    for (const auto& value : regions->array()) {
      if (value.is_null()) {
        continue;
      }
      auto region = parse_region(value, 0, resource);
      if (!region) {
        return tl::unexpected(region.error());
      }
      map.regions.emplace(region->region_id, std::move(*region));
    }
  } else {
    return tl::unexpected(make_error(ErrorOpcode::DerpMapFetch, "DERP Regions is neither object nor array"));
  }
  return map;
}

const DerpRegion* DerpMap::find_region_for_node(std::string_view host_name) const {
  for (const auto& [id, region] : regions) {
    (void)id;
    for (const auto& node : region.nodes) {
      if (node.host_name == host_name) {
        return &region;
      }
    }
  }
  return nullptr;
}

bool DerpMapCache::fresh(std::chrono::system_clock::time_point now) const {
  return entry_.has_value() && now - entry_->fetched_at < k_derp_map_max_age;
}

void DerpMapCache::store(DerpMap map, std::string etag, std::chrono::system_clock::time_point now) {
  entry_ = Entry{std::move(map), std::move(etag), now};
}

std::int64_t pick_best_region(std::span<const RegionLatency> samples) noexcept {
  std::chrono::nanoseconds best = std::chrono::nanoseconds::max();
  std::int64_t best_id = 0;
  for (const auto& sample : samples) {
    if (sample.rtt < best) {
      best = sample.rtt;
      best_id = sample.region_id;
    }
  }
  return best_id;
}

} // namespace tailpeer
