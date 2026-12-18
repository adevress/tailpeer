#include <tailpeer/addr.hpp>

#include <algorithm>
#include <string>

#include <fmt/format.h>

#include "base64url.hpp"
#include "cbor_codec.hpp"
#include <tailpeer/derp_map.hpp>

namespace tailpeer {
namespace {

constexpr std::uint8_t k_ula_prefix[6] = {0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0};
constexpr std::uint8_t k_nat64_prefix[12] = {0x00, 0x64, 0xff, 0x9b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
constexpr std::size_t k_max_addr_text_length = 64U * 1024U;

std::string json_escape(std::string_view value) {
  std::string out;
  out.reserve(value.size() + 2U);
  for (const char c : value) {
    switch (c) {
    case '"':
      out += "\\\"";
      break;
    case '\\':
      out += "\\\\";
      break;
    case '\n':
      out += "\\n";
      break;
    case '\r':
      out += "\\r";
      break;
    case '\t':
      out += "\\t";
      break;
    default:
      if (static_cast<unsigned char>(c) < 0x20U) {
        out += fmt::format("\\u{:04x}", static_cast<unsigned int>(static_cast<unsigned char>(c)));
      } else {
        out.push_back(c);
      }
      break;
    }
  }
  return out;
}

bool psk_is_zero(const PresharedKey& key) { return key.is_zero(); }

void encode_node(cbor::Writer& writer, const DerpNode& node) {
  std::uint64_t count = 0;
  if (!node.name.empty()) {
    count += 1;
  }
  if (node.region_id != 0) {
    count += 1;
  }
  if (!node.host_name.empty()) {
    count += 1;
  }
  if (!node.cert_name.empty()) {
    count += 1;
  }
  if (!node.ipv4.empty()) {
    count += 1;
  }
  if (!node.ipv6.empty()) {
    count += 1;
  }
  if (node.stun_port != 0) {
    count += 1;
  }
  if (node.derp_port != 0) {
    count += 1;
  }
  if (node.insecure_for_tests) {
    count += 1;
  }
  writer.map(count);
  if (!node.name.empty()) {
    writer.text("n");
    writer.text(node.name);
  }
  if (node.region_id != 0) {
    writer.text("i");
    writer.integer(node.region_id);
  }
  if (!node.host_name.empty()) {
    writer.text("h");
    writer.text(node.host_name);
  }
  if (!node.cert_name.empty()) {
    writer.text("t");
    writer.text(node.cert_name);
  }
  if (!node.ipv4.empty()) {
    writer.text("4");
    writer.text(node.ipv4);
  }
  if (!node.ipv6.empty()) {
    writer.text("6");
    writer.text(node.ipv6);
  }
  if (node.stun_port != 0) {
    writer.text("s");
    writer.integer(node.stun_port);
  }
  if (node.derp_port != 0) {
    writer.text("d");
    writer.integer(node.derp_port);
  }
  if (node.insecure_for_tests) {
    writer.text("x");
    writer.boolean(true);
  }
}

void encode_region(cbor::Writer& writer, const DerpRegion& region) {
  // RegionID, RegionCode and RegionName are deliberately elided on the wire.
  std::uint64_t usable = 0;
  for (const auto& node : region.nodes) {
    if (!node.stun_only) {
      usable += 1;
    }
  }
  std::uint64_t count = 0;
  if (usable > 0) {
    count += 1;
  }
  writer.map(count);
  if (usable > 0) {
    writer.text("N");
    writer.array(usable);
    for (const auto& node : region.nodes) {
      if (node.stun_only) {
        continue;
      }
      // Match tailcat's ConnInfo.Addr(): node RegionID is always elided (it is
      // restored from the enclosing region on decode) and the node Name is
      // elided whenever HostName is present. Both transforms are reversed in
      // parse_addr().
      DerpNode wire = node;
      wire.region_id = 0;
      if (!wire.host_name.empty()) {
        wire.name.clear();
      }
      encode_node(writer, wire);
    }
  }
}

Result<DerpNode> decode_node(cbor::Reader& reader) {
  const auto count = reader.map_start();
  if (!count) {
    return tl::unexpected(count.error());
  }
  DerpNode node;
  for (std::uint64_t i = 0; i < *count; i += 1) {
    const auto key = reader.text();
    if (!key) {
      return tl::unexpected(key.error());
    }
    if (*key == "n") {
      const auto value = reader.text();
      if (!value) {
        return tl::unexpected(value.error());
      }
      node.name = *value;
    } else if (*key == "i") {
      const auto value = reader.integer();
      if (!value) {
        return tl::unexpected(value.error());
      }
      node.region_id = *value;
    } else if (*key == "h") {
      const auto value = reader.text();
      if (!value) {
        return tl::unexpected(value.error());
      }
      node.host_name = *value;
    } else if (*key == "t") {
      const auto value = reader.text();
      if (!value) {
        return tl::unexpected(value.error());
      }
      node.cert_name = *value;
    } else if (*key == "4") {
      const auto value = reader.text();
      if (!value) {
        return tl::unexpected(value.error());
      }
      node.ipv4 = *value;
    } else if (*key == "6") {
      const auto value = reader.text();
      if (!value) {
        return tl::unexpected(value.error());
      }
      node.ipv6 = *value;
    } else if (*key == "s") {
      const auto value = reader.integer();
      if (!value) {
        return tl::unexpected(value.error());
      }
      if (*value < -1 || *value > 65535) {
        return tl::unexpected(make_error(ErrorOpcode::InvalidAddress, "STUN port out of range"));
      }
      node.stun_port = static_cast<std::int32_t>(*value);
    } else if (*key == "d") {
      const auto value = reader.integer();
      if (!value) {
        return tl::unexpected(value.error());
      }
      if (*value < 0 || *value > 65535) {
        return tl::unexpected(make_error(ErrorOpcode::InvalidAddress, "DERP port out of range"));
      }
      node.derp_port = static_cast<std::int32_t>(*value);
    } else if (*key == "x") {
      const auto value = reader.boolean();
      if (!value) {
        return tl::unexpected(value.error());
      }
      node.insecure_for_tests = *value;
    } else {
      const auto skipped = reader.skip();
      if (!skipped) {
        return tl::unexpected(skipped.error());
      }
    }
  }
  return node;
}

Result<DerpRegion> decode_region(cbor::Reader& reader) {
  const auto count = reader.map_start();
  if (!count) {
    return tl::unexpected(count.error());
  }
  DerpRegion region;
  for (std::uint64_t i = 0; i < *count; i += 1) {
    const auto key = reader.text();
    if (!key) {
      return tl::unexpected(key.error());
    }
    if (*key == "i") {
      const auto value = reader.integer();
      if (!value) {
        return tl::unexpected(value.error());
      }
      region.region_id = *value;
    } else if (*key == "c") {
      const auto value = reader.text();
      if (!value) {
        return tl::unexpected(value.error());
      }
      region.region_code = *value;
    } else if (*key == "m") {
      const auto value = reader.text();
      if (!value) {
        return tl::unexpected(value.error());
      }
      region.region_name = *value;
    } else if (*key == "N") {
      const auto nodes = reader.array_start();
      if (!nodes) {
        return tl::unexpected(nodes.error());
      }
      for (std::uint64_t j = 0; j < *nodes; j += 1) {
        if (reader.next_is_null()) {
          return tl::unexpected(make_error(ErrorOpcode::InvalidAddress, "null DERP node in address"));
        }
        const auto node = decode_node(reader);
        if (!node) {
          return tl::unexpected(node.error());
        }
        region.nodes.push_back(*node);
      }
    } else {
      const auto skipped = reader.skip();
      if (!skipped) {
        return tl::unexpected(skipped.error());
      }
    }
  }
  return region;
}

Result<ConnInfo> decode_conn_info(std::span<const std::uint8_t> raw, std::pmr::memory_resource* resource) {
  cbor::Reader reader(raw);
  const auto count = reader.map_start();
  if (!count) {
    return tl::unexpected(count.error());
  }
  ConnInfo info(resource);
  bool has_server_public = false;
  bool has_psk = false;
  std::size_t psk_length = 0;
  for (std::uint64_t i = 0; i < *count; i += 1) {
    const auto key = reader.text();
    if (!key) {
      return tl::unexpected(key.error());
    }
    if (*key == "p") {
      const auto value = reader.bytes(resource);
      if (!value) {
        return tl::unexpected(value.error());
      }
      if (value->size() != 32U) {
        return tl::unexpected(make_error(ErrorOpcode::InvalidAddress, "server public key must be 32 bytes"));
      }
      KeyBytes bytes{};
      std::copy(value->begin(), value->end(), bytes.begin());
      info.server_public = NodePublic{bytes};
      has_server_public = true;
    } else if (*key == "k") {
      const auto value = reader.bytes(resource);
      if (!value) {
        return tl::unexpected(value.error());
      }
      if (value->size() != 32U) {
        return tl::unexpected(make_error(ErrorOpcode::InvalidAddress, "disco public key must be 32 bytes"));
      }
      KeyBytes bytes{};
      std::copy(value->begin(), value->end(), bytes.begin());
      info.server_disco_public = DiscoPublic{bytes};
    } else if (*key == "q") {
      const auto value = reader.bytes(resource);
      if (!value) {
        return tl::unexpected(value.error());
      }
      has_psk = true;
      psk_length = value->size();
      KeyBytes bytes{};
      const std::size_t copy = std::min<std::size_t>(value->size(), bytes.size());
      std::copy(value->begin(), value->begin() + static_cast<std::ptrdiff_t>(copy), bytes.begin());
      info.preshared_key = PresharedKey{bytes};
    } else if (*key == "y") {
      const auto value = reader.boolean();
      if (!value) {
        return tl::unexpected(value.error());
      }
      info.hybrid = *value;
    } else if (*key == "r") {
      const auto regions = reader.array_start();
      if (!regions) {
        return tl::unexpected(regions.error());
      }
      for (std::uint64_t j = 0; j < *regions; j += 1) {
        if (reader.next_is_null()) {
          return tl::unexpected(make_error(ErrorOpcode::InvalidAddress, "null DERP region in address"));
        }
        const auto region = decode_region(reader);
        if (!region) {
          return tl::unexpected(region.error());
        }
        info.region.push_back(*region);
      }
    } else if (*key == "i") {
      const auto value = reader.integer();
      if (!value) {
        return tl::unexpected(value.error());
      }
      info.region_id = *value;
    } else {
      const auto skipped = reader.skip();
      if (!skipped) {
        return tl::unexpected(skipped.error());
      }
    }
  }
  if (!reader.at_end()) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidAddress, "trailing bytes after CBOR address"));
  }
  if (!has_server_public) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidAddress, "tailcat address is missing server public key"));
  }
  if (has_psk) {
    const std::size_t expected = info.hybrid ? 16U : 32U;
    if (psk_length != expected) {
      return tl::unexpected(make_error(ErrorOpcode::InvalidAddress,
                                       fmt::format("pre-shared key length {} does not match hybrid mode", psk_length)));
    }
  }
  // Restore the fields elided by ConnInfo::to_addr().
  for (std::size_t ri = 0; ri < info.region.size(); ri += 1) {
    auto& region = info.region[ri];
    if (region.region_id == 0) {
      region.region_id = static_cast<std::int64_t>(ri + 1U);
    }
    if (region.region_code.empty()) {
      region.region_code = fmt::format("{}", region.region_id);
    }
    for (auto& node : region.nodes) {
      if (node.name.empty()) {
        node.name = node.host_name;
      }
      if (node.region_id == 0) {
        node.region_id = region.region_id;
      }
    }
  }
  return info;
}

std::string to_json(const ConnInfo& info) {
  std::string out = "{";
  bool first = true;
  const auto add = [&out, &first](std::string_view key, std::string_view value) {
    if (!first) {
      out += ",";
    }
    first = false;
    out += fmt::format("\"{}\":{}", key, value);
  };
  add("ServerPublic", fmt::format("\"{}\"", info.server_public.to_string()));
  if (!info.server_disco_public.is_zero()) {
    add("ServerDiscoPublic", fmt::format("\"{}\"", info.server_disco_public.to_string()));
  }
  if (!psk_is_zero(info.preshared_key)) {
    add("PresharedKey", fmt::format("\"{}\"", info.preshared_key.to_string()));
  }
  if (info.hybrid) {
    add("Hybrid", "true");
  }
  if (info.region_id != 0) {
    add("RegionID", fmt::format("{}", info.region_id));
  }
  if (!info.region.empty()) {
    std::string regions = "[";
    bool first_region = true;
    for (const auto& region : info.region) {
      if (!first_region) {
        regions += ",";
      }
      first_region = false;
      regions += fmt::format("{{\"RegionID\":{},\"RegionCode\":\"{}\",\"RegionName\":\"{}\",\"Nodes\":[",
                             region.region_id, json_escape(region.region_code), json_escape(region.region_name));
      bool first_node = true;
      for (const auto& node : region.nodes) {
        if (!first_node) {
          regions += ",";
        }
        first_node = false;
        regions += fmt::format(
            "{{\"Name\":\"{}\",\"RegionID\":{},\"HostName\":\"{}\",\"CertName\":\"{}\",\"IPv4\":\"{}\",\"IPv6\":\"{}\","
            "\"STUNPort\":{},\"DERPPort\":{},\"InsecureForTests\":{}}}",
            json_escape(node.name), node.region_id, json_escape(node.host_name), json_escape(node.cert_name),
            json_escape(node.ipv4), json_escape(node.ipv6), node.stun_port, node.derp_port,
            node.insecure_for_tests ? "true" : "false");
      }
      regions += "]}";
    }
    regions += "]";
    add("Region", regions);
  }
  out += "}";
  return out;
}

} // namespace

std::string ConnInfo::to_addr() const {
  cbor::Writer writer;
  std::uint64_t count = 1; // "p"
  if (!server_disco_public.is_zero()) {
    count += 1;
  }
  if (!preshared_key.is_zero()) {
    count += 1;
  }
  if (hybrid) {
    count += 1;
  }
  if (!region.empty()) {
    count += 1;
  }
  if (region_id != 0) {
    count += 1;
  }
  writer.map(count);
  writer.text("p");
  writer.bytes(server_public.raw());
  if (!server_disco_public.is_zero()) {
    writer.text("k");
    writer.bytes(server_disco_public.raw());
  }
  if (!preshared_key.is_zero()) {
    writer.text("q");
    if (hybrid) {
      writer.bytes(std::span<const std::uint8_t>(preshared_key.raw().data(), 16));
    } else {
      writer.bytes(preshared_key.raw());
    }
  }
  if (hybrid) {
    writer.text("y");
    writer.boolean(true);
  }
  if (!region.empty()) {
    writer.text("r");
    writer.array(region.size());
    for (const auto& entry : region) {
      encode_region(writer, entry);
    }
  }
  if (region_id != 0) {
    writer.text("i");
    writer.integer(region_id);
  }
  return "tc" + base64url::encode(writer.data());
}

Result<ConnInfo> Addr::parse(std::pmr::memory_resource* resource) const { return parse_addr(raw_, resource); }

Result<std::string> Addr::parse_raw_json(std::pmr::memory_resource* resource) const {
  return parse_addr_raw_json(raw_, resource);
}

Result<Addr> Addr::resolve(const DerpMap& map) const {
  const auto info = parse();
  if (!info) {
    return tl::unexpected(info.error());
  }
  if (!info->region.empty()) {
    return *this;
  }
  if (info->region_id == 0) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidAddress, "address has neither region nor region id"));
  }
  const DerpRegion* region = map.find_region(info->region_id);
  if (region == nullptr) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidAddress, "region not found in DERP map"));
  }
  ConnInfo resolved = *info;
  resolved.region.clear();
  DerpRegion trimmed = *region;
  trimmed.nodes.clear();
  std::size_t kept = 0;
  for (const auto& node : region->nodes) {
    if (node.stun_only) {
      continue;
    }
    trimmed.nodes.push_back(node);
    kept += 1;
    if (kept >= 2U) {
      break;
    }
  }
  resolved.region.push_back(trimmed);
  resolved.region_id = 0;
  return Addr{resolved.to_addr()};
}

Result<ConnInfo> parse_addr(std::string_view text, std::pmr::memory_resource* resource) {
  if (text.size() > k_max_addr_text_length) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidAddress, "tailcat address exceeds maximum length"));
  }
  if (!text.starts_with("tc")) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidAddress, "tailcat address doesn't start with \"tc\""));
  }
  const auto decoded = base64url::decode(text.substr(2), resource);
  if (!decoded) {
    return tl::unexpected(decoded.error());
  }
  return decode_conn_info(*decoded, resource);
}

Result<std::string> parse_addr_raw_json(std::string_view text, std::pmr::memory_resource* resource) {
  const auto info = parse_addr(text, resource);
  if (!info) {
    return tl::unexpected(info.error());
  }
  return to_json(*info);
}

dojio::Ipv6Endpoint tc_addr_for_key(const NodePublic& key, std::uint16_t port) noexcept {
  dojio::Ipv6Endpoint endpoint{};
  std::copy(std::begin(k_ula_prefix), std::end(k_ula_prefix), endpoint.address.begin());
  const auto raw = key.raw();
  std::copy(raw.begin(), raw.begin() + 10, endpoint.address.begin() + 6);
  endpoint.port = port;
  return endpoint;
}

std::string endpoint_to_string(const IpEndpoint& endpoint) {
  return std::visit(
      [](const auto& ep) -> std::string {
        using T = std::decay_t<decltype(ep)>;
        if constexpr (std::is_same_v<T, dojio::Ipv4Endpoint>) {
          return fmt::format("{}.{}.{}.{}:{}", (ep.address >> 24U) & 0xFFU, (ep.address >> 16U) & 0xFFU,
                             (ep.address >> 8U) & 0xFFU, ep.address & 0xFFU, ep.port);
        } else {
          std::string groups;
          for (std::size_t i = 0; i < ep.address.size(); i += 2U) {
            if (i != 0U) {
              groups += ':';
            }
            groups += fmt::format("{:02x}{:02x}", ep.address[i], ep.address[i + 1U]);
          }
          return fmt::format("[{}]:{}", groups, ep.port);
        }
      },
      endpoint);
}

dojio::Ipv6Endpoint nat64_addr(dojio::Ipv4Endpoint endpoint) noexcept {
  dojio::Ipv6Endpoint out{};
  std::copy(std::begin(k_nat64_prefix), std::end(k_nat64_prefix), out.address.begin());
  out.address[12] = static_cast<std::uint8_t>((endpoint.address >> 24U) & 0xFFU);
  out.address[13] = static_cast<std::uint8_t>((endpoint.address >> 16U) & 0xFFU);
  out.address[14] = static_cast<std::uint8_t>((endpoint.address >> 8U) & 0xFFU);
  out.address[15] = static_cast<std::uint8_t>(endpoint.address & 0xFFU);
  out.port = endpoint.port;
  return out;
}

Result<dojio::Ipv4Endpoint> nat64_to_ipv4(dojio::Ipv6Endpoint endpoint) noexcept {
  if (!std::equal(std::begin(k_nat64_prefix), std::end(k_nat64_prefix), endpoint.address.begin())) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidAddress, "not a NAT64 address"));
  }
  const std::uint32_t address = (static_cast<std::uint32_t>(endpoint.address[12]) << 24U) |
                                (static_cast<std::uint32_t>(endpoint.address[13]) << 16U) |
                                (static_cast<std::uint32_t>(endpoint.address[14]) << 8U) |
                                static_cast<std::uint32_t>(endpoint.address[15]);
  return dojio::Ipv4Endpoint{address, endpoint.port};
}

} // namespace tailpeer
