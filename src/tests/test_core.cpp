#include <doctest/doctest.h>

#include <algorithm>
#include <cstdint>
#include <span>
#include <vector>

#include <tailpeer/addr.hpp>
#include <tailpeer/derp_frame.hpp>
#include <tailpeer/derp_map.hpp>
#include <tailpeer/key.hpp>
#include <tailpeer/key_set.hpp>
#include <tailpeer/meow.hpp>
#include <tailpeer/version.hpp>

#include "base64url.hpp"
#include "cbor_codec.hpp"
#include "tunnel.hpp"

using namespace tailpeer;

TEST_CASE("version is reported") { CHECK(!tailpeer_version().empty()); }

TEST_CASE("node keys round-trip through their textual form") {
  const auto key = NodePrivate::generate();
  const auto text = key.to_string();
  const auto parsed = NodePrivate::parse(text);
  REQUIRE(parsed.has_value());
  CHECK(parsed->public_key() == key.public_key());
  CHECK(parsed->disco_public_key() == key.disco_public_key());
}

TEST_CASE("meow packets round-trip") {
  const auto key = NodePrivate::generate();
  const auto packet = encode_meow_ping(key.public_key(), key.disco_public_key());
  CHECK(packet.size() == k_meow_ping_size);
  CHECK(is_meow_packet(packet));
  const auto parsed = parse_meow_ping(packet);
  REQUIRE(parsed.has_value());
  CHECK(parsed->node_public == key.public_key());
  CHECK(parsed->disco_public == key.disco_public_key());
  CHECK(is_meowed_packet(encode_meowed()));
}

TEST_CASE("DERP frames round-trip") {
  const auto frame = encode_derp_frame(DerpFrameType::KeepAlive, {});
  REQUIRE(frame.size() == 5);
  DerpFrameParser parser;
  auto frames = parser.feed(frame);
  REQUIRE(frames.has_value());
  REQUIRE(frames->size() == 1);
  CHECK((*frames)[0].type == DerpFrameType::KeepAlive);
}

TEST_CASE("DERP frame parser compacts a large partially-received frame") {
  // Regression: the parser must not keep a >64 KiB consumed prefix buffered
  // forever, and must not reallocate on every small chunk (quadratic growth).
  DerpFrameParser parser;
  const std::vector<std::uint8_t> payload(4096U, 0x5AU);
  const auto frame = encode_derp_frame(DerpFrameType::SendPacket, payload);

  // ~100 KiB of complete frames plus a partial trailing frame in one feed: the
  // parser consumes a >64 KiB prefix while still holding the tail, which is the
  // mid-buffer compaction branch.
  std::vector<std::uint8_t> stream;
  for (int i = 0; i < 25; i += 1) {
    stream.insert(stream.end(), frame.begin(), frame.end());
  }
  stream.insert(stream.end(), frame.begin(), frame.begin() + 10);
  auto frames = parser.feed(stream);
  REQUIRE(frames.has_value());
  CHECK(frames->size() == 25U);
  CHECK(parser.buffered() == 10U);

  // Completing the trailing frame parses it and drains the buffer.
  auto tail = parser.feed(std::span<const std::uint8_t>(frame.data() + 10, frame.size() - 10));
  REQUIRE(tail.has_value());
  REQUIRE(tail->size() == 1U);
  CHECK(tail->front().payload.size() == payload.size());
  CHECK(parser.buffered() == 0U);
}

TEST_CASE("DERP frame parser rejects an oversized frame") {
  DerpFrameParser parser;
  const std::vector<std::uint8_t> header{static_cast<std::uint8_t>(DerpFrameType::SendPacket), 0x02U, 0x00U, 0x00U,
                                         0x01U}; // 32 MiB + 1
  auto frames = parser.feed(header);
  CHECK_FALSE(frames.has_value());
}

TEST_CASE("tunnel frames round-trip") {
  detail::TunnelFrame frame;
  frame.type = detail::TunnelFrameType::Data;
  frame.id = 42;
  frame.payload = {1, 2, 3, 4};
  const auto encoded = detail::encode_tunnel_frame(frame);
  const auto decoded = detail::decode_tunnel_frame(encoded);
  REQUIRE(decoded.has_value());
  CHECK(decoded->type == detail::TunnelFrameType::Data);
  CHECK(decoded->id == 42);
  CHECK(decoded->payload == frame.payload);
}

TEST_CASE("ConnInfo round-trips through a tc address") {
  ConnInfo info;
  const auto key = NodePrivate::generate();
  info.server_public = key.public_key();
  info.server_disco_public = key.disco_public_key();
  info.preshared_key = PresharedKey::generate();
  DerpRegion region;
  region.region_id = 1;
  region.region_code = "local";
  region.region_name = "Local";
  DerpNode node;
  node.name = "local";
  node.region_id = 1;
  node.host_name = "127.0.0.1";
  node.derp_port = 4242;
  node.insecure_for_tests = true;
  region.nodes.push_back(node);
  info.region.push_back(region);

  const Addr addr{info.to_addr()};
  const auto parsed = addr.parse();
  REQUIRE(parsed.has_value());
  CHECK(parsed->server_public == info.server_public);
  CHECK(parsed->preshared_key == info.preshared_key);
  REQUIRE(parsed->region.size() == 1);
  REQUIRE(parsed->region[0].nodes.size() == 1);
  CHECK(parsed->region[0].nodes[0].derp_port == 4242);
}

TEST_CASE("KeySet parses empty, none, and comma-separated node keys") {
  const auto empty = KeySet::parse("");
  REQUIRE(empty.has_value());
  CHECK(empty->empty());

  const auto none = KeySet::parse("none");
  REQUIRE(none.has_value());
  CHECK(none->empty());

  const auto k1 = NodePrivate::generate().public_key();
  const auto k2 = NodePrivate::generate().public_key();
  const auto parsed = KeySet::parse(k1.to_string() + "," + k2.to_string());
  REQUIRE(parsed.has_value());
  CHECK(parsed->size() == 2U);
  CHECK(parsed->contains(k1));
  CHECK(parsed->contains(k2));

  CHECK_FALSE(KeySet::parse("not-a-key").has_value());
}

TEST_CASE("CBOR and JSON parsers bound recursion depth and numeric range") {
  // Deeply nested CBOR array inside an unknown map key must fail cleanly.
  std::vector<std::uint8_t> deep_cbor;
  deep_cbor.push_back(0xA1U); // map(1)
  deep_cbor.push_back(0x61U); // text(1)
  deep_cbor.push_back('z');
  for (int i = 0; i < 64; i += 1) {
    deep_cbor.push_back(0x81U); // array(1)
  }
  deep_cbor.push_back(0x00U);
  const std::string deep_addr = "tc" + base64url::encode(deep_cbor);
  CHECK_FALSE(parse_addr(deep_addr).has_value());

  // Address missing mandatory "p" field must be rejected.
  cbor::Writer empty_map;
  empty_map.map(0U);
  CHECK_FALSE(parse_addr("tc" + base64url::encode(empty_map.data())).has_value());

  // Out-of-range DERP port in address CBOR must be rejected.
  cbor::Writer bad_port;
  bad_port.map(2U);
  bad_port.text("p");
  const auto pub = NodePrivate::generate().public_key();
  bad_port.bytes(pub.raw());
  bad_port.text("r");
  bad_port.array(1U);
  bad_port.map(1U);
  bad_port.text("N");
  bad_port.array(1U);
  bad_port.map(1U);
  bad_port.text("d");
  bad_port.integer(70000);
  CHECK_FALSE(parse_addr("tc" + base64url::encode(bad_port.data())).has_value());

  // Deeply nested JSON must fail cleanly without stack overflow.
  std::string deep_json(128U, '[');
  deep_json += std::string(128U, ']');
  CHECK_FALSE(parse_derp_map_json(deep_json).has_value());

  // Huge double (1e30) in JSON integer field must not trigger float-cast-overflow UB.
  constexpr std::string_view huge_num =
      R"({"Regions":{"1":{"RegionID":1e30,"Nodes":[{"Name":"n","RegionID":1,"HostName":"h","DERPPort":443}]}}})";
  const auto map = parse_derp_map_json(huge_num);
  REQUIRE(map.has_value());
}
