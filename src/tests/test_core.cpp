#include <doctest/doctest.h>

#include <algorithm>
#include <cstdint>
#include <span>
#include <vector>

#include <tailpeer/addr.hpp>
#include <tailpeer/derp_frame.hpp>
#include <tailpeer/key.hpp>
#include <tailpeer/meow.hpp>
#include <tailpeer/version.hpp>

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
