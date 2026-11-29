#include <doctest/doctest.h>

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
