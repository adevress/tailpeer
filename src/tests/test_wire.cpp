#include <doctest/doctest.h>

#include <tailpeer/derp_frame.hpp>
#include <tailpeer/disco.hpp>
#include <tailpeer/stun.hpp>

using namespace tailpeer;

TEST_CASE("STUN binding request has the RFC 5389 header") {
  const auto request = make_stun_binding_request();
  const auto encoded = encode_stun_binding_request(request);
  REQUIRE(encoded.size() >= 20);
  CHECK((encoded[0] & 0xC0U) == 0);
  CHECK(encoded[2] == 0);
  CHECK(encoded[3] == 0);
  CHECK(encoded[4] == 0x21);
  CHECK(encoded[5] == 0x12);
  CHECK(encoded[6] == 0xA4);
  CHECK(encoded[7] == 0x42);
}

TEST_CASE("DERP packet payload carries the destination key") {
  const auto key = NodePrivate::generate();
  const std::vector<std::uint8_t> payload = {0xde, 0xad, 0xbe, 0xef};
  const auto encoded = encode_derp_packet(key.public_key(), payload);
  const auto decoded = decode_derp_packet(encoded);
  REQUIRE(decoded.has_value());
  CHECK(decoded->first == key.public_key());
  CHECK(decoded->second == payload);
}

TEST_CASE("Disco ping round-trips through a sealed envelope") {
  const auto sender = NodePrivate::generate();
  const auto receiver = NodePrivate::generate();
  DiscoTxId tx{};
  for (std::size_t i = 0; i < tx.size(); i += 1) {
    tx[i] = static_cast<std::uint8_t>(i + 1);
  }
  const auto packet = encode_disco_ping(disco_private_for_node(sender), receiver.disco_public_key(),
                                        sender.public_key(), tx);
  REQUIRE(packet.has_value());
  const auto envelope = decode_disco_envelope(disco_private_for_node(receiver), sender.disco_public_key(), *packet);
  REQUIRE(envelope.has_value());
  const auto ping = decode_disco_ping(envelope->plaintext);
  REQUIRE(ping.has_value());
  CHECK(ping->tx_id == tx);
  CHECK(ping->sender == sender.public_key());
}
