#include <doctest/doctest.h>

#include <tailpeer/derp_frame.hpp>
#include <tailpeer/disco.hpp>
#include <tailpeer/stun.hpp>
#include <tailpeer/wireguard.hpp>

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

TEST_CASE("STUN binding response round-trips the XOR-MAPPED-ADDRESS") {
  const auto request = make_stun_binding_request();
  const auto encoded = encode_stun_binding_request(request);
  const dojio::IpEndpoint mapped = dojio::Ipv4Endpoint{0xC0A80105u, 51234}; // 192.168.1.5:51234
  const auto response = encode_stun_binding_response(encoded, mapped);
  CHECK(response.size() == 20U + 12U); // header + 4B attr header + 8B value
  const auto parsed = parse_stun_binding_response(response, request.tx_id);
  REQUIRE(parsed.has_value());
  CHECK(!parsed->is_ipv6);
  CHECK(parsed->ipv4.address == 0xC0A80105u);
  CHECK(parsed->ipv4.port == 51234U);

  const dojio::IpEndpoint mapped6 = dojio::Ipv6Endpoint::loopback(3478);
  const auto response6 = encode_stun_binding_response(encoded, mapped6);
  CHECK(response6.size() == 20U + 24U); // header + 4B attr header + 20B value
  const auto parsed6 = parse_stun_binding_response(response6, request.tx_id);
  REQUIRE(parsed6.has_value());
  CHECK(parsed6->is_ipv6);
  CHECK(parsed6->ipv6 == dojio::Ipv6Endpoint::loopback(3478));
}

TEST_CASE("DERP packet payload carries the destination key") {
  const auto key = NodePrivate::generate();
  const PmrVector<std::uint8_t> payload = {0xde, 0xad, 0xbe, 0xef};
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
  const auto packet =
      encode_disco_ping(disco_private_for_node(sender), receiver.disco_public_key(), sender.public_key(), tx);
  REQUIRE(packet.has_value());
  const auto envelope = decode_disco_envelope(disco_private_for_node(receiver), sender.disco_public_key(), *packet);
  REQUIRE(envelope.has_value());
  const auto ping = decode_disco_ping(envelope->plaintext);
  REQUIRE(ping.has_value());
  CHECK(ping->tx_id == tx);
  CHECK(ping->sender == sender.public_key());
}

TEST_CASE("STUN request pads SOFTWARE attribute length per RFC 5389 and guards short responses") {
  const auto request = make_stun_binding_request();
  const auto encoded = encode_stun_binding_request(request, "tailpeer-netcheck");
  REQUIRE(encoded.size() == 20U + 24U);
  const std::uint16_t header_len =
      static_cast<std::uint16_t>((static_cast<std::uint16_t>(encoded[2]) << 8U) | encoded[3]);
  CHECK(header_len == 24U);
  CHECK((header_len % 4U) == 0U);

  const std::array<std::uint8_t, 5> short_req{};
  const auto empty_resp = encode_stun_binding_response(short_req, dojio::Ipv4Endpoint::loopback(1234));
  CHECK(empty_resp.empty());
}

TEST_CASE("WireGuard Noise_IKpsk2 handshake round-trips and rejects replay and tampered MAC1") {
  const auto init_key = NodePrivate::generate();
  const auto resp_key = NodePrivate::generate();
  const auto psk = PresharedKey::generate();

  auto initiator = WireGuardHandshake::create_initiator(init_key, resp_key.public_key(), psk, 0x1111U);
  auto responder = WireGuardHandshake::create_responder(resp_key, init_key.public_key(), psk, 0x2222U);
  REQUIRE(initiator.has_value());
  REQUIRE(responder.has_value());

  const auto initiation = initiator->create_initiation();
  REQUIRE(initiation.has_value());
  REQUIRE(initiation->size() == k_wg_initiation_size);

  // Tampered MAC1 must be rejected without corrupting responder state.
  auto bad_init = *initiation;
  bad_init[116] ^= 0xFFU;
  CHECK_FALSE(responder->consume_initiation(bad_init).has_value());

  REQUIRE(responder->consume_initiation(*initiation).has_value());
  // Exact replay (same timestamp) must be rejected.
  CHECK_FALSE(responder->consume_initiation(*initiation).has_value());

  const auto response = responder->create_response();
  REQUIRE(response.has_value());
  REQUIRE(response->size() == k_wg_response_size);

  // Wrong receiver_index must be rejected.
  auto bad_idx = *response;
  bad_idx[8] ^= 0x01U;
  CHECK_FALSE(initiator->consume_response(bad_idx).has_value());

  // Tampered response MAC1 must be rejected.
  auto bad_resp_mac = *response;
  bad_resp_mac[60] ^= 0xFFU;
  CHECK_FALSE(initiator->consume_response(bad_resp_mac).has_value());

  REQUIRE(initiator->consume_response(*response).has_value());

  const auto init_keys = initiator->transport_keys();
  const auto resp_keys = responder->transport_keys();
  REQUIRE(init_keys.has_value());
  REQUIRE(resp_keys.has_value());
  CHECK(init_keys->sending == resp_keys->receiving);
  CHECK(init_keys->receiving == resp_keys->sending);

  const std::array<std::uint8_t, 5> plaintext = {'h', 'e', 'l', 'l', 'o'};
  const auto encrypted = wireguard_encrypt(init_keys->sending, init_keys->remote_index, 7U, plaintext);
  REQUIRE(encrypted.has_value());
  const auto decrypted = wireguard_decrypt(resp_keys->receiving, 7U, *encrypted);
  REQUIRE(decrypted.has_value());
  CHECK(std::equal(plaintext.begin(), plaintext.end(), decrypted->begin(), decrypted->end()));
  CHECK_FALSE(wireguard_decrypt(resp_keys->receiving, 8U, *encrypted).has_value());
}

TEST_CASE("Disco Pong encodes source port in network big-endian byte order") {
  const auto sender = NodePrivate::generate();
  const auto receiver = NodePrivate::generate();
  DiscoTxId tx{};
  tx[0] = 0x5AU;
  tx[11] = 0xA5U;
  const std::uint16_t port = 0x1234U;
  const auto source = dojio::Ipv6Endpoint::loopback(port);

  const auto packet = encode_disco_pong(disco_private_for_node(sender), receiver.disco_public_key(), tx, source);
  REQUIRE(packet.has_value());
  const auto envelope = decode_disco_envelope(disco_private_for_node(receiver), sender.disco_public_key(), *packet);
  REQUIRE(envelope.has_value());
  // Plaintext layout: [type=2][ver=0][tx_id:12][ipv6:16][port_be:2] = 32 bytes.
  REQUIRE(envelope->plaintext.size() == 32U);
  CHECK(envelope->plaintext[30] == 0x12U);
  CHECK(envelope->plaintext[31] == 0x34U);

  const auto decoded = decode_disco_pong(envelope->plaintext);
  REQUIRE(decoded.has_value());
  CHECK(decoded->tx_id == tx);
  CHECK(decoded->source.port == port);
}
