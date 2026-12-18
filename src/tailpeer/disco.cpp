#include <tailpeer/disco.hpp>

#include <algorithm>

#include "crypto.hpp"

namespace tailpeer {
namespace {

Result<void> encode_envelope_into(PmrVector<std::uint8_t>& out, const DiscoPrivate& sender_private,
                                  const DiscoPublic& peer_public, std::uint8_t message_type,
                                  std::span<const std::uint8_t> payload, std::pmr::memory_resource* resource) {
  PmrVector<std::uint8_t> plaintext(resource);
  plaintext.reserve(2U + payload.size());
  plaintext.push_back(message_type);
  plaintext.push_back(0);
  plaintext.insert(plaintext.end(), payload.begin(), payload.end());

  DiscoNonce nonce{};
  crypto::random_bytes(nonce);
  const auto sender_public = sender_private.public_key();
  const auto box = crypto::crypto_box_encrypt(plaintext, nonce, peer_public.raw(), sender_private.raw(), resource);
  if (box.empty()) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "disco crypto_box failed"));
  }
  out.clear();
  out.reserve(6U + 32U + 24U + box.size());
  out.insert(out.end(), std::begin(k_disco_magic), std::end(k_disco_magic));
  const auto sender_raw = sender_public.raw();
  out.insert(out.end(), sender_raw.begin(), sender_raw.end());
  out.insert(out.end(), nonce.begin(), nonce.end());
  out.insert(out.end(), box.begin(), box.end());
  return {};
}

Result<PmrVector<std::uint8_t>> encode_envelope(const DiscoPrivate& sender_private, const DiscoPublic& peer_public,
                                                std::uint8_t message_type, std::span<const std::uint8_t> payload,
                                                std::pmr::memory_resource* resource) {
  PmrVector<std::uint8_t> out(resource);
  const auto result = encode_envelope_into(out, sender_private, peer_public, message_type, payload, resource);
  if (!result) {
    return tl::unexpected(result.error());
  }
  return out;
}

void append_addr(PmrVector<std::uint8_t>& out, dojio::Ipv6Endpoint endpoint, bool big_endian) {
  out.insert(out.end(), endpoint.address.begin(), endpoint.address.end());
  if (big_endian) {
    out.push_back(static_cast<std::uint8_t>((endpoint.port >> 8U) & 0xFFU));
    out.push_back(static_cast<std::uint8_t>(endpoint.port & 0xFFU));
  } else {
    out.push_back(static_cast<std::uint8_t>(endpoint.port & 0xFFU));
    out.push_back(static_cast<std::uint8_t>((endpoint.port >> 8U) & 0xFFU));
  }
}

dojio::Ipv6Endpoint read_addr(std::span<const std::uint8_t> data, bool big_endian) {
  dojio::Ipv6Endpoint endpoint{};
  std::copy(data.begin(), data.begin() + 16, endpoint.address.begin());
  endpoint.port = big_endian ? static_cast<std::uint16_t>((static_cast<std::uint16_t>(data[16]) << 8U) | data[17])
                             : static_cast<std::uint16_t>(data[16] | (static_cast<std::uint16_t>(data[17]) << 8U));
  return endpoint;
}

} // namespace

Result<PmrVector<std::uint8_t>> encode_disco_ping(const DiscoPrivate& sender_private, const DiscoPublic& peer_public,
                                                  const NodePublic& sender_node, const DiscoTxId& tx_id,
                                                  std::pmr::memory_resource* resource) {
  PmrVector<std::uint8_t> payload(resource);
  payload.reserve(12U + 32U);
  payload.insert(payload.end(), tx_id.begin(), tx_id.end());
  const auto node_raw = sender_node.raw();
  payload.insert(payload.end(), node_raw.begin(), node_raw.end());
  return encode_envelope(sender_private, peer_public, k_disco_ping, payload, resource);
}

Result<PmrVector<std::uint8_t>> encode_disco_pong(const DiscoPrivate& sender_private, const DiscoPublic& peer_public,
                                                  const DiscoTxId& tx_id, dojio::Ipv6Endpoint source,
                                                  std::pmr::memory_resource* resource) {
  PmrVector<std::uint8_t> payload(resource);
  payload.reserve(12U + 18U);
  payload.insert(payload.end(), tx_id.begin(), tx_id.end());
  append_addr(payload, source, false);
  return encode_envelope(sender_private, peer_public, 0x02U, payload, resource);
}

Result<PmrVector<std::uint8_t>> encode_disco_call_me_maybe(const DiscoPrivate& sender_private,
                                                           const DiscoPublic& peer_public,
                                                           std::span<const dojio::Ipv6Endpoint> endpoints,
                                                           std::pmr::memory_resource* resource) {
  PmrVector<std::uint8_t> out(resource);
  const auto result = encode_disco_call_me_maybe_into(out, sender_private, peer_public, endpoints, resource);
  if (!result) {
    return tl::unexpected(result.error());
  }
  return out;
}

Result<void> encode_disco_ping_into(PmrVector<std::uint8_t>& out, const DiscoPrivate& sender_private,
                                    const DiscoPublic& peer_public, const NodePublic& sender_node,
                                    const DiscoTxId& tx_id) {
  std::array<std::uint8_t, 44> payload{};
  std::copy(tx_id.begin(), tx_id.end(), payload.begin());
  const auto node_raw = sender_node.raw();
  std::copy(node_raw.begin(), node_raw.end(), payload.begin() + 12);
  return encode_envelope_into(out, sender_private, peer_public, k_disco_ping, payload, out.get_allocator().resource());
}

Result<void> encode_disco_pong_into(PmrVector<std::uint8_t>& out, const DiscoPrivate& sender_private,
                                    const DiscoPublic& peer_public, const DiscoTxId& tx_id,
                                    dojio::Ipv6Endpoint source) {
  std::array<std::uint8_t, 30> payload{};
  std::copy(tx_id.begin(), tx_id.end(), payload.begin());
  PmrVector<std::uint8_t> addr(out.get_allocator().resource());
  addr.reserve(18U);
  append_addr(addr, source, false);
  std::copy(addr.begin(), addr.end(), payload.begin() + 12);
  return encode_envelope_into(out, sender_private, peer_public, k_disco_pong, payload, out.get_allocator().resource());
}

Result<void> encode_disco_call_me_maybe_into(PmrVector<std::uint8_t>& out, const DiscoPrivate& sender_private,
                                             const DiscoPublic& peer_public,
                                             std::span<const dojio::Ipv6Endpoint> endpoints,
                                             std::pmr::memory_resource* resource) {
  PmrVector<std::uint8_t> payload(resource);
  payload.reserve(endpoints.size() * 18U);
  for (const auto& endpoint : endpoints) {
    append_addr(payload, endpoint, true);
  }
  return encode_envelope_into(out, sender_private, peer_public, k_disco_call_me_maybe, payload, resource);
}

Result<DiscoEnvelope> decode_disco_envelope(const DiscoPrivate& receiver_private, const DiscoPublic& sender_public,
                                            std::span<const std::uint8_t> packet, std::pmr::memory_resource* resource) {
  if (packet.size() < 6U + 32U + 24U + 16U) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "disco packet too short"));
  }
  if (!std::equal(std::begin(k_disco_magic), std::end(k_disco_magic), packet.begin())) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "bad disco magic"));
  }
  KeyBytes sender_bytes{};
  std::copy(packet.begin() + 6, packet.begin() + 38, sender_bytes.begin());
  const DiscoPublic actual_sender{sender_bytes};
  if (actual_sender != sender_public) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "disco sender key mismatch"));
  }
  DiscoNonce nonce{};
  std::copy(packet.begin() + 38, packet.begin() + 62, nonce.begin());
  const auto box = packet.subspan(62);
  const auto plaintext = crypto::crypto_box_decrypt(box, nonce, sender_public.raw(), receiver_private.raw(), resource);
  if (!plaintext) {
    return tl::unexpected(plaintext.error());
  }
  if (plaintext->size() < 2U) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "disco plaintext too short"));
  }
  DiscoEnvelope envelope(resource);
  envelope.sender = actual_sender;
  envelope.nonce = nonce;
  envelope.plaintext = std::move(*plaintext);
  return envelope;
}

Result<DiscoPing> decode_disco_ping(std::span<const std::uint8_t> plaintext) {
  if (plaintext.size() < 2U + 12U + 32U) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "disco ping too short"));
  }
  if (plaintext[0] != k_disco_ping) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "not a disco ping"));
  }
  DiscoTxId tx_id{};
  std::copy(plaintext.begin() + 2, plaintext.begin() + 14, tx_id.begin());
  KeyBytes node_bytes{};
  std::copy(plaintext.begin() + 14, plaintext.begin() + 46, node_bytes.begin());
  return DiscoPing{tx_id, NodePublic{node_bytes}};
}

Result<DiscoPong> decode_disco_pong(std::span<const std::uint8_t> plaintext) {
  if (plaintext.size() < 2U + 12U + 18U) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "disco pong too short"));
  }
  if (plaintext[0] != 0x02U) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "not a disco pong"));
  }
  DiscoTxId tx_id{};
  std::copy(plaintext.begin() + 2, plaintext.begin() + 14, tx_id.begin());
  const auto source = read_addr(plaintext.subspan(14, 18), false);
  return DiscoPong{tx_id, source, source.port, false};
}

Result<DiscoCallMeMaybe> decode_disco_call_me_maybe(std::span<const std::uint8_t> plaintext,
                                                    std::pmr::memory_resource* resource) {
  if (plaintext.size() < 2U) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "disco call-me-maybe too short"));
  }
  if (plaintext[0] != 0x03U) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "not a disco call-me-maybe"));
  }
  const auto body = plaintext.subspan(2);
  if (body.size() % 18U != 0U) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "malformed call-me-maybe endpoints"));
  }
  constexpr std::size_t k_max_call_me_maybe_endpoints = 256U;
  const std::size_t count = std::min<std::size_t>(body.size() / 18U, k_max_call_me_maybe_endpoints);
  DiscoCallMeMaybe message(resource);
  message.endpoints.reserve(count);
  for (std::size_t i = 0; i < count; i += 1U) {
    message.endpoints.push_back(read_addr(body.subspan(i * 18U, 18U), true));
  }
  return message;
}

} // namespace tailpeer
