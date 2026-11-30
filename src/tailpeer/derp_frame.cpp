#include <tailpeer/derp_frame.hpp>

#include <algorithm>
#include <cstring>

#include "crypto.hpp"

namespace tailpeer {
namespace {

void put_u32(std::vector<std::uint8_t>& out, std::uint32_t value) {
  out.push_back(static_cast<std::uint8_t>((value >> 24U) & 0xFFU));
  out.push_back(static_cast<std::uint8_t>((value >> 16U) & 0xFFU));
  out.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xFFU));
  out.push_back(static_cast<std::uint8_t>(value & 0xFFU));
}

std::uint32_t read_u32(std::span<const std::uint8_t> data, std::size_t offset) {
  return (static_cast<std::uint32_t>(data[offset]) << 24U) |
         (static_cast<std::uint32_t>(data[offset + 1U]) << 16U) |
         (static_cast<std::uint32_t>(data[offset + 2U]) << 8U) |
         static_cast<std::uint32_t>(data[offset + 3U]);
}

} // namespace

std::vector<std::uint8_t> encode_derp_frame(DerpFrameType type, std::span<const std::uint8_t> payload) {
  std::vector<std::uint8_t> out;
  out.reserve(5U + payload.size());
  out.push_back(static_cast<std::uint8_t>(type));
  put_u32(out, static_cast<std::uint32_t>(payload.size()));
  out.insert(out.end(), payload.begin(), payload.end());
  return out;
}

Result<std::vector<DerpFrame>> DerpFrameParser::feed(std::span<const std::uint8_t> bytes) {
  buffer_.insert(buffer_.end(), bytes.begin(), bytes.end());
  std::vector<DerpFrame> frames;
  std::size_t offset = 0;
  while (buffer_.size() - offset >= 5U) {
    const auto type = static_cast<DerpFrameType>(buffer_[offset]);
    const std::uint32_t length = read_u32(buffer_, offset + 1U);
    if (length > 16U * 1024U * 1024U) {
      return tl::unexpected(make_error(ErrorOpcode::DerpProtocol, "DERP frame too large"));
    }
    if (buffer_.size() - offset - 5U < length) {
      break;
    }
    DerpFrame frame;
    frame.type = type;
    frame.payload.assign(buffer_.begin() + static_cast<std::ptrdiff_t>(offset + 5U),
                         buffer_.begin() + static_cast<std::ptrdiff_t>(offset + 5U + length));
    frames.push_back(std::move(frame));
    offset += 5U + length;
  }
  if (offset > 0) {
    buffer_.erase(buffer_.begin(), buffer_.begin() + static_cast<std::ptrdiff_t>(offset));
  }
  return frames;
}

std::vector<std::uint8_t> encode_derp_server_key(const NodePublic& server) {
  std::vector<std::uint8_t> payload;
  payload.reserve(8U + 32U);
  payload.insert(payload.end(), std::begin(k_derp_server_key_magic), std::end(k_derp_server_key_magic));
  const auto raw = server.raw();
  payload.insert(payload.end(), raw.begin(), raw.end());
  return payload;
}

Result<NodePublic> parse_derp_server_key(std::span<const std::uint8_t> payload) {
  if (payload.size() != 40U) {
    return tl::unexpected(make_error(ErrorOpcode::DerpProtocol, "bad FrameServerKey length"));
  }
  if (!std::equal(std::begin(k_derp_server_key_magic), std::end(k_derp_server_key_magic), payload.begin())) {
    return tl::unexpected(make_error(ErrorOpcode::DerpProtocol, "bad FrameServerKey magic"));
  }
  KeyBytes raw{};
  std::copy(payload.begin() + 8, payload.end(), raw.begin());
  return NodePublic{raw};
}

Result<std::vector<std::uint8_t>> encode_derp_client_info(const NodePrivate& client_private,
                                                          const NodePublic& server_public,
                                                          std::string_view json) {
  std::array<std::uint8_t, 24> nonce{};
  crypto::random_bytes(nonce);
  const auto box = crypto::crypto_box_encrypt(
      std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(json.data()), json.size()), nonce,
      server_public.raw(), client_private.raw());
  if (box.empty()) {
    return tl::unexpected(make_error(ErrorOpcode::DerpProtocol, "client info crypto_box failed"));
  }
  std::vector<std::uint8_t> payload;
  payload.reserve(32U + 24U + box.size());
  const auto client_public = client_private.public_key();
  payload.insert(payload.end(), client_public.raw().begin(), client_public.raw().end());
  payload.insert(payload.end(), nonce.begin(), nonce.end());
  payload.insert(payload.end(), box.begin(), box.end());
  return payload;
}

Result<DerpClientInfo> decode_derp_client_info(const NodePrivate& server_private,
                                               std::span<const std::uint8_t> payload) {
  if (payload.size() < 32U + 24U + 16U) {
    return tl::unexpected(make_error(ErrorOpcode::DerpProtocol, "client info too short"));
  }
  KeyBytes client_bytes{};
  std::copy(payload.begin(), payload.begin() + 32, client_bytes.begin());
  DerpClientInfo info;
  info.client = NodePublic{client_bytes};
  std::copy(payload.begin() + 32, payload.begin() + 56, info.nonce.begin());
  info.box.assign(payload.begin() + 56, payload.end());
  const auto plaintext = crypto::crypto_box_decrypt(info.box, info.nonce, info.client.raw(), server_private.raw());
  if (!plaintext) {
    return tl::unexpected(plaintext.error());
  }
  info.json.assign(reinterpret_cast<const char*>(plaintext->data()), plaintext->size());
  return info;
}

Result<std::vector<std::uint8_t>> encode_derp_server_info(const NodePrivate& server_private,
                                                          const NodePublic& client_public,
                                                          std::string_view json) {
  std::array<std::uint8_t, 24> nonce{};
  crypto::random_bytes(nonce);
  const auto box = crypto::crypto_box_encrypt(
      std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(json.data()), json.size()), nonce,
      client_public.raw(), server_private.raw());
  std::vector<std::uint8_t> payload;
  payload.reserve(24U + box.size());
  payload.insert(payload.end(), nonce.begin(), nonce.end());
  payload.insert(payload.end(), box.begin(), box.end());
  return payload;
}

Result<DerpServerInfo> decode_derp_server_info(const NodePrivate& client_private, const NodePublic& server_public,
                                               std::span<const std::uint8_t> payload) {
  if (payload.size() < 24U + 16U) {
    return tl::unexpected(make_error(ErrorOpcode::DerpProtocol, "server info too short"));
  }
  DerpServerInfo info;
  std::copy(payload.begin(), payload.begin() + 24, info.nonce.begin());
  info.box.assign(payload.begin() + 24, payload.end());
  const auto plaintext = crypto::crypto_box_decrypt(info.box, info.nonce, server_public.raw(), client_private.raw());
  if (!plaintext) {
    return tl::unexpected(plaintext.error());
  }
  info.json.assign(reinterpret_cast<const char*>(plaintext->data()), plaintext->size());
  return info;
}

std::vector<std::uint8_t> encode_derp_packet(const NodePublic& key, std::span<const std::uint8_t> packet) {
  std::vector<std::uint8_t> payload;
  payload.reserve(32U + packet.size());
  const auto raw = key.raw();
  payload.insert(payload.end(), raw.begin(), raw.end());
  payload.insert(payload.end(), packet.begin(), packet.end());
  return payload;
}

Result<std::pair<NodePublic, std::vector<std::uint8_t>>> decode_derp_packet(std::span<const std::uint8_t> payload) {
  if (payload.size() < 32U) {
    return tl::unexpected(make_error(ErrorOpcode::DerpProtocol, "DERP packet too short"));
  }
  KeyBytes raw{};
  std::copy(payload.begin(), payload.begin() + 32, raw.begin());
  return std::make_pair(NodePublic{raw}, std::vector<std::uint8_t>(payload.begin() + 32, payload.end()));
}

std::vector<std::uint8_t> encode_derp_ping(std::span<const std::uint8_t, 8> data) {
  return std::vector<std::uint8_t>(data.begin(), data.end());
}

Result<std::array<std::uint8_t, 8>> decode_derp_ping(std::span<const std::uint8_t> payload) {
  if (payload.size() != 8U) {
    return tl::unexpected(make_error(ErrorOpcode::DerpProtocol, "DERP ping must be 8 bytes"));
  }
  std::array<std::uint8_t, 8> out{};
  std::copy(payload.begin(), payload.end(), out.begin());
  return out;
}

} // namespace tailpeer
