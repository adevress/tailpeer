#include <tailpeer/derp_frame.hpp>

#include <algorithm>
#include <cstring>

#include "crypto.hpp"

namespace tailpeer {
namespace {

// Consumed prefix size after which the parser compacts its buffer in place.
// Streaming reads that leave a partial frame behind would otherwise grow the
// buffer monotonically.
constexpr std::size_t k_compact_threshold = 64U * 1024U;

void put_u32(PmrVector<std::uint8_t>& out, std::uint32_t value) {
  out.push_back(static_cast<std::uint8_t>((value >> 24U) & 0xFFU));
  out.push_back(static_cast<std::uint8_t>((value >> 16U) & 0xFFU));
  out.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xFFU));
  out.push_back(static_cast<std::uint8_t>(value & 0xFFU));
}

std::uint32_t read_u32(std::span<const std::uint8_t> data, std::size_t offset) {
  return (static_cast<std::uint32_t>(data[offset]) << 24U) | (static_cast<std::uint32_t>(data[offset + 1U]) << 16U) |
         (static_cast<std::uint32_t>(data[offset + 2U]) << 8U) | static_cast<std::uint32_t>(data[offset + 3U]);
}

} // namespace

PmrVector<std::uint8_t> encode_derp_frame(DerpFrameType type, std::span<const std::uint8_t> payload,
                                          std::pmr::memory_resource* resource) {
  PmrVector<std::uint8_t> out(resource);
  out.reserve(5U + payload.size());
  out.push_back(static_cast<std::uint8_t>(type));
  put_u32(out, static_cast<std::uint32_t>(payload.size()));
  out.insert(out.end(), payload.begin(), payload.end());
  return out;
}

Result<PmrVector<DerpFrame>> DerpFrameParser::feed(std::span<const std::uint8_t> bytes,
                                                   std::pmr::memory_resource* resource) {
  if (!bytes.empty()) {
    // Let insert() grow the buffer geometrically: reserving exactly
    // size()+bytes.size() on every chunk made accumulation quadratic when a
    // large frame arrived in many small reads.
    buffer_.insert(buffer_.end(), bytes.begin(), bytes.end());
  }
  // First pass: count the complete frames so the result vector is allocated
  // exactly once instead of growing geometrically.
  std::size_t count = 0;
  std::size_t scan = offset_;
  while (buffer_.size() - scan >= 5U) {
    const std::uint32_t length = read_u32(buffer_, scan + 1U);
    if (length > 16U * 1024U * 1024U) {
      return tl::unexpected(make_error(ErrorOpcode::DerpProtocol, "DERP frame too large"));
    }
    if (buffer_.size() - scan - 5U < length) {
      break;
    }
    count += 1U;
    scan += 5U + length;
  }
  PmrVector<DerpFrame> frames(resource);
  frames.reserve(count);
  std::size_t offset = offset_;
  while (buffer_.size() - offset >= 5U) {
    const auto type = static_cast<DerpFrameType>(buffer_[offset]);
    const std::uint32_t length = read_u32(buffer_, offset + 1U);
    if (length > 16U * 1024U * 1024U) {
      return tl::unexpected(make_error(ErrorOpcode::DerpProtocol, "DERP frame too large"));
    }
    if (buffer_.size() - offset - 5U < length) {
      break;
    }
    DerpFrame frame(resource);
    frame.type = type;
    frame.payload.assign(buffer_.begin() + static_cast<std::ptrdiff_t>(offset + 5U),
                         buffer_.begin() + static_cast<std::ptrdiff_t>(offset + 5U + length));
    frames.push_back(std::move(frame));
    offset += 5U + length;
  }
  // Drop the consumed prefix without a memmove on every feed: keep the buffer
  // and remember where the remainder starts, compacting once the consumed
  // prefix is large enough that the linear memmove is amortised.
  if (offset == buffer_.size()) {
    buffer_.clear();
    offset_ = 0;
  } else {
    if (offset >= k_compact_threshold && offset >= buffer_.size() / 2U) {
      buffer_.erase(buffer_.begin(), buffer_.begin() + static_cast<std::ptrdiff_t>(offset));
      offset = 0;
    }
    offset_ = offset;
  }
  return frames;
}

PmrVector<std::uint8_t> encode_derp_server_key(const NodePublic& server, std::pmr::memory_resource* resource) {
  PmrVector<std::uint8_t> payload(resource);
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

Result<PmrVector<std::uint8_t>> encode_derp_client_info(const NodePrivate& client_private,
                                                        const NodePublic& server_public, std::string_view json,
                                                        std::pmr::memory_resource* resource) {
  std::array<std::uint8_t, 24> nonce{};
  crypto::random_bytes(nonce);
  const auto box = crypto::crypto_box_encrypt(
      std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(json.data()), json.size()), nonce,
      server_public.raw(), client_private.raw(), resource);
  if (box.empty()) {
    return tl::unexpected(make_error(ErrorOpcode::DerpProtocol, "client info crypto_box failed"));
  }
  PmrVector<std::uint8_t> payload(resource);
  payload.reserve(32U + 24U + box.size());
  const auto client_public = client_private.public_key();
  payload.insert(payload.end(), client_public.raw().begin(), client_public.raw().end());
  payload.insert(payload.end(), nonce.begin(), nonce.end());
  payload.insert(payload.end(), box.begin(), box.end());
  return payload;
}

Result<DerpClientInfo> decode_derp_client_info(const NodePrivate& server_private, std::span<const std::uint8_t> payload,
                                               std::pmr::memory_resource* resource) {
  if (payload.size() < 32U + 24U + 16U) {
    return tl::unexpected(make_error(ErrorOpcode::DerpProtocol, "client info too short"));
  }
  KeyBytes client_bytes{};
  std::copy(payload.begin(), payload.begin() + 32, client_bytes.begin());
  DerpClientInfo info(resource);
  info.client = NodePublic{client_bytes};
  std::copy(payload.begin() + 32, payload.begin() + 56, info.nonce.begin());
  info.box.assign(payload.begin() + 56, payload.end());
  const auto plaintext =
      crypto::crypto_box_decrypt(info.box, info.nonce, info.client.raw(), server_private.raw(), resource);
  if (!plaintext) {
    return tl::unexpected(plaintext.error());
  }
  info.json.assign(reinterpret_cast<const char*>(plaintext->data()), plaintext->size());
  return info;
}

Result<PmrVector<std::uint8_t>> encode_derp_server_info(const NodePrivate& server_private,
                                                        const NodePublic& client_public, std::string_view json,
                                                        std::pmr::memory_resource* resource) {
  std::array<std::uint8_t, 24> nonce{};
  crypto::random_bytes(nonce);
  const auto box = crypto::crypto_box_encrypt(
      std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(json.data()), json.size()), nonce,
      client_public.raw(), server_private.raw(), resource);
  if (box.empty()) {
    return tl::unexpected(make_error(ErrorOpcode::DerpProtocol, "server info encryption failed"));
  }
  PmrVector<std::uint8_t> payload(resource);
  payload.reserve(24U + box.size());
  payload.insert(payload.end(), nonce.begin(), nonce.end());
  payload.insert(payload.end(), box.begin(), box.end());
  return payload;
}

Result<DerpServerInfo> decode_derp_server_info(const NodePrivate& client_private, const NodePublic& server_public,
                                               std::span<const std::uint8_t> payload,
                                               std::pmr::memory_resource* resource) {
  if (payload.size() < 24U + 16U) {
    return tl::unexpected(make_error(ErrorOpcode::DerpProtocol, "server info too short"));
  }
  DerpServerInfo info(resource);
  std::copy(payload.begin(), payload.begin() + 24, info.nonce.begin());
  info.box.assign(payload.begin() + 24, payload.end());
  const auto plaintext =
      crypto::crypto_box_decrypt(info.box, info.nonce, server_public.raw(), client_private.raw(), resource);
  if (!plaintext) {
    return tl::unexpected(plaintext.error());
  }
  info.json.assign(reinterpret_cast<const char*>(plaintext->data()), plaintext->size());
  return info;
}

PmrVector<std::uint8_t> encode_derp_packet(const NodePublic& key, std::span<const std::uint8_t> packet,
                                           std::pmr::memory_resource* resource) {
  PmrVector<std::uint8_t> payload(resource);
  payload.reserve(32U + packet.size());
  const auto raw = key.raw();
  payload.insert(payload.end(), raw.begin(), raw.end());
  payload.insert(payload.end(), packet.begin(), packet.end());
  return payload;
}

Result<std::pair<NodePublic, PmrVector<std::uint8_t>>> decode_derp_packet(std::span<const std::uint8_t> payload,
                                                                          std::pmr::memory_resource* resource) {
  if (payload.size() < 32U) {
    return tl::unexpected(make_error(ErrorOpcode::DerpProtocol, "DERP packet too short"));
  }
  KeyBytes raw{};
  std::copy(payload.begin(), payload.begin() + 32, raw.begin());
  return std::make_pair(NodePublic{raw}, PmrVector<std::uint8_t>(payload.begin() + 32, payload.end(), resource));
}

PmrVector<std::uint8_t> encode_derp_ping(std::span<const std::uint8_t, 8> data, std::pmr::memory_resource* resource) {
  return PmrVector<std::uint8_t>(data.begin(), data.end(), resource);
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
