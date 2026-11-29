#pragma once

#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <tailpeer/error.hpp>
#include <tailpeer/key.hpp>

namespace tailpeer {

enum class DerpFrameType : std::uint8_t {
  ServerKey = 0x01,
  ClientInfo = 0x02,
  ServerInfo = 0x03,
  SendPacket = 0x04,
  RecvPacket = 0x05,
  KeepAlive = 0x06,
  NotePreferred = 0x07,
  PeerGone = 0x08,
  Ping = 0x12,
  Pong = 0x13,
};

inline constexpr std::uint8_t k_derp_server_key_magic[8] = {0x44, 0x45, 0x52, 0x50, 0xf0, 0x9f, 0x94, 0x91};

struct DerpFrame {
  DerpFrameType type = DerpFrameType::KeepAlive;
  std::vector<std::uint8_t> payload;
};

/// Encodes a 5-byte header + payload.
[[nodiscard]] std::vector<std::uint8_t> encode_derp_frame(DerpFrameType type, std::span<const std::uint8_t> payload);

/// Incremental parser for a DERP byte stream.
class DerpFrameParser {
public:
  /// Appends bytes and returns every complete frame now available.
  [[nodiscard]] Result<std::vector<DerpFrame>> feed(std::span<const std::uint8_t> bytes);

  [[nodiscard]] std::size_t buffered() const noexcept { return buffer_.size(); }

private:
  std::vector<std::uint8_t> buffer_{};
};

/// FrameServerKey payload: "DERP🔑" + 32-byte server public key.
[[nodiscard]] std::vector<std::uint8_t> encode_derp_server_key(const NodePublic& server);

/// Parses a FrameServerKey payload.
[[nodiscard]] Result<NodePublic> parse_derp_server_key(std::span<const std::uint8_t> payload);

/// FrameClientInfo payload: 32B client node key + 24B nonce + NaCl box.
[[nodiscard]] Result<std::vector<std::uint8_t>> encode_derp_client_info(const NodePrivate& client_private,
                                                                       const NodePublic& server_public,
                                                                       std::string_view json = R"({"version":2,"canAckPings":true})");

struct DerpClientInfo {
  NodePublic client{};
  std::array<std::uint8_t, 24> nonce{};
  std::vector<std::uint8_t> box;
  std::string json;
};

[[nodiscard]] Result<DerpClientInfo> decode_derp_client_info(const NodePrivate& server_private,
                                                             std::span<const std::uint8_t> payload);

/// FrameServerInfo payload: 24B nonce + NaCl box.
[[nodiscard]] Result<std::vector<std::uint8_t>> encode_derp_server_info(const NodePrivate& server_private,
                                                                       const NodePublic& client_public,
                                                                       std::string_view json = R"({"version":2,"canAckPings":true})");

struct DerpServerInfo {
  std::array<std::uint8_t, 24> nonce{};
  std::vector<std::uint8_t> box;
  std::string json;
};

[[nodiscard]] Result<DerpServerInfo> decode_derp_server_info(const NodePrivate& client_private,
                                                             const NodePublic& server_public,
                                                             std::span<const std::uint8_t> payload);

/// FrameSendPacket / FrameRecvPacket payload helpers.
[[nodiscard]] std::vector<std::uint8_t> encode_derp_packet(const NodePublic& key, std::span<const std::uint8_t> packet);
[[nodiscard]] Result<std::pair<NodePublic, std::vector<std::uint8_t>>> decode_derp_packet(std::span<const std::uint8_t> payload);

/// FramePing / FramePong payload helpers (8 opaque bytes).
[[nodiscard]] std::vector<std::uint8_t> encode_derp_ping(std::span<const std::uint8_t, 8> data);
[[nodiscard]] Result<std::array<std::uint8_t, 8>> decode_derp_ping(std::span<const std::uint8_t> payload);

} // namespace tailpeer
