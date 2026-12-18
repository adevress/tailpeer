#include "tunnel.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>

#include <fmt/format.h>

#include "crypto.hpp"
#include "endian.hpp"
#include "log.hpp"

namespace {
/// ChaCha20-Poly1305 authentication tag length.
constexpr std::size_t k_aead_tag_size = 16U;
} // namespace

namespace tailpeer::detail {
namespace {

using detail::put_be16;
using detail::put_be32;
using detail::put_be64;
using detail::read_be16;
using detail::read_be32;
using detail::read_be64;

std::array<std::uint8_t, 12> make_nonce(std::uint64_t counter) {
  std::array<std::uint8_t, 12> nonce{};
  // Per-session key uniqueness comes from the derived key (PSK + direction keys
  // + full epoch); the nonce is the monotonic packet counter in the low 8 bytes.
  for (std::size_t i = 0; i < 8U; i += 1U) {
    nonce[11U - i] = static_cast<std::uint8_t>((counter >> (8U * i)) & 0xFFU);
  }
  return nonce;
}

/// Derives a direction-bound per-session AEAD key. Mixing sender and receiver
/// node keys prevents a relay or on-path attacker from reflecting a peer's own
/// packets back to it to reset streams or retire the remote epoch.
std::array<std::uint8_t, 32> derive_session_key(const PresharedKey& psk, const NodePublic& sender,
                                                const NodePublic& receiver, std::uint64_t epoch) {
  std::array<std::uint8_t, 32U + 32U + 8U> context{};
  const auto sender_raw = sender.raw();
  const auto receiver_raw = receiver.raw();
  std::copy(sender_raw.begin(), sender_raw.end(), context.begin());
  std::copy(receiver_raw.begin(), receiver_raw.end(), context.begin() + 32);
  for (std::size_t i = 0; i < 8U; i += 1U) {
    context[64U + (7U - i)] = static_cast<std::uint8_t>((epoch >> (8U * i)) & 0xFFU);
  }
  return crypto::hmac_blake2s(std::span<const std::uint8_t>(psk.raw()), context);
}

/// A fresh, non-zero per-session epoch.
std::uint64_t random_epoch() {
  std::array<std::uint8_t, 8> bytes{};
  crypto::random_bytes(bytes);
  std::uint64_t value = 0;
  for (const auto byte : bytes) {
    value = (value << 8U) | static_cast<std::uint64_t>(byte);
  }
  return value == 0U ? 1U : value;
}

std::span<const std::uint8_t> as_u8(std::span<const std::byte> bytes) {
  return {reinterpret_cast<const std::uint8_t*>(bytes.data()), bytes.size()};
}

/// Message carried by a stream error; falls back to a generic description when
/// the failure path did not record one.
std::string stream_error_message(ErrorOpcode opcode, const std::string& message) {
  if (!message.empty()) {
    return message;
  }
  return opcode == ErrorOpcode::ConnectionReset ? std::string{"stream reset by peer"} : std::string{"stream closed"};
}

} // namespace

PmrVector<std::uint8_t> encode_tunnel_frame(TunnelFrameType type, std::uint32_t id,
                                            std::span<const std::uint8_t> payload,
                                            std::pmr::memory_resource* resource) {
  // resize() performs the single allocation; the header and payload are then
  // written in place, so the frame is built with exactly one allocation.
  PmrVector<std::uint8_t> out(9U + payload.size(), resource);
  out[0] = static_cast<std::uint8_t>(type);
  const std::uint32_t length = static_cast<std::uint32_t>(payload.size());
  out[1] = static_cast<std::uint8_t>((id >> 24U) & 0xFFU);
  out[2] = static_cast<std::uint8_t>((id >> 16U) & 0xFFU);
  out[3] = static_cast<std::uint8_t>((id >> 8U) & 0xFFU);
  out[4] = static_cast<std::uint8_t>(id & 0xFFU);
  out[5] = static_cast<std::uint8_t>((length >> 24U) & 0xFFU);
  out[6] = static_cast<std::uint8_t>((length >> 16U) & 0xFFU);
  out[7] = static_cast<std::uint8_t>((length >> 8U) & 0xFFU);
  out[8] = static_cast<std::uint8_t>(length & 0xFFU);
  if (!payload.empty()) {
    std::memcpy(out.data() + 9U, payload.data(), payload.size());
  }
  return out;
}

Result<TunnelFrame> decode_tunnel_frame(std::span<const std::uint8_t> bytes, std::pmr::memory_resource* resource) {
  if (bytes.size() < 9U) {
    return tl::unexpected(make_error(ErrorOpcode::DerpProtocol, "tunnel frame too short"));
  }
  const auto type = static_cast<TunnelFrameType>(bytes[0]);
  const std::uint32_t id = read_be32(bytes, 1);
  const std::uint32_t length = read_be32(bytes, 5);
  if (bytes.size() != 9U + static_cast<std::size_t>(length)) {
    return tl::unexpected(make_error(ErrorOpcode::DerpProtocol, "tunnel frame length mismatch"));
  }
  TunnelFrame frame(resource);
  frame.type = type;
  frame.id = id;
  frame.payload.assign(bytes.begin() + 9, bytes.end());
  return frame;
}

// ---------------------------------------------------------------------------
// TunnelSession
// ---------------------------------------------------------------------------

TunnelSession::TunnelSession(PacketTransport& transport, NodePublic local_key, NodePublic remote_key, PresharedKey psk,
                             std::pmr::memory_resource* resource)
    : transport_(&transport), resource_(resource), local_key_(local_key), remote_key_(remote_key), psk_(psk),
      send_epoch_(random_epoch()), authenticated_(psk.is_zero()), streams_(resource), flows_(resource),
      tcp_listeners_(resource), udp_listeners_(resource) {
  send_key_ = derive_session_key(psk_, local_key_, remote_key_, send_epoch_);
  id_direction_bit_ = local_key_ < remote_key_ ? 0x80000000U : 0U;
}

bool TunnelSession::is_retired_epoch(std::uint64_t epoch) const noexcept {
  for (std::uint32_t i = 0; i < retired_epoch_count_; i += 1U) {
    if (retired_epochs_[i] == epoch) {
      return true;
    }
  }
  return false;
}

void TunnelSession::retire_epoch(std::uint64_t epoch) noexcept {
  if (epoch == 0U || is_retired_epoch(epoch)) {
    return;
  }
  retired_epochs_[retired_epoch_next_] = epoch;
  retired_epoch_next_ = (retired_epoch_next_ + 1U) % static_cast<std::uint32_t>(retired_epochs_.size());
  if (retired_epoch_count_ < static_cast<std::uint32_t>(retired_epochs_.size())) {
    retired_epoch_count_ += 1U;
  }
}

TunnelSession::~TunnelSession() {
  // Wake every fiber parked on a stream/flow before the session (and with it the
  // last owner of an undelivered stream) goes away; a parked fiber whose event
  // object was destroyed would never be resumed. No frame is sent here: the
  // transport may already be gone.
  for (auto& entry : streams_) {
    entry.second->detach_session();
  }
  for (auto& entry : flows_) {
    entry.second->detach_session();
  }
  crypto::zeroize(send_key_);
  crypto::zeroize(recv_key_);
}

void TunnelSession::register_tcp_listener(std::uint16_t port, dojio::SharedValue<TunnelListener> listener) {
  if (!listener) {
    tcp_listeners_.erase(port);
    return;
  }
  tcp_listeners_[port] = std::move(listener);
}

void TunnelSession::unregister_tcp_listener(std::uint16_t port) { tcp_listeners_.erase(port); }

void TunnelSession::register_udp_listener(std::uint16_t port, dojio::SharedValue<TunnelListener> listener) {
  if (!listener) {
    udp_listeners_.erase(port);
    return;
  }
  udp_listeners_[port] = std::move(listener);
}

void TunnelSession::unregister_udp_listener(std::uint16_t port) { udp_listeners_.erase(port); }

std::uint32_t TunnelSession::next_id() {
  const std::uint32_t id = id_direction_bit_ | (next_id_ & 0x7FFFFFFFU);
  next_id_ += 1U;
  if ((next_id_ & 0x7FFFFFFFU) == 0U) {
    next_id_ = 1U;
  }
  return id;
}

Result<TcpStream> TunnelSession::open_tcp(std::uint16_t port) {
  if (closed_) {
    return tl::unexpected(make_error(ErrorOpcode::Closed, "tunnel session closed"));
  }
  if (streams_.size() >= k_max_streams_per_session) {
    return tl::unexpected(make_error(ErrorOpcode::IoFailure, "tunnel stream limit reached"));
  }
  const std::uint32_t id = next_id();
  auto stream = dojio::SharedValue<TunnelStream>::make_with_allocator(
      resource_, this, id, tc_addr_for_key(local_key_, port), tc_addr_for_key(remote_key_, 0), remote_key_, resource_);
  streams_[id] = stream;
  TunnelFrame frame(resource_);
  frame.type = TunnelFrameType::OpenTcp;
  frame.id = id;
  put_be16(frame.payload, port);
  log(LogLevel::Debug, "tunnel: opening TCP stream id={} to remote port {}", id, port);
  send_frame(frame);
  return TcpStream{dojio::SharedValue<StreamState>(std::move(stream))};
}

Result<TcpStream> TunnelSession::open_tcp_forward(IpEndpoint endpoint) {
  if (closed_) {
    return tl::unexpected(make_error(ErrorOpcode::Closed, "tunnel session closed"));
  }
  if (streams_.size() >= k_max_streams_per_session) {
    return tl::unexpected(make_error(ErrorOpcode::IoFailure, "tunnel stream limit reached"));
  }
  const std::uint32_t id = next_id();
  dojio::Ipv6Endpoint target = std::visit(
      [](const auto& ep) -> dojio::Ipv6Endpoint {
        using T = std::decay_t<decltype(ep)>;
        if constexpr (std::is_same_v<T, dojio::Ipv4Endpoint>) {
          return nat64_addr(ep);
        } else {
          return ep;
        }
      },
      endpoint);
  auto stream = dojio::SharedValue<TunnelStream>::make_with_allocator(
      resource_, this, id, tc_addr_for_key(local_key_, 0), target, remote_key_, resource_);
  streams_[id] = stream;
  TunnelFrame frame(resource_);
  frame.type = TunnelFrameType::OpenTcpForward;
  frame.id = id;
  frame.payload.assign(target.address.begin(), target.address.end());
  put_be16(frame.payload, target.port);
  send_frame(frame);
  return TcpStream{dojio::SharedValue<StreamState>(std::move(stream))};
}

Result<UdpFlow> TunnelSession::open_udp(std::uint16_t port) {
  if (closed_) {
    return tl::unexpected(make_error(ErrorOpcode::Closed, "tunnel session closed"));
  }
  if (flows_.size() >= k_max_flows_per_session) {
    return tl::unexpected(make_error(ErrorOpcode::IoFailure, "tunnel UDP flow limit reached"));
  }
  const std::uint32_t id = next_id();
  auto flow = dojio::SharedValue<TunnelUdpFlow>::make_with_allocator(
      resource_, this, id, tc_addr_for_key(local_key_, port), tc_addr_for_key(remote_key_, 0), remote_key_, resource_);
  flows_[id] = flow;
  TunnelFrame frame(resource_);
  frame.type = TunnelFrameType::OpenUdp;
  frame.id = id;
  put_be16(frame.payload, port);
  send_frame(frame);
  return UdpFlow{dojio::SharedValue<UdpFlowState>(std::move(flow))};
}

Result<UdpFlow> TunnelSession::open_udp_forward(IpEndpoint endpoint) {
  if (closed_) {
    return tl::unexpected(make_error(ErrorOpcode::Closed, "tunnel session closed"));
  }
  if (flows_.size() >= k_max_flows_per_session) {
    return tl::unexpected(make_error(ErrorOpcode::IoFailure, "tunnel UDP flow limit reached"));
  }
  const std::uint32_t id = next_id();
  dojio::Ipv6Endpoint target = std::visit(
      [](const auto& ep) -> dojio::Ipv6Endpoint {
        using T = std::decay_t<decltype(ep)>;
        if constexpr (std::is_same_v<T, dojio::Ipv4Endpoint>) {
          return nat64_addr(ep);
        } else {
          return ep;
        }
      },
      endpoint);
  auto flow = dojio::SharedValue<TunnelUdpFlow>::make_with_allocator(
      resource_, this, id, tc_addr_for_key(local_key_, 0), target, remote_key_, resource_);
  flows_[id] = flow;
  TunnelFrame frame(resource_);
  frame.type = TunnelFrameType::OpenUdpForward;
  frame.id = id;
  frame.payload.assign(target.address.begin(), target.address.end());
  put_be16(frame.payload, target.port);
  send_frame(frame);
  return UdpFlow{dojio::SharedValue<UdpFlowState>(std::move(flow))};
}

void TunnelSession::handle_payload(PmrVector<std::uint8_t> payload) {
  if (closed_) {
    return;
  }
  PmrVector<std::uint8_t> plaintext = std::move(payload);
  if (!psk_.is_zero()) {
    // Wire format: u64 session epoch, u64 counter in the clear, then the AEAD
    // ciphertext. Each session derives a subkey from the PSK and the full
    // 64-bit epoch; the nonce is the monotonic packet counter under that key, so
    // a recreated session cannot reuse a nonce, while a lost or reordered
    // datagram cannot desynchronise the two ends (an implicit counter would).
    if (plaintext.size() < 16U + k_aead_tag_size) {
      return;
    }
    const std::uint64_t epoch = read_be64(plaintext, 0);
    const std::uint64_t counter = read_be64(plaintext, 8);
    if (epoch == 0U) {
      return;
    }
    const bool same_epoch = recv_epoch_valid_ && epoch == recv_epoch_;
    if (!same_epoch && is_retired_epoch(epoch)) {
      return; // replay of a previously retired session epoch
    }
    // Replay protection only applies within the current epoch. A forged header
    // must not be able to reset the window: nothing is mutated before the AEAD
    // tag over the clear header verifies below.
    if (same_epoch) {
      if (counter <= recv_highest_counter_ && recv_highest_counter_ - counter >= 64U) {
        return; // older than the replay window
      }
      if (counter <= recv_highest_counter_ &&
          ((recv_counter_bitmap_ >> (recv_highest_counter_ - counter)) & 1U) != 0U) {
        return; // duplicate
      }
    }
    const std::array<std::uint8_t, 32> epoch_key =
        same_epoch ? recv_key_ : derive_session_key(psk_, remote_key_, local_key_, epoch);
    const auto nonce = make_nonce(counter);
    const auto header = std::span<const std::uint8_t>(plaintext).subspan(0, 16);
    // The 16-byte epoch||counter header is bound as associated data: flipping
    // any of its bits (including the epoch high bits) makes the tag fail.
    auto decrypted = crypto::chacha20poly1305_decrypt(
        epoch_key, nonce, std::span<const std::uint8_t>(plaintext).subspan(16), header, resource_);
    if (!decrypted) {
      return;
    }
    authenticated_ = true;
    if (!same_epoch) {
      // Authenticated new session epoch: the peer recreated its session and its
      // counter space restarted, so the old replay window is replaced and the
      // old epoch is retired against later cross-epoch replays.
      const bool replaced_epoch = recv_epoch_valid_;
      if (replaced_epoch) {
        retire_epoch(recv_epoch_);
      }
      recv_epoch_ = epoch;
      recv_key_ = epoch_key;
      recv_epoch_valid_ = true;
      recv_highest_counter_ = counter;
      recv_counter_bitmap_ = 1U;
      if (replaced_epoch) {
        // The peer recreated its session: every stream/flow of the old epoch is
        // gone, and stream ids restart in the new epoch.
        for (auto& [id, stream] : streams_) {
          (void)id;
          stream->on_reset();
        }
        streams_.clear();
        for (auto& [id, flow] : flows_) {
          (void)id;
          flow->on_reset();
        }
        flows_.clear();
      }
    } else if (counter > recv_highest_counter_) {
      const auto shift = counter - recv_highest_counter_;
      recv_counter_bitmap_ = shift >= 64U ? 0U : (recv_counter_bitmap_ << shift);
      recv_counter_bitmap_ |= 1U;
      recv_highest_counter_ = counter;
    } else {
      recv_counter_bitmap_ |= std::uint64_t{1} << (recv_highest_counter_ - counter);
    }
    plaintext = std::move(*decrypted);
  }
  const auto frame = decode_tunnel_frame(plaintext, resource_);
  if (!frame) {
    return;
  }
  switch (frame->type) {
  case TunnelFrameType::OpenTcp: {
    if (frame->payload.size() < 2U) {
      return;
    }
    if ((frame->id & 0x80000000U) == id_direction_bit_ || streams_.find(frame->id) != streams_.end() ||
        streams_.size() >= k_max_streams_per_session) {
      send_reset(frame->id);
      return;
    }
    const std::uint16_t port = read_be16(frame->payload, 0);
    const auto listener = tcp_listeners_.find(port);
    if (listener == tcp_listeners_.end() || listener->second->closed()) {
      log(LogLevel::Warn, "tunnel: no TCP listener on remote port {}: resetting stream id={}", port, frame->id);
      send_reset(frame->id);
      return;
    }
    auto stream = dojio::SharedValue<TunnelStream>::make_with_allocator(
        resource_, this, frame->id, tc_addr_for_key(local_key_, port), tc_addr_for_key(remote_key_, 0), remote_key_,
        resource_);
    streams_[frame->id] = stream;
    log(LogLevel::Debug, "tunnel: incoming TCP stream id={} for port {}", frame->id, port);
    auto stream_handle = stream;
    if (!listener->second->deliver_tcp(TcpStream{dojio::SharedValue<StreamState>(std::move(stream_handle))})) {
      streams_.erase(frame->id);
      stream->detach_session();
      send_reset(frame->id);
    }
    return;
  }
  case TunnelFrameType::OpenTcpForward: {
    if ((frame->id & 0x80000000U) == id_direction_bit_ || streams_.find(frame->id) != streams_.end()) {
      send_reset(frame->id);
      return;
    }
    // No forwarding hook exists in the direct-style interface: a forward request
    // is refused so the peer fails its dial instead of waiting for data.
    log(LogLevel::Warn, "tunnel: unsupported TCP forward request id={}, resetting", frame->id);
    send_reset(frame->id);
    return;
  }
  case TunnelFrameType::OpenUdp: {
    if (frame->payload.size() < 2U) {
      return;
    }
    if ((frame->id & 0x80000000U) == id_direction_bit_ || flows_.find(frame->id) != flows_.end() ||
        flows_.size() >= k_max_flows_per_session) {
      send_close_udp(frame->id);
      return;
    }
    const std::uint16_t port = read_be16(frame->payload, 0);
    const auto listener = udp_listeners_.find(port);
    if (listener == udp_listeners_.end() || listener->second->closed()) {
      log(LogLevel::Warn, "tunnel: no UDP listener on remote port {}: closing UDP flow id={}", port, frame->id);
      send_close_udp(frame->id);
      return;
    }
    auto flow = dojio::SharedValue<TunnelUdpFlow>::make_with_allocator(
        resource_, this, frame->id, tc_addr_for_key(local_key_, port), tc_addr_for_key(remote_key_, 0), remote_key_,
        resource_);
    flows_[frame->id] = flow;
    auto flow_handle = flow;
    if (!listener->second->deliver_udp(UdpFlow{dojio::SharedValue<UdpFlowState>(std::move(flow_handle))})) {
      flows_.erase(frame->id);
      flow->detach_session();
      send_close_udp(frame->id);
    }
    return;
  }
  case TunnelFrameType::OpenUdpForward: {
    log(LogLevel::Warn, "tunnel: unsupported UDP forward request id={}, closing", frame->id);
    send_close_udp(frame->id);
    return;
  }
  case TunnelFrameType::Data:
  case TunnelFrameType::Fin:
    // Legacy frames from older peers are never emitted by this implementation.
    return;
  case TunnelFrameType::DataSeq: {
    if (frame->payload.size() < 8U) {
      return;
    }
    const auto it = streams_.find(frame->id);
    if (it != streams_.end()) {
      auto stream = it->second;
      stream->on_data_seq(read_be64(frame->payload, 0), std::span<const std::uint8_t>(frame->payload).subspan(8));
    }
    return;
  }
  case TunnelFrameType::Ack: {
    if (frame->payload.size() < 12U) {
      return;
    }
    const auto it = streams_.find(frame->id);
    if (it != streams_.end()) {
      auto stream = it->second;
      stream->on_ack(read_be64(frame->payload, 0), read_be32(frame->payload, 8));
    }
    return;
  }
  case TunnelFrameType::FinSeq: {
    if (frame->payload.size() < 8U) {
      return;
    }
    const auto it = streams_.find(frame->id);
    if (it != streams_.end()) {
      auto stream = it->second;
      stream->on_fin_seq(read_be64(frame->payload, 0));
    }
    return;
  }
  case TunnelFrameType::Reset: {
    const auto it = streams_.find(frame->id);
    if (it != streams_.end()) {
      auto stream = it->second;
      streams_.erase(it);
      stream->detach_session();
    }
    return;
  }
  case TunnelFrameType::Datagram: {
    const auto it = flows_.find(frame->id);
    if (it != flows_.end()) {
      auto flow = it->second;
      flow->on_datagram(frame->payload);
    }
    return;
  }
  case TunnelFrameType::CloseUdp: {
    const auto it = flows_.find(frame->id);
    if (it != flows_.end()) {
      auto flow = it->second;
      flows_.erase(it);
      flow->detach_session();
    }
    return;
  }
  }
}

void TunnelSession::send_frame(const TunnelFrame& frame) {
  if (closed_) {
    return;
  }
  send_wire(encode_tunnel_frame(frame, resource_));
}

void TunnelSession::send_wire(PmrVector<std::uint8_t> bytes) {
  if (closed_) {
    return;
  }
  if (!psk_.is_zero()) {
    if (send_counter_ == std::numeric_limits<std::uint64_t>::max()) {
      // Never wrap an AEAD nonce under the same session key.
      close();
      return;
    }
    const std::uint64_t epoch = send_epoch_;
    const std::uint64_t counter = send_counter_;
    send_counter_ += 1U;
    const auto nonce = make_nonce(counter);
    // The clear epoch||counter header is authenticated as associated data.
    std::array<std::uint8_t, 16> header{};
    for (std::size_t i = 0; i < 8U; i += 1U) {
      const auto shift = static_cast<std::uint32_t>(8U * (7U - i));
      header[i] = static_cast<std::uint8_t>((epoch >> shift) & 0xFFU);
      header[8U + i] = static_cast<std::uint8_t>((counter >> shift) & 0xFFU);
    }
    auto encrypted = crypto::chacha20poly1305_encrypt(send_key_, nonce, bytes, header, resource_);
    // Prepend the session epoch and counter in the clear.
    PmrVector<std::uint8_t> framed(resource_);
    framed.reserve(header.size() + encrypted.size());
    framed.insert(framed.end(), header.begin(), header.end());
    framed.insert(framed.end(), encrypted.begin(), encrypted.end());
    bytes = std::move(framed);
  }
  // The path-selection rule lives in the transport: magicsock sends direct over
  // UDP when the hole-punched path is active and falls back to DERP otherwise.
  // A failed send is not fatal: the reliable stream layer retransmits, and the
  // transport reports reachability through PathStats.
  if (auto sent = transport_->send_packet(std::move(bytes)); !sent) {
    log(LogLevel::Debug, "tunnel: packet send failed: {}", sent.error().message);
  }
}

void TunnelSession::send_data_seq(std::uint32_t id, std::uint64_t seq, std::span<const std::uint8_t> bytes) {
  // The payload is copied into the frame before send_frame() can park the fiber
  // in the transport, so a caller may pass a span over storage that the peer's
  // ACK frees while the send is parked.
  TunnelFrame frame(resource_);
  frame.type = TunnelFrameType::DataSeq;
  frame.id = id;
  frame.payload.reserve(8U + bytes.size());
  put_be64(frame.payload, seq);
  frame.payload.insert(frame.payload.end(), bytes.begin(), bytes.end());
  send_frame(frame);
}

void TunnelSession::send_ack(std::uint32_t id, std::uint64_t next_seq, std::uint32_t window) {
  TunnelFrame frame(resource_);
  frame.type = TunnelFrameType::Ack;
  frame.id = id;
  put_be64(frame.payload, next_seq);
  put_be32(frame.payload, window);
  send_frame(frame);
}

void TunnelSession::send_fin_seq(std::uint32_t id, std::uint64_t final_seq) {
  TunnelFrame frame(resource_);
  frame.type = TunnelFrameType::FinSeq;
  frame.id = id;
  put_be64(frame.payload, final_seq);
  send_frame(frame);
}

void TunnelSession::send_reset(std::uint32_t id) {
  TunnelFrame frame(resource_);
  frame.type = TunnelFrameType::Reset;
  frame.id = id;
  send_frame(frame);
}

void TunnelSession::send_datagram(std::uint32_t id, std::span<const std::uint8_t> bytes) {
  send_wire(encode_tunnel_frame(TunnelFrameType::Datagram, id, bytes, resource_));
}

void TunnelSession::send_close_udp(std::uint32_t id) {
  TunnelFrame frame(resource_);
  frame.type = TunnelFrameType::CloseUdp;
  frame.id = id;
  send_frame(frame);
}

void TunnelSession::close() {
  if (closed_) {
    return;
  }
  closed_ = true;
  // on_reset parks no fiber and sends no frame, so the maps can be walked while
  // the parked readers/writers are woken and then cleared below.
  for (auto& entry : streams_) {
    entry.second->detach_session();
  }
  streams_.clear();
  for (auto& entry : flows_) {
    entry.second->detach_session();
  }
  flows_.clear();
  transport_->close();
}

void TunnelSession::tick() {
  if (closed_) {
    return;
  }
  const auto now = std::chrono::steady_clock::now();
  // on_tick may send (and therefore park in the transport) and may detach a
  // failed stream from streams_, so iterate over a snapshot of the ids and look
  // each stream up again instead of holding iterators across the call.
  PmrVector<std::uint32_t> ids(resource_);
  ids.reserve(streams_.size());
  for (const auto& entry : streams_) {
    ids.push_back(entry.first);
  }
  for (const auto id : ids) {
    const auto it = streams_.find(id);
    if (it == streams_.end()) {
      continue;
    }
    auto stream = it->second;
    stream->on_tick(now);
    if (closed_) {
      return;
    }
  }
}

std::uint64_t TunnelSession::active_streams() const noexcept { return static_cast<std::uint64_t>(streams_.size()); }

std::uint64_t TunnelSession::active_flows() const noexcept { return static_cast<std::uint64_t>(flows_.size()); }

// ---------------------------------------------------------------------------
// TunnelStream
// ---------------------------------------------------------------------------

TunnelStream::TunnelStream(TunnelSession* session, std::uint32_t id, dojio::Ipv6Endpoint local,
                           dojio::Ipv6Endpoint remote, NodePublic peer, std::pmr::memory_resource* resource)
    : resource_(resource), session_(session), id_(id), local_(local), remote_(remote), peer_(peer),
      read_queue_(resource), send_segments_(resource), recv_out_of_order_(resource) {}

Result<std::uint64_t> TunnelStream::read(std::span<std::byte> buffer) {
  for (;;) {
    if (closed_) {
      return tl::unexpected(make_error(error_opcode_, stream_error_message(error_opcode_, error_message_)));
    }
    if (!read_queue_.empty()) {
      auto& front = read_queue_.front();
      const std::size_t count = std::min(buffer.size(), front.size());
      if (count > 0U) {
        std::memcpy(buffer.data(), front.data(), count);
      }
      if (count == front.size()) {
        read_queue_.pop_front();
      } else {
        front.erase(front.begin(), front.begin() + static_cast<std::ptrdiff_t>(count));
      }
      recv_buffered_ -= count;
      // Consuming data reopens the receive window: tell the peer (TCP window
      // update) so a sender throttled on flow control resumes.
      transmit_ack();
      return static_cast<std::uint64_t>(count);
    }
    if (eof_) {
      return std::uint64_t{0};
    }
    if (auto waited = wait_until(read_event_, [this] { return closed_ || eof_ || !read_queue_.empty(); }); !waited) {
      return tl::unexpected(waited.error());
    }
  }
}

Result<void> TunnelStream::write(std::span<const std::byte> bytes) {
  if (closed_) {
    return tl::unexpected(make_error(error_opcode_, stream_error_message(error_opcode_, error_message_)));
  }
  if (!bytes.empty()) {
    enqueue(as_u8(bytes));
  }
  // Backpressure: the reliable transport buffers unacknowledged data, so a
  // producer parks while the send queue is above the low water mark. This is
  // what TCP's send buffer does upstream; without it a file server would hand
  // its whole file to the transport in one burst.
  while (!closed_ && buffered_bytes() > k_stream_send_low_water) {
    if (auto waited =
            wait_until(write_event_, [this] { return closed_ || buffered_bytes() <= k_stream_send_low_water; });
        !waited) {
      return tl::unexpected(waited.error());
    }
  }
  if (closed_) {
    return tl::unexpected(make_error(error_opcode_, stream_error_message(error_opcode_, error_message_)));
  }
  return {};
}

Result<void> TunnelStream::close_write() {
  if (closed_ || fin_queued_) {
    return {};
  }
  TunnelSession* session = session_;
  if (session == nullptr) {
    return {};
  }
  fin_queued_ = true;
  fin_seq_ = send_next_seq_;
  // The FIN consumes one sequence number and is retransmitted by on_tick until
  // acked, exactly like the final segment of a TCP stream. Its state is set
  // before the send, which can park the fiber.
  fin_in_flight_ = true;
  fin_sent_at_ = std::chrono::steady_clock::now();
  session->send_fin_seq(id_, fin_seq_);
  return {};
}

void TunnelStream::close() {
  TunnelSession* session = session_;
  session_ = nullptr;
  if (!closed_) {
    closed_ = true;
    send_segments_.clear();
    if (session != nullptr) {
      session->send_reset(id_);
    }
    fail_waiters(ErrorOpcode::Closed, "stream closed");
  }
  if (session != nullptr) {
    session->streams_.erase(id_);
  }
}

void TunnelStream::on_data_seq(std::uint64_t seq, std::span<const std::uint8_t> bytes) {
  if (closed_ || eof_ || bytes.empty()) {
    return;
  }
  const std::uint64_t length = static_cast<std::uint64_t>(bytes.size());
  if (seq > std::numeric_limits<std::uint64_t>::max() - length) {
    return;
  }
  if (recv_buffered_ > k_stream_recv_window || length > k_stream_recv_window - recv_buffered_) {
    return; // peer ignored the advertised receive window
  }
  if (seq + length <= recv_next_seq_) {
    return; // duplicate / fully old segment
  }
  bool out_of_order = false;
  bool filled_gap = false;
  if (seq <= recv_next_seq_) {
    // Handle exact match or partially overlapping in-order segment cleanly.
    const std::size_t trim = static_cast<std::size_t>(recv_next_seq_ - seq);
    const auto fresh = bytes.subspan(trim);
    if (!fresh.empty()) {
      const std::uint64_t expected_after = recv_next_seq_ + fresh.size();
      read_queue_.push_back(PmrVector<std::uint8_t>(fresh.begin(), fresh.end(), resource_));
      recv_buffered_ += fresh.size();
      recv_next_seq_ += fresh.size();
      deliver_in_order();
      filled_gap = recv_next_seq_ > expected_after;
    }
  } else if (seq + length <= recv_next_seq_ + k_stream_recv_window &&
             recv_out_of_order_.size() < k_max_out_of_order_segments &&
             recv_out_of_order_.find(seq) == recv_out_of_order_.end()) {
    // Out of order but inside the receive window: buffer it for reassembly.
    recv_buffered_ += bytes.size();
    recv_out_of_order_.emplace(seq, PmrVector<std::uint8_t>(bytes.begin(), bytes.end(), resource_));
    out_of_order = true;
  }
  // Duplicates (seq < recv_next_seq_) are dropped. ACK in batches (RFC 5681
  // delayed ACK: every 2 segments), and immediately on a gap, when filling a
  // gap, or when the receive window is half consumed.
  recv_since_ack_ += 1U;
  if (out_of_order || filled_gap || recv_since_ack_ >= 2U || receive_window() < k_stream_recv_window / 2U) {
    recv_since_ack_ = 0;
    transmit_ack();
  }
}

void TunnelStream::on_ack(std::uint64_t next_seq, std::uint32_t window) {
  if (closed_) {
    return;
  }
  const std::size_t previous_window = peer_window_;
  peer_window_ = window;
  const std::uint64_t max_sent = send_next_seq_ + (fin_queued_ ? 1U : 0U);
  const std::uint64_t ack = std::min(next_seq, max_sent);
  const std::uint64_t previous_acked = send_acked_seq_;
  std::size_t acked_bytes = 0;
  while (!send_segments_.empty()) {
    const auto& front = send_segments_.front();
    if (front.seq + front.bytes.size() > ack) {
      break;
    }
    acked_bytes += front.bytes.size();
    send_segments_.pop_front();
  }
  if (ack > send_acked_seq_) {
    send_acked_seq_ = ack;
  }
  if (fin_in_flight_ && ack > fin_seq_) {
    fin_in_flight_ = false;
    fin_acked_ = true;
  }
  bool exhausted = false;
  if (acked_bytes > 0U || ack > previous_acked) {
    duplicate_acks_ = 0;
    if (acked_bytes > 0U) {
      if (cwnd_ < ssthresh_) {
        cwnd_ = std::min(cwnd_ + acked_bytes, k_stream_max_cwnd);
      } else {
        const auto growth = (k_stream_mss * acked_bytes) / std::max<std::size_t>(cwnd_, 1U);
        cwnd_ = std::min(cwnd_ + std::max<std::size_t>(growth, 1U), k_stream_max_cwnd);
      }
      rto_ = std::max(std::chrono::nanoseconds{k_stream_initial_rto}, rto_ / 2);
      if (fast_recovery_seq_.has_value()) {
        if (send_acked_seq_ >= *fast_recovery_seq_) {
          fast_recovery_seq_.reset();
          cwnd_ = std::min(cwnd_, ssthresh_);
        } else {
          // NewReno partial ACK: another segment in the same flight was lost.
          // Retransmit the new hole immediately without halving cwnd again.
          for (auto& segment : send_segments_) {
            if (!segment.in_flight || segment.seq < send_acked_seq_) {
              continue;
            }
            segment.retransmits += 1U;
            if (segment.retransmits > k_stream_max_retransmits) {
              exhausted = true;
            } else {
              segment.in_flight = false;
            }
            break;
          }
        }
      }
      if (send_segments_.empty() && fin_in_flight_ && !fin_acked_) {
        fin_sent_at_ = std::chrono::steady_clock::now();
      }
    }
  } else if (!send_segments_.empty() && ack == send_acked_seq_ && peer_window_ <= previous_window) {
    // Only count true duplicate ACKs: pure window-opening updates (from the
    // peer draining its receive buffer) or ACKs with nothing in flight must not
    // trigger fast retransmit, whereas out-of-order arrivals shrink or keep the
    // advertised window unchanged and must trigger fast retransmit.
    if (fast_recovery_seq_.has_value() && send_acked_seq_ < *fast_recovery_seq_) {
      // RFC 5681 fast recovery: each additional duplicate ACK means another
      // segment has left the network, so inflate cwnd by one MSS.
      cwnd_ = std::min(cwnd_ + k_stream_mss, k_stream_max_cwnd);
    } else {
      duplicate_acks_ += 1U;
      if (duplicate_acks_ == 3U) {
        duplicate_acks_ = 0;
        std::uint64_t highest_in_flight = send_acked_seq_;
        for (const auto& segment : send_segments_) {
          if (segment.in_flight) {
            highest_in_flight = std::max(highest_in_flight, segment.seq + segment.bytes.size());
          }
        }
        fast_recovery_seq_ = highest_in_flight;
        ssthresh_ = std::max(cwnd_ / 2U, 4U * k_stream_mss);
        cwnd_ = std::min(ssthresh_ + 3U * k_stream_mss, k_stream_max_cwnd);
        for (auto& segment : send_segments_) {
          if (!segment.in_flight || segment.seq < send_acked_seq_) {
            continue;
          }
          segment.retransmits += 1U;
          if (segment.retransmits > k_stream_max_retransmits) {
            exhausted = true;
          } else {
            segment.in_flight = false;
          }
          break; // the cumulative-ACK hole is the first unacked segment
        }
      }
    }
  }
  if (exhausted) {
    log(LogLevel::Warn, "tunnel: stream id={} unacked after {} retransmits, resetting", id_, k_stream_max_retransmits);
    TunnelSession* session = session_;
    session_ = nullptr;
    if (session != nullptr) {
      session->send_reset(id_);
      session->streams_.erase(id_);
    }
    closed_ = true;
    eof_ = true;
    send_segments_.clear();
    fail_waiters(ErrorOpcode::Timeout, "stream timed out: peer stopped acknowledging");
    return;
  }
  if (buffered_bytes() <= k_stream_send_low_water) {
    write_event_.notify();
  }
  pump();
}

void TunnelStream::on_fin_seq(std::uint64_t final_seq) {
  if (closed_) {
    return;
  }
  if (final_seq <= recv_next_seq_) {
    if (final_seq == recv_next_seq_) {
      recv_next_seq_ += 1U;
    }
    eof_ = true;
    peer_fin_seq_.reset();
  } else {
    peer_fin_seq_ = final_seq;
  }
  deliver_in_order();
  recv_since_ack_ = 0;
  transmit_ack();
}

void TunnelStream::on_reset() {
  if (closed_) {
    return;
  }
  closed_ = true;
  eof_ = true;
  send_segments_.clear();
  fail_waiters(ErrorOpcode::ConnectionReset, "stream reset by peer");
}

void TunnelStream::detach_session() {
  session_ = nullptr;
  on_reset();
}

void TunnelStream::on_tick(std::chrono::steady_clock::time_point now) {
  if (closed_) {
    return;
  }
  TunnelSession* session = session_;
  if (session == nullptr) {
    return;
  }
  // Only segments whose per-segment deadline expired are resent: retransmitting
  // everything on one stream-wide timer would resend segments that were just
  // sent and stall bulk transfers.
  const auto expired = rto_;
  std::size_t retransmitted = 0;
  bool exhausted = false;
  for (auto& segment : send_segments_) {
    if (!segment.in_flight || now - segment.sent_at < expired) {
      continue;
    }
    segment.retransmits += 1U;
    if (segment.retransmits > k_stream_max_retransmits) {
      exhausted = true;
      break;
    }
    segment.in_flight = false;
    retransmitted += 1U;
  }
  bool fin_exhausted = false;
  bool fin_retransmit = false;
  if (!exhausted && send_segments_.empty() && !fin_acked_ && fin_in_flight_ && now - fin_sent_at_ >= expired) {
    fin_in_flight_ = false;
    fin_retransmits_ += 1U;
    fin_retransmit = fin_retransmits_ <= k_stream_max_retransmits;
    fin_exhausted = !fin_retransmit;
  }
  if (exhausted || fin_exhausted) {
    log(LogLevel::Warn, "tunnel: stream id={} unacked after {} retransmits, resetting", id_, k_stream_max_retransmits);
    session_ = nullptr;
    session->send_reset(id_);
    session->streams_.erase(id_);
    closed_ = true;
    eof_ = true;
    send_segments_.clear();
    fail_waiters(ErrorOpcode::Timeout, "stream timed out: peer stopped acknowledging");
    return;
  }
  if (fin_retransmit) {
    fin_in_flight_ = true;
    fin_sent_at_ = now;
    session->send_fin_seq(id_, fin_seq_);
  }
  if (retransmitted > 0U || fin_retransmit) {
    if (retransmitted > 0U) {
      fast_recovery_seq_.reset();
    }
    // Exponential backoff only on a real retransmission, like TCP's timeout
    // backoff; a spurious expiry must not inflate the RTO.
    rto_ = std::min(std::chrono::nanoseconds{k_stream_max_rto}, rto_ * 2);
    log(LogLevel::Debug, "tunnel: stream id={} retransmitting {} segment(s), rto {} ms (acked seq {}, peer window {})",
        id_, retransmitted, std::chrono::duration_cast<std::chrono::milliseconds>(rto_).count(), send_acked_seq_,
        peer_window_);
  }
  pump();
}

void TunnelStream::enqueue(std::span<const std::uint8_t> bytes) {
  std::size_t offset = 0;
  while (offset < bytes.size()) {
    const std::size_t count = std::min(k_stream_mss, bytes.size() - offset);
    SendSegment segment(send_next_seq_, count, resource_);
    // Copy: the caller's span is only valid for the duration of write().
    std::memcpy(segment.bytes.data(), bytes.data() + offset, count);
    send_next_seq_ += count;
    send_segments_.push_back(std::move(segment));
    offset += count;
  }
  pump();
}

void TunnelStream::pump() {
  if (closed_ || pumping_) {
    // A nested call (the send below parks the fiber, so another fiber can ack in
    // between) is picked up by the running loop, which rescans the queue.
    return;
  }
  pumping_ = true;
  for (;;) {
    TunnelSession* session = session_;
    if (closed_ || session == nullptr) {
      break;
    }
    const std::uint64_t window = std::min(cwnd_, peer_window_);
    SendSegment* next = nullptr;
    for (auto& segment : send_segments_) {
      if (segment.in_flight) {
        continue;
      }
      if (segment.seq + segment.bytes.size() - send_acked_seq_ > window) {
        break; // ordered by sequence: nothing further fits either
      }
      next = &segment;
      break;
    }
    if (next == nullptr) {
      break;
    }
    // Mark the segment in flight before sending: send_data_seq() may park in the
    // transport, and an ACK processed meanwhile must see a consistent state.
    next->in_flight = true;
    next->sent_at = std::chrono::steady_clock::now();
    // The span is read only while send_data_seq() copies it into the frame,
    // before the send parks; afterwards the segment may have been acked and
    // erased, so `next` must not be touched again.
    const std::uint64_t seq = next->seq;
    session->send_data_seq(id_, seq, std::span<const std::uint8_t>(next->bytes));
  }
  pumping_ = false;
}

void TunnelStream::transmit_ack() {
  TunnelSession* session = session_;
  if (session == nullptr || closed_) {
    return;
  }
  session->send_ack(id_, recv_next_seq_, receive_window());
}

void TunnelStream::deliver_in_order() {
  for (;;) {
    if (peer_fin_seq_.has_value() && recv_next_seq_ == *peer_fin_seq_) {
      recv_next_seq_ += 1U; // the FIN consumes one sequence number
      eof_ = true;
      peer_fin_seq_.reset();
      continue;
    }
    if (recv_out_of_order_.empty()) {
      break;
    }
    const auto it = recv_out_of_order_.begin();
    if (it->first > recv_next_seq_) {
      break;
    }
    auto chunk = std::move(it->second);
    const std::uint64_t seg_seq = it->first;
    recv_out_of_order_.erase(it);
    const std::size_t overlap = static_cast<std::size_t>(recv_next_seq_ - seg_seq);
    if (overlap >= chunk.size()) {
      // Fully superseded by already-delivered bytes: reclaim its window credit.
      recv_buffered_ = recv_buffered_ >= chunk.size() ? recv_buffered_ - chunk.size() : 0U;
      continue;
    }
    if (overlap > 0U) {
      chunk.erase(chunk.begin(), chunk.begin() + static_cast<std::ptrdiff_t>(overlap));
      recv_buffered_ = recv_buffered_ >= overlap ? recv_buffered_ - overlap : 0U;
    }
    recv_next_seq_ += chunk.size();
    read_queue_.push_back(std::move(chunk));
  }
  read_event_.notify();
}

void TunnelStream::fail_waiters(ErrorOpcode opcode, std::string_view message) {
  error_opcode_ = opcode;
  error_message_ = std::string(message);
  read_event_.notify();
  write_event_.notify();
}

std::uint64_t TunnelStream::buffered_bytes() const noexcept {
  return send_acked_seq_ >= send_next_seq_ ? 0U : (send_next_seq_ - send_acked_seq_);
}

std::uint32_t TunnelStream::receive_window() const noexcept {
  if (recv_buffered_ >= k_stream_recv_window) {
    return 0U;
  }
  return static_cast<std::uint32_t>(k_stream_recv_window - recv_buffered_);
}

// ---------------------------------------------------------------------------
// TunnelUdpFlow
// ---------------------------------------------------------------------------

TunnelUdpFlow::TunnelUdpFlow(TunnelSession* session, std::uint32_t id, dojio::Ipv6Endpoint local,
                             dojio::Ipv6Endpoint remote, NodePublic peer, std::pmr::memory_resource* resource)
    : resource_(resource), session_(session), id_(id), local_(local), remote_(remote), peer_(peer),
      datagrams_(resource) {}

Result<std::uint64_t> TunnelUdpFlow::receive(std::span<std::byte> buffer) {
  for (;;) {
    if (closed_) {
      return tl::unexpected(make_error(ErrorOpcode::Closed, "udp flow closed"));
    }
    if (!datagrams_.empty()) {
      // Datagram semantics: one datagram per receive, truncated to the buffer.
      auto& front = datagrams_.front();
      const std::size_t count = std::min(buffer.size(), front.size());
      if (count > 0U) {
        std::memcpy(buffer.data(), front.data(), count);
      }
      datagrams_.pop_front();
      return static_cast<std::uint64_t>(count);
    }
    if (auto waited = wait_until(event_, [this] { return closed_ || !datagrams_.empty(); }); !waited) {
      return tl::unexpected(waited.error());
    }
  }
}

Result<void> TunnelUdpFlow::send(std::span<const std::byte> bytes) {
  if (closed_) {
    return tl::unexpected(make_error(ErrorOpcode::Closed, "udp flow closed"));
  }
  if (bytes.size() > k_max_tunnel_datagram) {
    // Never emit a datagram that would exceed the direct-path MTU.
    return tl::unexpected(
        make_error(ErrorOpcode::InvalidArgument, fmt::format("datagram size {} exceeds the tunnel MTU", bytes.size())));
  }
  TunnelSession* session = session_;
  if (session == nullptr) {
    return tl::unexpected(make_error(ErrorOpcode::Closed, "session closed"));
  }
  session->send_datagram(id_, as_u8(bytes));
  return {};
}

void TunnelUdpFlow::close() {
  TunnelSession* session = session_;
  session_ = nullptr;
  if (!closed_) {
    closed_ = true;
    if (session != nullptr) {
      session->send_close_udp(id_);
    }
    event_.notify();
  }
  if (session != nullptr) {
    session->flows_.erase(id_);
  }
}

void TunnelUdpFlow::on_datagram(std::span<const std::uint8_t> bytes) {
  if (closed_ || datagrams_.size() >= k_max_udp_flow_queue) {
    return;
  }
  datagrams_.push_back(PmrVector<std::uint8_t>(bytes.begin(), bytes.end(), resource_));
  event_.notify();
}

void TunnelUdpFlow::on_reset() {
  if (closed_) {
    return;
  }
  closed_ = true;
  event_.notify();
}

void TunnelUdpFlow::detach_session() {
  session_ = nullptr;
  on_reset();
}

} // namespace tailpeer::detail
