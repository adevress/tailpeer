#include <tailpeer/wireguard.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>

#include "blake2s.hpp"
#include "crypto.hpp"
#include "endian.hpp"

namespace tailpeer {
namespace {

constexpr std::string_view k_construction = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
constexpr std::string_view k_identifier = "WireGuard v1 zx2c4 Jason@zx2c4.com";
constexpr std::string_view k_mac1_label = "mac1----";

using Hash = std::array<std::uint8_t, 32>;
using ChainKey = std::array<std::uint8_t, 32>;
using SymmetricKey = std::array<std::uint8_t, 32>;

using detail::put_le32;
using detail::put_le64;
using detail::read_le32;
using detail::read_le64;

Hash hash_bytes(std::span<const std::uint8_t> data) {
  const auto digest = crypto::blake2s_digest(data);
  return Hash{digest};
}

Hash hash_concat(std::span<const std::uint8_t> first, std::span<const std::uint8_t> second) {
  // Stream both spans through one BLAKE2s state instead of allocating a
  // concatenation buffer.
  crypto::detail::Blake2sState state;
  state.update(first);
  state.update(second);
  return Hash{state.final()};
}

std::pair<ChainKey, SymmetricKey> kdf2(ChainKey chain_key, std::span<const std::uint8_t> input,
                                       std::pmr::memory_resource* resource = default_resource()) {
  const auto out = crypto::hkdf_blake2s(chain_key, input, 64, resource);
  ChainKey next{};
  SymmetricKey key{};
  std::copy(out.begin(), out.begin() + 32, next.begin());
  std::copy(out.begin() + 32, out.end(), key.begin());
  return {next, key};
}

struct Kdf3Result {
  ChainKey chain_key{};
  Hash tau{};
  SymmetricKey key{};
};

Kdf3Result kdf3(ChainKey chain_key, std::span<const std::uint8_t> input,
                std::pmr::memory_resource* resource = default_resource()) {
  const auto out = crypto::hkdf_blake2s(chain_key, input, 96, resource);
  Kdf3Result result;
  std::copy(out.begin(), out.begin() + 32, result.chain_key.begin());
  std::copy(out.begin() + 32, out.begin() + 64, result.tau.begin());
  std::copy(out.begin() + 64, out.end(), result.key.begin());
  return result;
}

std::array<std::uint8_t, 12> make_nonce(std::uint64_t counter) {
  std::array<std::uint8_t, 12> nonce{};
  for (std::uint32_t i = 0; i < 8U; i += 1U) {
    nonce[4U + i] = static_cast<std::uint8_t>((counter >> (8U * i)) & 0xffU);
  }
  return nonce;
}

std::array<std::uint8_t, 16> mac1_for(const NodePublic& peer_static, std::span<const std::uint8_t> prefix) {
  const auto key = hash_concat(
      std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(k_mac1_label.data()), k_mac1_label.size()),
      peer_static.raw());
  const auto mac = crypto::blake2s_keyed_digest(key, prefix);
  std::array<std::uint8_t, 16> result{};
  std::copy(mac.begin(), mac.begin() + 16, result.begin());
  return result;
}

std::array<std::uint8_t, 12> make_timestamp() {
  static std::atomic<std::uint64_t> last_ns{0U};
  const auto now = std::chrono::system_clock::now().time_since_epoch();
  const auto raw_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(now).count();
  const std::uint64_t now_ns = raw_ns > 0 ? static_cast<std::uint64_t>(raw_ns) : 1ULL;
  std::uint64_t prev = last_ns.load(std::memory_order_relaxed);
  std::uint64_t monotonic_ns = 0ULL;
  for (;;) {
    monotonic_ns = now_ns > prev ? now_ns : (prev + 1ULL);
    if (last_ns.compare_exchange_weak(prev, monotonic_ns, std::memory_order_relaxed)) {
      break;
    }
  }
  const std::uint64_t seconds = monotonic_ns / 1000000000ULL;
  const std::uint32_t nanos = static_cast<std::uint32_t>(monotonic_ns % 1000000000ULL);
  const std::uint64_t tai = seconds + 4611686018427387914ULL;
  std::array<std::uint8_t, 12> timestamp{};
  for (std::uint32_t i = 0; i < 8U; i += 1U) {
    timestamp[i] = static_cast<std::uint8_t>((tai >> (8U * (7U - i))) & 0xffU);
  }
  for (std::uint32_t i = 0; i < 4U; i += 1U) {
    timestamp[8U + i] = static_cast<std::uint8_t>((nanos >> (8U * (3U - i))) & 0xffU);
  }
  return timestamp;
}

TailpeerError wg_error(std::string_view message) {
  return make_error(ErrorOpcode::WireGuardHandshake, std::string(message));
}

} // namespace

WireGuardHandshake::~WireGuardHandshake() {
  crypto::zeroize(chain_key_);
  crypto::zeroize(ephemeral_private_);
}

std::array<std::uint8_t, 16> wireguard_mac1(const NodePublic& peer_static,
                                            std::span<const std::uint8_t> message_prefix) {
  return mac1_for(peer_static, message_prefix);
}

Result<WireGuardHandshake> WireGuardHandshake::create_initiator(const NodePrivate& local_private,
                                                                const NodePublic& peer_public,
                                                                const PresharedKey& preshared_key,
                                                                std::uint32_t local_index) {
  WireGuardHandshake handshake;
  handshake.role_ = Role::Initiator;
  handshake.local_private_ = local_private;
  handshake.local_public_ = local_private.public_key();
  handshake.peer_public_ = peer_public;
  handshake.peer_static_ = peer_public;
  handshake.preshared_key_ = preshared_key;
  handshake.local_index_ = local_index;
  handshake.chain_key_ = hash_bytes(std::span<const std::uint8_t>(
      reinterpret_cast<const std::uint8_t*>(k_construction.data()), k_construction.size()));
  handshake.hash_ = hash_concat(
      handshake.chain_key_,
      std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(k_identifier.data()), k_identifier.size()));
  return handshake;
}

Result<WireGuardHandshake> WireGuardHandshake::create_responder(const NodePrivate& local_private,
                                                                const NodePublic& peer_public,
                                                                const PresharedKey& preshared_key,
                                                                std::uint32_t local_index) {
  WireGuardHandshake handshake;
  handshake.role_ = Role::Responder;
  handshake.local_private_ = local_private;
  handshake.local_public_ = local_private.public_key();
  handshake.peer_public_ = peer_public;
  handshake.peer_static_ = peer_public;
  handshake.preshared_key_ = preshared_key;
  handshake.local_index_ = local_index;
  handshake.chain_key_ = hash_bytes(std::span<const std::uint8_t>(
      reinterpret_cast<const std::uint8_t*>(k_construction.data()), k_construction.size()));
  handshake.hash_ = hash_concat(
      handshake.chain_key_,
      std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(k_identifier.data()), k_identifier.size()));
  return handshake;
}

Result<PmrVector<std::uint8_t>> WireGuardHandshake::create_initiation(std::pmr::memory_resource* resource) {
  if (role_ != Role::Initiator) {
    return tl::unexpected(wg_error("not an initiator"));
  }
  // The initiator mixes the responder static key into the transcript.
  hash_ = hash_concat(hash_, peer_static_.raw());

  crypto::random_bytes(ephemeral_private_);
  ephemeral_public_ = crypto::x25519_public(ephemeral_private_);

  auto [next_chain, key] = kdf2(chain_key_, ephemeral_public_, resource);
  chain_key_ = next_chain;
  hash_ = hash_concat(hash_, ephemeral_public_);

  const auto es = crypto::x25519_shared_checked(ephemeral_private_, peer_static_.raw());
  if (!es) {
    return tl::unexpected(wg_error("invalid peer static key"));
  }
  auto [chain_after_es, key_after_es] = kdf2(chain_key_, *es, resource);
  chain_key_ = chain_after_es;
  key = key_after_es;

  const auto static_public_key = local_private_.public_key();
  const auto static_public = static_public_key.raw();
  const auto encrypted_static = crypto::chacha20poly1305_encrypt(key, make_nonce(0), static_public, hash_, resource);
  hash_ = hash_concat(hash_, encrypted_static);

  const auto ss = crypto::x25519_shared_checked(local_private_.bytes(), peer_static_.raw());
  if (!ss) {
    return tl::unexpected(wg_error("invalid static DH"));
  }
  auto [chain_after_ss, key_after_ss] = kdf2(chain_key_, *ss, resource);
  chain_key_ = chain_after_ss;
  key = key_after_ss;

  const auto timestamp = make_timestamp();
  const auto encrypted_timestamp = crypto::chacha20poly1305_encrypt(key, make_nonce(0), timestamp, hash_, resource);
  hash_ = hash_concat(hash_, encrypted_timestamp);

  PmrVector<std::uint8_t> message(resource);
  message.reserve(k_wg_initiation_size);
  put_le32(message, 1U);
  put_le32(message, local_index_);
  message.insert(message.end(), ephemeral_public_.begin(), ephemeral_public_.end());
  message.insert(message.end(), encrypted_static.begin(), encrypted_static.end());
  message.insert(message.end(), encrypted_timestamp.begin(), encrypted_timestamp.end());
  const auto mac1 = mac1_for(peer_static_, message);
  message.insert(message.end(), mac1.begin(), mac1.end());
  message.insert(message.end(), 16, 0);
  return message;
}

Result<void> WireGuardHandshake::consume_initiation(std::span<const std::uint8_t> message) {
  if (role_ != Role::Responder) {
    return tl::unexpected(wg_error("not a responder"));
  }
  if (message.size() != k_wg_initiation_size) {
    return tl::unexpected(wg_error("invalid initiation length"));
  }
  if (read_le32(message, 0) != 1U) {
    return tl::unexpected(wg_error("invalid initiation type"));
  }
  const auto mac1 = mac1_for(local_public_, message.first(116));
  if (!crypto::constant_time_equal(mac1, message.subspan(116, 16))) {
    return tl::unexpected(wg_error("invalid initiation mac1"));
  }

  // Work on local copies of transcript state so a forged or replayed
  // initiation never corrupts the handshake state.
  Hash hash = hash_concat(hash_, local_public_.raw());
  std::array<std::uint8_t, 32> remote_ephemeral{};
  const auto ephemeral = message.subspan(8, 32);
  std::copy(ephemeral.begin(), ephemeral.end(), remote_ephemeral.begin());
  hash = hash_concat(hash, remote_ephemeral);

  auto [next_chain, key] = kdf2(chain_key_, remote_ephemeral);
  ChainKey chain_key = next_chain;

  const auto es = crypto::x25519_shared_checked(local_private_.bytes(), remote_ephemeral);
  if (!es) {
    return tl::unexpected(wg_error("invalid ephemeral key"));
  }
  auto [chain_after_es, key_after_es] = kdf2(chain_key, *es);
  chain_key = chain_after_es;
  key = key_after_es;

  const auto encrypted_static = message.subspan(40, 48);
  const auto static_plain = crypto::chacha20poly1305_decrypt(key, make_nonce(0), encrypted_static, hash);
  if (!static_plain || static_plain->size() != k_key_size) {
    return tl::unexpected(wg_error("failed to decrypt static key"));
  }
  KeyBytes peer_static_bytes{};
  std::copy(static_plain->begin(), static_plain->end(), peer_static_bytes.begin());
  NodePublic peer_static{peer_static_bytes};
  if (!(peer_static == peer_public_)) {
    return tl::unexpected(wg_error("unexpected peer static key"));
  }
  hash = hash_concat(hash, encrypted_static);

  const auto ss = crypto::x25519_shared_checked(local_private_.bytes(), peer_static.raw());
  if (!ss) {
    return tl::unexpected(wg_error("invalid static DH"));
  }
  auto [chain_after_ss, key_after_ss] = kdf2(chain_key, *ss);
  chain_key = chain_after_ss;
  key = key_after_ss;

  const auto encrypted_timestamp = message.subspan(88, 28);
  const auto timestamp = crypto::chacha20poly1305_decrypt(key, make_nonce(0), encrypted_timestamp, hash);
  if (!timestamp || timestamp->size() != last_timestamp_.size()) {
    return tl::unexpected(wg_error("failed to decrypt timestamp"));
  }
  if (has_last_timestamp_ && !std::lexicographical_compare(last_timestamp_.begin(), last_timestamp_.end(),
                                                           timestamp->begin(), timestamp->end())) {
    return tl::unexpected(wg_error("replayed handshake timestamp"));
  }
  std::copy(timestamp->begin(), timestamp->end(), last_timestamp_.begin());
  has_last_timestamp_ = true;
  hash_ = hash_concat(hash, encrypted_timestamp);
  chain_key_ = chain_key;
  remote_ephemeral_ = remote_ephemeral;
  remote_index_ = read_le32(message, 4);
  return {};
}

Result<PmrVector<std::uint8_t>> WireGuardHandshake::create_response(std::pmr::memory_resource* resource) {
  if (role_ != Role::Responder) {
    return tl::unexpected(wg_error("not a responder"));
  }
  crypto::random_bytes(ephemeral_private_);
  ephemeral_public_ = crypto::x25519_public(ephemeral_private_);
  hash_ = hash_concat(hash_, ephemeral_public_);

  auto [next_chain, key] = kdf2(chain_key_, ephemeral_public_, resource);
  chain_key_ = next_chain;

  const auto ee = crypto::x25519_shared_checked(ephemeral_private_, remote_ephemeral_);
  if (!ee) {
    return tl::unexpected(wg_error("invalid ephemeral DH"));
  }
  auto [chain_after_ee, key_after_ee] = kdf2(chain_key_, *ee, resource);
  chain_key_ = chain_after_ee;
  key = key_after_ee;

  const auto se = crypto::x25519_shared_checked(ephemeral_private_, peer_static_.raw());
  if (!se) {
    return tl::unexpected(wg_error("invalid static-ephemeral DH"));
  }
  auto [chain_after_se, key_after_se] = kdf2(chain_key_, *se, resource);
  chain_key_ = chain_after_se;
  key = key_after_se;

  auto kdf = kdf3(chain_key_, preshared_key_.raw(), resource);
  chain_key_ = kdf.chain_key;
  hash_ = hash_concat(hash_, kdf.tau);
  key = kdf.key;

  const auto encrypted_empty = crypto::chacha20poly1305_encrypt(key, make_nonce(0), {}, hash_, resource);
  hash_ = hash_concat(hash_, encrypted_empty);

  PmrVector<std::uint8_t> message(resource);
  message.reserve(k_wg_response_size);
  put_le32(message, 2U);
  put_le32(message, local_index_);
  put_le32(message, remote_index_);
  message.insert(message.end(), ephemeral_public_.begin(), ephemeral_public_.end());
  message.insert(message.end(), encrypted_empty.begin(), encrypted_empty.end());
  const auto mac1 = mac1_for(peer_static_, message);
  message.insert(message.end(), mac1.begin(), mac1.end());
  message.insert(message.end(), 16, 0);
  complete_ = true;
  return message;
}

Result<void> WireGuardHandshake::consume_response(std::span<const std::uint8_t> message) {
  if (role_ != Role::Initiator) {
    return tl::unexpected(wg_error("not an initiator"));
  }
  if (message.size() != k_wg_response_size) {
    return tl::unexpected(wg_error("invalid response length"));
  }
  if (read_le32(message, 0) != 2U) {
    return tl::unexpected(wg_error("invalid response type"));
  }
  if (read_le32(message, 8) != local_index_) {
    return tl::unexpected(wg_error("response receiver index mismatch"));
  }
  // Per WireGuard spec, the responder computes mac1 under the initiator's
  // static public key (local_public_ from the initiator's perspective).
  const auto mac1 = mac1_for(local_public_, message.first(60));
  if (!crypto::constant_time_equal(mac1, message.subspan(60, 16))) {
    return tl::unexpected(wg_error("invalid response mac1"));
  }

  std::array<std::uint8_t, 32> remote_ephemeral{};
  const auto ephemeral = message.subspan(12, 32);
  std::copy(ephemeral.begin(), ephemeral.end(), remote_ephemeral.begin());
  Hash hash = hash_concat(hash_, remote_ephemeral);

  auto [next_chain, key] = kdf2(chain_key_, remote_ephemeral);
  ChainKey chain_key = next_chain;

  const auto ee = crypto::x25519_shared_checked(ephemeral_private_, remote_ephemeral);
  if (!ee) {
    return tl::unexpected(wg_error("invalid ephemeral DH"));
  }
  auto [chain_after_ee, key_after_ee] = kdf2(chain_key, *ee);
  chain_key = chain_after_ee;
  key = key_after_ee;

  const auto se = crypto::x25519_shared_checked(local_private_.bytes(), remote_ephemeral);
  if (!se) {
    return tl::unexpected(wg_error("invalid static-ephemeral DH"));
  }
  auto [chain_after_se, key_after_se] = kdf2(chain_key, *se);
  chain_key = chain_after_se;
  key = key_after_se;

  auto kdf = kdf3(chain_key, preshared_key_.raw());
  chain_key = kdf.chain_key;
  hash = hash_concat(hash, kdf.tau);
  key = kdf.key;

  const auto encrypted_empty = message.subspan(44, 16);
  const auto empty = crypto::chacha20poly1305_decrypt(key, make_nonce(0), encrypted_empty, hash);
  if (!empty) {
    return tl::unexpected(wg_error("failed to decrypt response"));
  }
  if (!empty->empty()) {
    return tl::unexpected(wg_error("response plaintext is not empty"));
  }
  hash_ = hash_concat(hash, encrypted_empty);
  chain_key_ = chain_key;
  remote_ephemeral_ = remote_ephemeral;
  remote_index_ = read_le32(message, 4);
  complete_ = true;
  return {};
}

Result<WireGuardTransportKeys> WireGuardHandshake::transport_keys() const {
  if (!complete_) {
    return tl::unexpected(make_error(ErrorOpcode::WireGuardHandshake, "handshake is not complete"));
  }
  const auto out = crypto::hkdf_blake2s(chain_key_, std::span<const std::uint8_t>{}, 64);
  WireGuardTransportKeys keys;
  keys.local_index = local_index_;
  keys.remote_index = remote_index_;
  if (role_ == Role::Initiator) {
    std::copy(out.begin(), out.begin() + 32, keys.sending.begin());
    std::copy(out.begin() + 32, out.end(), keys.receiving.begin());
  } else {
    std::copy(out.begin(), out.begin() + 32, keys.receiving.begin());
    std::copy(out.begin() + 32, out.end(), keys.sending.begin());
  }
  return keys;
}

Result<PmrVector<std::uint8_t>> wireguard_encrypt(const WgKey& key, std::uint32_t receiver_index, std::uint64_t counter,
                                                  std::span<const std::uint8_t> plaintext,
                                                  std::pmr::memory_resource* resource) {
  PmrVector<std::uint8_t> packet(resource);
  packet.reserve(k_wg_transport_header_size + plaintext.size() + k_wg_tag_size);
  put_le32(packet, 4U);
  put_le32(packet, receiver_index);
  put_le64(packet, counter);
  const auto ciphertext = crypto::chacha20poly1305_encrypt(key, make_nonce(counter), plaintext, {}, resource);
  packet.insert(packet.end(), ciphertext.begin(), ciphertext.end());
  return packet;
}

Result<PmrVector<std::uint8_t>> wireguard_decrypt(const WgKey& key, std::uint64_t counter,
                                                  std::span<const std::uint8_t> packet,
                                                  std::pmr::memory_resource* resource) {
  if (packet.size() < k_wg_transport_header_size + k_wg_tag_size) {
    return tl::unexpected(make_error(ErrorOpcode::WireGuardHandshake, "transport packet too short"));
  }
  if (read_le32(packet, 0) != 4U) {
    return tl::unexpected(make_error(ErrorOpcode::WireGuardHandshake, "invalid transport type"));
  }
  const auto packet_counter = read_le64(packet, 8);
  if (packet_counter != counter) {
    return tl::unexpected(make_error(ErrorOpcode::WireGuardHandshake, "transport counter mismatch"));
  }
  return crypto::chacha20poly1305_decrypt(key, make_nonce(counter), packet.subspan(k_wg_transport_header_size), {},
                                          resource);
}

} // namespace tailpeer
