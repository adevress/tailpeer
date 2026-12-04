#pragma once

#include <array>
#include <cstdint>
#include <memory_resource>
#include <span>
#include <string_view>

#include <dojio/socket.hpp>
#include <tailpeer/error.hpp>
#include <tailpeer/pmr.hpp>

namespace tailpeer {

inline constexpr std::uint32_t k_stun_magic_cookie = 0x2112A442u;
inline constexpr std::uint16_t k_stun_binding_request = 0x0001u;
inline constexpr std::uint16_t k_stun_binding_response = 0x0101u;
inline constexpr std::uint16_t k_stun_attr_xor_mapped_address = 0x0020u;
inline constexpr std::uint16_t k_stun_attr_mapped_address = 0x0001u;

using StunTxId = std::array<std::uint8_t, 12>;

/// A STUN Binding Request (20 bytes, or 28 with a SOFTWARE attribute).
struct StunBindingRequest {
  StunTxId tx_id{};
};

/// Creates a binding request with a fresh random transaction id.
[[nodiscard]] StunBindingRequest make_stun_binding_request();

/// Encodes a binding request. The optional software string is appended as a
/// SOFTWARE attribute (0x8022).
[[nodiscard]] PmrVector<std::uint8_t>
encode_stun_binding_request(const StunBindingRequest& request, std::string_view software = {},
                            std::pmr::memory_resource* resource = default_resource());

/// A decoded XOR-MAPPED-ADDRESS / MAPPED-ADDRESS attribute.
struct StunMappedAddress {
  dojio::Ipv4Endpoint ipv4{};
  dojio::Ipv6Endpoint ipv6{};
  bool is_ipv6 = false;
};

/// Parses a STUN Binding Response and extracts the mapped address.
[[nodiscard]] Result<StunMappedAddress> parse_stun_binding_response(std::span<const std::uint8_t> packet,
                                                                    const StunTxId& expected_tx_id);

/// Builds a STUN Binding Response for `request` carrying XOR-MAPPED-ADDRESS =
/// `mapped` (the observed source address of the request). Used by the built-in
/// STUN responder (`tailpeer tool stun` and explicit local test fixtures).
[[nodiscard]] PmrVector<std::uint8_t>
encode_stun_binding_response(std::span<const std::uint8_t> request, const dojio::IpEndpoint& mapped,
                             std::pmr::memory_resource* resource = default_resource());

} // namespace tailpeer
