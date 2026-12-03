#include <tailpeer/stun.hpp>

#include <algorithm>
#include <cstring>
#include <variant>

#include "crypto.hpp"

namespace tailpeer {
namespace {

constexpr std::uint16_t k_binding_request = 0x0001;
constexpr std::uint16_t k_binding_response = 0x0101;
constexpr std::uint16_t k_attr_software = 0x8022;
constexpr std::uint16_t k_attr_mapped_address = 0x0001;
constexpr std::uint16_t k_attr_xor_mapped_address = 0x0020;

void put_u16(PmrVector<std::uint8_t>& out, std::uint16_t value) {
  out.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xFFU));
  out.push_back(static_cast<std::uint8_t>(value & 0xFFU));
}

void put_u32(PmrVector<std::uint8_t>& out, std::uint32_t value) {
  out.push_back(static_cast<std::uint8_t>((value >> 24U) & 0xFFU));
  out.push_back(static_cast<std::uint8_t>((value >> 16U) & 0xFFU));
  out.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xFFU));
  out.push_back(static_cast<std::uint8_t>(value & 0xFFU));
}

std::uint16_t read_u16(std::span<const std::uint8_t> data, std::size_t offset) {
  return static_cast<std::uint16_t>((static_cast<std::uint16_t>(data[offset]) << 8U) |
                                    static_cast<std::uint16_t>(data[offset + 1U]));
}

std::uint32_t read_u32(std::span<const std::uint8_t> data, std::size_t offset) {
  return (static_cast<std::uint32_t>(data[offset]) << 24U) | (static_cast<std::uint32_t>(data[offset + 1U]) << 16U) |
         (static_cast<std::uint32_t>(data[offset + 2U]) << 8U) | static_cast<std::uint32_t>(data[offset + 3U]);
}

} // namespace

StunBindingRequest make_stun_binding_request() {
  StunBindingRequest request;
  crypto::random_bytes(request.tx_id);
  return request;
}

PmrVector<std::uint8_t> encode_stun_binding_request(const StunBindingRequest& request, std::string_view software,
                                                    std::pmr::memory_resource* resource) {
  PmrVector<std::uint8_t> out(resource);
  // The SOFTWARE attribute is padded to a 4-byte boundary; include the padding
  // in the reserve so the push_back loop below never reallocates.
  const std::size_t attr_size = software.empty() ? 0U : ((4U + software.size() + 3U) & ~std::size_t{3U});
  out.reserve(20U + attr_size);
  put_u16(out, k_binding_request);
  std::uint16_t length = 0;
  if (!software.empty()) {
    length = static_cast<std::uint16_t>(4U + software.size());
  }
  put_u16(out, length);
  put_u32(out, k_stun_magic_cookie);
  out.insert(out.end(), request.tx_id.begin(), request.tx_id.end());
  if (!software.empty()) {
    put_u16(out, k_attr_software);
    put_u16(out, static_cast<std::uint16_t>(software.size()));
    out.insert(out.end(), software.begin(), software.end());
    while (out.size() % 4U != 0U) {
      out.push_back(0);
    }
  }
  return out;
}

PmrVector<std::uint8_t> encode_stun_binding_response(std::span<const std::uint8_t> request,
                                                     const dojio::IpEndpoint& mapped,
                                                     std::pmr::memory_resource* resource) {
  PmrVector<std::uint8_t> out(resource);
  const bool is_v6 = std::holds_alternative<dojio::Ipv6Endpoint>(mapped);
  const std::uint16_t value_len = is_v6 ? 20U : 8U; // attribute value size
  const std::uint16_t attr_total = value_len + 4U; // + 4-byte attribute header; the RFC 5389 message length includes it
  out.reserve(20U + attr_total);
  put_u16(out, k_binding_response);
  put_u16(out, attr_total);
  put_u32(out, k_stun_magic_cookie);
  out.insert(out.end(), request.begin() + 8, request.begin() + 20); // transaction id
  put_u16(out, k_attr_xor_mapped_address);
  put_u16(out, value_len);
  out.push_back(0U);
  out.push_back(is_v6 ? 0x02U : 0x01U);
  const std::uint16_t cookie_port = static_cast<std::uint16_t>(k_stun_magic_cookie >> 16U);
  if (!is_v6) {
    const auto& ep = std::get<dojio::Ipv4Endpoint>(mapped);
    put_u16(out, static_cast<std::uint16_t>(ep.port ^ cookie_port));
    put_u32(out, ep.address ^ k_stun_magic_cookie);
    return out;
  }
  const auto& ep = std::get<dojio::Ipv6Endpoint>(mapped);
  put_u16(out, static_cast<std::uint16_t>(ep.port ^ cookie_port));
  for (std::size_t i = 0; i < 4U; i += 1U) {
    out.push_back(static_cast<std::uint8_t>(ep.address[i] ^ ((k_stun_magic_cookie >> (24U - 8U * i)) & 0xFFU)));
  }
  for (std::size_t i = 4U; i < 16U; i += 1U) {
    out.push_back(static_cast<std::uint8_t>(ep.address[i] ^ request[8U + (i - 4U)]));
  }
  return out;
}

Result<StunMappedAddress> parse_stun_binding_response(std::span<const std::uint8_t> packet,
                                                      const StunTxId& expected_tx_id) {
  if (packet.size() < 20U) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "STUN response too short"));
  }
  if (read_u16(packet, 0) != k_binding_response) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "not a STUN binding response"));
  }
  const std::uint16_t length = read_u16(packet, 2);
  if (packet.size() < 20U + length) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "truncated STUN response"));
  }
  if (read_u32(packet, 4) != k_stun_magic_cookie) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "bad STUN magic cookie"));
  }
  if (!std::equal(expected_tx_id.begin(), expected_tx_id.end(), packet.begin() + 8)) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "STUN transaction id mismatch"));
  }
  std::size_t offset = 20U;
  const std::size_t end = 20U + length;
  while (offset + 4U <= end) {
    const std::uint16_t type = read_u16(packet, offset);
    const std::uint16_t attr_length = read_u16(packet, offset + 2U);
    offset += 4U;
    if (offset + attr_length > end) {
      return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "truncated STUN attribute"));
    }
    const auto value = packet.subspan(offset, attr_length);
    if (type == k_attr_xor_mapped_address || type == k_attr_mapped_address) {
      if (value.size() < 4U) {
        return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "short STUN address attribute"));
      }
      const std::uint8_t family = value[1];
      const std::uint16_t port = read_u16(value, 2);
      if (family == 0x01U) {
        if (value.size() < 8U) {
          return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "short STUN IPv4 address"));
        }
        const std::uint32_t cookie = type == k_attr_xor_mapped_address ? k_stun_magic_cookie : 0U;
        const std::uint32_t address = read_u32(value, 4) ^ cookie;
        const std::uint16_t decoded_port =
            type == k_attr_xor_mapped_address ? static_cast<std::uint16_t>(port ^ (k_stun_magic_cookie >> 16U)) : port;
        return StunMappedAddress{dojio::Ipv4Endpoint{address, decoded_port}, dojio::Ipv6Endpoint{}, false};
      }
      if (family == 0x02U) {
        if (value.size() < 20U) {
          return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "short STUN IPv6 address"));
        }
        dojio::Ipv6Endpoint endpoint{};
        const std::uint16_t decoded_port =
            type == k_attr_xor_mapped_address ? static_cast<std::uint16_t>(port ^ (k_stun_magic_cookie >> 16U)) : port;
        endpoint.port = decoded_port;
        const std::uint32_t cookie = type == k_attr_xor_mapped_address ? k_stun_magic_cookie : 0U;
        for (std::size_t i = 0; i < 4; i += 1) {
          endpoint.address[i] = static_cast<std::uint8_t>(value[4 + i] ^ ((cookie >> (24U - 8U * i)) & 0xFFU));
        }
        for (std::size_t i = 0; i < 12; i += 1) {
          endpoint.address[4 + i] = type == k_attr_xor_mapped_address
                                        ? static_cast<std::uint8_t>(value[8 + i] ^ expected_tx_id[i])
                                        : value[8 + i];
        }
        return StunMappedAddress{dojio::Ipv4Endpoint{}, endpoint, true};
      }
      return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "unsupported STUN address family"));
    }
    offset += attr_length;
    offset = (offset + 3U) & ~static_cast<std::size_t>(3U);
  }
  return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "STUN response has no mapped address"));
}

} // namespace tailpeer
