#include "portmapper.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <arpa/inet.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <dojio/fiber.hpp>
#include <dojio/operations.hpp>
#include <fmt/format.h>

#include "crypto.hpp"
#include "endian.hpp"
#include "log.hpp"
#include "net_util.hpp"

namespace tailpeer::detail {
namespace {

constexpr std::uint32_t k_default_lease_seconds = 7200U;
constexpr std::uint32_t k_min_lease_seconds = 60U;
constexpr std::uint32_t k_max_lease_seconds = 7200U;
constexpr std::uint32_t k_upnp_lease_seconds = 3600U;
constexpr std::size_t k_max_upnp_xml_bytes = 64U * 1024U;
constexpr std::size_t k_max_upnp_soap_bytes = 16U * 1024U;
constexpr std::uint32_t k_ssdp_multicast_ipv4 = 0xEFFFFFFAU; // 239.255.255.250
constexpr std::uint16_t k_ssdp_port = 1900U;

struct ScopedFd {
  dojio::FileDescriptor fd{};
  explicit ScopedFd(dojio::FileDescriptor descriptor = {}) noexcept : fd(descriptor) {}
  ScopedFd(const ScopedFd&) = delete;
  ScopedFd& operator=(const ScopedFd&) = delete;
  ~ScopedFd() {
    if (fd) {
      static_cast<void>(::close(fd.value()));
    }
  }
};

bool is_private_gateway_ip(std::uint32_t ip) noexcept {
  const std::uint8_t a = static_cast<std::uint8_t>((ip >> 24U) & 0xFFU);
  const std::uint8_t b = static_cast<std::uint8_t>((ip >> 16U) & 0xFFU);
  if (a == 10U) {
    return true;
  }
  if (a == 172U && b >= 16U && b <= 31U) {
    return true;
  }
  if (a == 192U && b == 168U) {
    return true;
  }
  if (a == 100U && b >= 64U && b <= 127U) {
    return true; // CGNAT gateway
  }
  return false;
}

bool is_usable_external_ipv4(std::uint32_t ip, bool allow_test_loopback) noexcept {
  if (ip == 0U || ip == 0xFFFFFFFFU) {
    return false;
  }
  const std::uint8_t first = static_cast<std::uint8_t>((ip >> 24U) & 0xFFU);
  if (first >= 224U && first <= 239U) {
    return false; // multicast
  }
  if (first == 127U && !allow_test_loopback) {
    return false;
  }
  return true;
}

std::string ipv4_to_dotted(std::uint32_t ip) {
  return fmt::format("{}.{}.{}.{}", (ip >> 24U) & 0xFFU, (ip >> 16U) & 0xFFU, (ip >> 8U) & 0xFFU, ip & 0xFFU);
}

std::string endpoint_to_string(dojio::Ipv4Endpoint ep) {
  return fmt::format("{}:{}", ipv4_to_dotted(ep.address), ep.port);
}

std::optional<std::uint32_t> parse_hex_u32(std::string_view token) noexcept {
  std::uint32_t value = 0;
  const auto [ptr, ec] = std::from_chars(token.data(), token.data() + token.size(), value, 16);
  if (ec != std::errc{} || ptr != token.data() + token.size()) {
    return std::nullopt;
  }
  return value;
}

std::optional<std::uint32_t> parse_dec_u32(std::string_view token) noexcept {
  std::uint32_t value = 0;
  const auto [ptr, ec] = std::from_chars(token.data(), token.data() + token.size(), value, 10);
  if (ec != std::errc{} || ptr != token.data() + token.size()) {
    return std::nullopt;
  }
  return value;
}

std::optional<std::uint32_t> interface_ipv4(std::string_view iface_name) {
  ifaddrs* interfaces = nullptr;
  if (::getifaddrs(&interfaces) != 0) {
    return std::nullopt;
  }
  std::optional<std::uint32_t> found;
  for (ifaddrs* it = interfaces; it != nullptr; it = it->ifa_next) {
    if (it->ifa_name == nullptr || it->ifa_addr == nullptr) {
      continue;
    }
    if (it->ifa_addr->sa_family != AF_INET) {
      continue;
    }
    if ((it->ifa_flags & IFF_UP) == 0U || (it->ifa_flags & IFF_RUNNING) == 0U) {
      continue;
    }
    if (std::string_view(it->ifa_name) != iface_name) {
      continue;
    }
    const auto* in = reinterpret_cast<const sockaddr_in*>(it->ifa_addr);
    const std::uint32_t ip = ntohl(in->sin_addr.s_addr);
    if (ip != 0U) {
      found = ip;
      break;
    }
  }
  ::freeifaddrs(interfaces);
  return found;
}

PmrVector<std::uint8_t> build_pcp_map_request(std::uint32_t local_ip, std::uint16_t internal_port,
                                              std::uint16_t suggested_ext_port, std::uint32_t lifetime_sec,
                                              const std::array<std::uint8_t, 12>& nonce,
                                              std::pmr::memory_resource* resource) {
  PmrVector<std::uint8_t> pkt(60U, std::uint8_t{0}, resource);
  pkt[0] = 2U; // PCP v2
  pkt[1] = 1U; // Opcode MAP (R=0)
  // Lifetime (bytes 4..7)
  pkt[4] = static_cast<std::uint8_t>((lifetime_sec >> 24U) & 0xFFU);
  pkt[5] = static_cast<std::uint8_t>((lifetime_sec >> 16U) & 0xFFU);
  pkt[6] = static_cast<std::uint8_t>((lifetime_sec >> 8U) & 0xFFU);
  pkt[7] = static_cast<std::uint8_t>(lifetime_sec & 0xFFU);
  // Client IP as v4-mapped IPv6 (bytes 8..23)
  pkt[18] = 0xFFU;
  pkt[19] = 0xFFU;
  pkt[20] = static_cast<std::uint8_t>((local_ip >> 24U) & 0xFFU);
  pkt[21] = static_cast<std::uint8_t>((local_ip >> 16U) & 0xFFU);
  pkt[22] = static_cast<std::uint8_t>((local_ip >> 8U) & 0xFFU);
  pkt[23] = static_cast<std::uint8_t>(local_ip & 0xFFU);
  // 96-bit Mapping Nonce (bytes 24..35)
  std::copy(nonce.begin(), nonce.end(), pkt.begin() + 24);
  // Protocol = UDP (17)
  pkt[36] = 17U;
  // Internal port (bytes 40..41)
  pkt[40] = static_cast<std::uint8_t>((internal_port >> 8U) & 0xFFU);
  pkt[41] = static_cast<std::uint8_t>(internal_port & 0xFFU);
  // Suggested external port (bytes 42..43)
  pkt[42] = static_cast<std::uint8_t>((suggested_ext_port >> 8U) & 0xFFU);
  pkt[43] = static_cast<std::uint8_t>(suggested_ext_port & 0xFFU);
  // Suggested external IP = ::ffff:0.0.0.0 (bytes 44..59)
  pkt[54] = 0xFFU;
  pkt[55] = 0xFFU;
  return pkt;
}

std::optional<PortMapping> parse_pcp_map_response(std::span<const std::uint8_t> resp, const GatewayInfo& gw,
                                                  std::uint16_t pxp_port, std::uint16_t internal_port,
                                                  const std::array<std::uint8_t, 12>& expected_nonce,
                                                  bool allow_test_loopback) {
  if (resp.size() < 60U) {
    return std::nullopt;
  }
  if (resp[0] != 2U || resp[1] != 0x81U || resp[3] != 0U) {
    return std::nullopt;
  }
  if (!crypto::constant_time_equal(std::span<const std::uint8_t>(expected_nonce), resp.subspan(24U, 12U))) {
    return std::nullopt;
  }
  if (resp[36] != 17U) {
    return std::nullopt;
  }
  const std::uint16_t resp_internal_port = read_be16(resp, 40U);
  if (resp_internal_port != internal_port) {
    return std::nullopt;
  }
  const std::uint16_t ext_port = read_be16(resp, 42U);
  if (ext_port == 0U) {
    return std::nullopt;
  }
  // External IP must be IPv4-mapped IPv6 (bytes 44..59)
  for (std::size_t i = 0; i < 10U; i += 1U) {
    if (resp[44U + i] != 0U) {
      return std::nullopt;
    }
  }
  if (resp[54] != 0xFFU || resp[55] != 0xFFU) {
    return std::nullopt;
  }
  const std::uint32_t ext_ip = read_be32(resp, 56U);
  if (!is_usable_external_ipv4(ext_ip, allow_test_loopback)) {
    return std::nullopt;
  }
  const std::uint32_t raw_lifetime = read_be32(resp, 4U);
  if (raw_lifetime == 0U) {
    return std::nullopt;
  }
  const std::uint32_t lifetime = std::clamp(raw_lifetime, k_min_lease_seconds, k_max_lease_seconds);
  const auto now = std::chrono::steady_clock::now();
  PortMapping mapping;
  mapping.protocol = PortMapProtocol::Pcp;
  mapping.external = dojio::Ipv4Endpoint{ext_ip, ext_port};
  mapping.internal = dojio::Ipv4Endpoint{gw.local_ip, internal_port};
  mapping.gateway = dojio::Ipv4Endpoint{gw.gateway_ip, pxp_port};
  mapping.good_until = now + std::chrono::seconds{lifetime};
  mapping.renew_after = now + std::chrono::seconds{lifetime / 2U};
  mapping.pcp_nonce = expected_nonce;
  return mapping;
}

PmrVector<std::uint8_t> build_pmp_map_request(std::uint16_t internal_port, std::uint16_t suggested_ext_port,
                                              std::uint32_t lifetime_sec, std::pmr::memory_resource* resource) {
  PmrVector<std::uint8_t> pkt(12U, std::uint8_t{0}, resource);
  pkt[0] = 0U; // NAT-PMP v0
  pkt[1] = 1U; // Map UDP
  pkt[4] = static_cast<std::uint8_t>((internal_port >> 8U) & 0xFFU);
  pkt[5] = static_cast<std::uint8_t>(internal_port & 0xFFU);
  pkt[6] = static_cast<std::uint8_t>((suggested_ext_port >> 8U) & 0xFFU);
  pkt[7] = static_cast<std::uint8_t>(suggested_ext_port & 0xFFU);
  pkt[8] = static_cast<std::uint8_t>((lifetime_sec >> 24U) & 0xFFU);
  pkt[9] = static_cast<std::uint8_t>((lifetime_sec >> 16U) & 0xFFU);
  pkt[10] = static_cast<std::uint8_t>((lifetime_sec >> 8U) & 0xFFU);
  pkt[11] = static_cast<std::uint8_t>(lifetime_sec & 0xFFU);
  return pkt;
}

/// Sends one UDP request to `target` and waits up to `timeout` for a response
/// whose source endpoint strictly matches `target`.
std::optional<PmrVector<std::uint8_t>> udp_exchange_pinned(dojio::Ipv4Endpoint target, PmrVector<std::uint8_t> request,
                                                           std::chrono::nanoseconds timeout,
                                                           std::pmr::memory_resource* resource) {
  auto sock = make_socket(dojio::AddressFamily::Inet, dojio::SocketType::Dgram, dojio::SocketProtocol::Udp);
  if (!sock) {
    return std::nullopt;
  }
  ScopedFd guard{*sock};
  if (auto bound = dojio::effio::bind(*sock, dojio::Ipv4Endpoint{0U, 0U}); !bound) {
    return std::nullopt;
  }
  if (auto sent = dojio::effio::send_to(*sock, std::move(request), dojio::IpEndpoint{target}); !sent) {
    return std::nullopt;
  }

  std::optional<PmrVector<std::uint8_t>> reply;
  const auto deadline = std::chrono::steady_clock::now() + timeout;
  while (std::chrono::steady_clock::now() < deadline) {
    const auto remaining = deadline - std::chrono::steady_clock::now();
    const dojio::FileDescriptor fd = *sock;
    auto recvd = dojio::effio::with_timeout(remaining, [fd, resource] {
      PmrVector<std::uint8_t> buf(2048U, resource);
      return dojio::effio::recv_from(fd, std::move(buf), 0);
    });
    if (!recvd || !*recvd) {
      break;
    }
    const auto* src4 = std::get_if<dojio::Ipv4Endpoint>(&(*recvd)->peer);
    if (src4 == nullptr || src4->address != target.address || src4->port != target.port) {
      continue; // reject off-gateway spoofed response
    }
    PmrVector<std::uint8_t> out(resource);
    out.assign((*recvd)->buffer.begin(), (*recvd)->buffer.begin() + static_cast<std::ptrdiff_t>((*recvd)->size));
    reply = std::move(out);
    break;
  }
  return reply;
}

std::optional<PortMapping> try_pcp(const GatewayInfo& gw, std::uint16_t local_port, std::uint16_t suggested_port,
                                   const PortMapperOptions& options, const PortMapping* existing,
                                   std::pmr::memory_resource* resource) {
  std::array<std::uint8_t, 12> nonce{};
  if (existing != nullptr && existing->protocol == PortMapProtocol::Pcp) {
    nonce = existing->pcp_nonce;
  } else {
    crypto::random_bytes(nonce);
  }
  const dojio::Ipv4Endpoint target{gw.gateway_ip, options.pxp_port};
  auto sock = make_socket(dojio::AddressFamily::Inet, dojio::SocketType::Dgram, dojio::SocketProtocol::Udp);
  if (!sock) {
    return std::nullopt;
  }
  ScopedFd guard{*sock};
  if (auto bound = dojio::effio::bind(*sock, dojio::Ipv4Endpoint{0U, 0U}); !bound) {
    return std::nullopt;
  }
  auto req = build_pcp_map_request(gw.local_ip, local_port, suggested_port, k_default_lease_seconds, nonce, resource);
  if (auto sent = dojio::effio::send_to(*sock, std::move(req), dojio::IpEndpoint{target}); !sent) {
    return std::nullopt;
  }

  // Loop until timeout, skipping off-gateway packets and bad-nonce packets so
  // a spoofed packet cannot shadow a valid PCP response.
  const auto deadline = std::chrono::steady_clock::now() + options.probe_timeout;
  while (std::chrono::steady_clock::now() < deadline) {
    const auto remaining = deadline - std::chrono::steady_clock::now();
    const dojio::FileDescriptor fd = *sock;
    auto recvd = dojio::effio::with_timeout(remaining, [fd, resource] {
      PmrVector<std::uint8_t> buf(2048U, resource);
      return dojio::effio::recv_from(fd, std::move(buf), 0);
    });
    if (!recvd || !*recvd) {
      break;
    }
    const auto* src4 = std::get_if<dojio::Ipv4Endpoint>(&(*recvd)->peer);
    if (src4 == nullptr || src4->address != target.address || src4->port != target.port) {
      continue;
    }
    const auto packet =
        std::span<const std::uint8_t>((*recvd)->buffer.data(), static_cast<std::size_t>((*recvd)->size));
    if (auto parsed =
            parse_pcp_map_response(packet, gw, options.pxp_port, local_port, nonce, options.test_gateway.has_value());
        parsed) {
      return parsed;
    }
  }
  return std::nullopt;
}

std::optional<PortMapping> try_nat_pmp(const GatewayInfo& gw, std::uint16_t local_port, std::uint16_t suggested_port,
                                       const PortMapperOptions& options, std::pmr::memory_resource* resource) {
  const dojio::Ipv4Endpoint target{gw.gateway_ip, options.pxp_port};
  PmrVector<std::uint8_t> ext_req(2U, std::uint8_t{0}, resource);
  auto ext_resp = udp_exchange_pinned(target, std::move(ext_req), options.probe_timeout, resource);
  if (!ext_resp || ext_resp->size() < 12U) {
    return std::nullopt;
  }
  if ((*ext_resp)[0] != 0U || (*ext_resp)[1] != 0x80U || read_be16(*ext_resp, 2U) != 0U) {
    return std::nullopt;
  }
  const std::uint32_t ext_ip = read_be32(*ext_resp, 8U);
  if (!is_usable_external_ipv4(ext_ip, options.test_gateway.has_value())) {
    return std::nullopt;
  }

  auto map_req = build_pmp_map_request(local_port, suggested_port, k_default_lease_seconds, resource);
  auto map_resp = udp_exchange_pinned(target, std::move(map_req), options.probe_timeout, resource);
  if (!map_resp || map_resp->size() < 16U) {
    return std::nullopt;
  }
  if ((*map_resp)[0] != 0U || (*map_resp)[1] != 0x81U || read_be16(*map_resp, 2U) != 0U) {
    return std::nullopt;
  }
  if (read_be16(*map_resp, 8U) != local_port) {
    return std::nullopt;
  }
  const std::uint16_t ext_port = read_be16(*map_resp, 10U);
  if (ext_port == 0U) {
    return std::nullopt;
  }
  const std::uint32_t raw_lifetime = read_be32(*map_resp, 12U);
  if (raw_lifetime == 0U) {
    return std::nullopt;
  }
  const std::uint32_t lifetime = std::clamp(raw_lifetime, k_min_lease_seconds, k_max_lease_seconds);
  const auto now = std::chrono::steady_clock::now();
  PortMapping mapping;
  mapping.protocol = PortMapProtocol::NatPmp;
  mapping.external = dojio::Ipv4Endpoint{ext_ip, ext_port};
  mapping.internal = dojio::Ipv4Endpoint{gw.local_ip, local_port};
  mapping.gateway = target;
  mapping.good_until = now + std::chrono::seconds{lifetime};
  mapping.renew_after = now + std::chrono::seconds{lifetime / 2U};
  return mapping;
}

bool has_invalid_http_chars(std::string_view text) noexcept {
  for (const char c : text) {
    const auto byte = static_cast<unsigned char>(c);
    if (byte <= 0x20U || byte >= 0x7FU) {
      return true;
    }
  }
  return false;
}

bool starts_with_ci(std::string_view text, std::string_view prefix) noexcept {
  if (text.size() < prefix.size()) {
    return false;
  }
  for (std::size_t i = 0; i < prefix.size(); i += 1U) {
    if (std::tolower(static_cast<unsigned char>(text[i])) != std::tolower(static_cast<unsigned char>(prefix[i]))) {
      return false;
    }
  }
  return true;
}

std::string_view trim_ascii(std::string_view s) noexcept {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' || s.front() == '\n')) {
    s.remove_prefix(1U);
  }
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) {
    s.remove_suffix(1U);
  }
  return s;
}

/// Minimal direct HTTP/1.1 request to a pinned literal IPv4 endpoint with zero
/// redirects, strict body cap, and tight timeout (used exclusively for UPnP IGD).
std::optional<std::string> http_request_pinned(dojio::Ipv4Endpoint target, std::string_view raw_request,
                                               std::size_t max_bytes, std::chrono::nanoseconds timeout) {
  auto result = dojio::SharedValue<std::optional<std::string>>::make(std::nullopt);
  std::string request_copy(raw_request);
  auto exchange = [target, req = std::move(request_copy), max_bytes, result]() -> Result<void> {
    auto sock = make_socket(dojio::AddressFamily::Inet, dojio::SocketType::Stream, dojio::SocketProtocol::Tcp);
    if (!sock) {
      return tl::unexpected(sock.error());
    }
    ScopedFd guard{*sock};
    auto connected = dojio::effio::connect(*sock, target);
    if (!connected) {
      return tl::unexpected(from_dojio_error(connected.error(), "upnp tcp connect"));
    }
    if (auto wrote = write_all(*sock, req); !wrote) {
      return tl::unexpected(wrote.error());
    }
    std::string response;
    std::array<std::uint8_t, 4096> chunk{};
    while (response.size() < max_bytes) {
      const std::size_t avail = std::min(chunk.size(), max_bytes - response.size());
      auto got = read_some(*sock, std::span<std::uint8_t>(chunk.data(), avail));
      if (!got) {
        return tl::unexpected(got.error());
      }
      if (*got == 0U) {
        break;
      }
      response.append(reinterpret_cast<const char*>(chunk.data()), static_cast<std::size_t>(*got));
    }
    *result = std::move(response);
    return {};
  };
  static_cast<void>(dojio::effio::with_timeout(timeout, std::move(exchange)));
  return std::move(*result);
}

/// Extracts text inside `<tag>...</tag>` without entity expansion (immune to XXE).
std::optional<std::string_view> extract_xml_tag(std::string_view xml, std::string_view tag) noexcept {
  const std::string open = fmt::format("<{}>", tag);
  const std::string close = fmt::format("</{}>", tag);
  const auto start = xml.find(open);
  if (start == std::string_view::npos) {
    return std::nullopt;
  }
  const auto content_start = start + open.size();
  const auto end = xml.find(close, content_start);
  if (end == std::string_view::npos) {
    return std::nullopt;
  }
  return trim_ascii(xml.substr(content_start, end - content_start));
}

/// Scans UPnP root description XML for a WANIPConnection / WANPPPConnection
/// service block and returns `(service_type, control_url)`.
std::optional<std::pair<std::string, std::string>> find_upnp_wan_service(std::string_view xml) {
  std::size_t pos = 0;
  while (pos < xml.size()) {
    const auto svc_start = xml.find("<service>", pos);
    if (svc_start == std::string_view::npos) {
      break;
    }
    const auto svc_end = xml.find("</service>", svc_start);
    if (svc_end == std::string_view::npos) {
      break;
    }
    const std::string_view block = xml.substr(svc_start, svc_end - svc_start);
    const auto svc_type = extract_xml_tag(block, "serviceType");
    const auto ctrl_url = extract_xml_tag(block, "controlURL");
    if (svc_type && ctrl_url) {
      const bool wan_service = svc_type->find("WANIPConnection:1") != std::string_view::npos ||
                               svc_type->find("WANIPConnection:2") != std::string_view::npos ||
                               svc_type->find("WANPPPConnection:1") != std::string_view::npos;
      if (wan_service && !ctrl_url->empty() && !has_invalid_http_chars(*ctrl_url)) {
        return std::pair<std::string, std::string>{std::string(*svc_type), std::string(*ctrl_url)};
      }
    }
    pos = svc_end + 10U;
  }
  return std::nullopt;
}

std::optional<std::string> extract_http_body_if_200(std::string_view http_response) noexcept {
  const auto header_end = http_response.find("\r\n\r\n");
  if (header_end == std::string_view::npos) {
    return std::nullopt;
  }
  const auto line_end = http_response.find("\r\n");
  const std::string_view status_line = http_response.substr(0U, line_end);
  if (status_line.find(" 200 ") == std::string_view::npos && !status_line.ends_with(" 200")) {
    return std::nullopt;
  }
  return std::string(http_response.substr(header_end + 4U));
}

std::optional<std::string> send_upnp_soap(dojio::Ipv4Endpoint target, std::string_view control_path,
                                          std::string_view service_type, std::string_view action,
                                          std::string_view body_args, std::chrono::nanoseconds timeout) {
  const std::string envelope = fmt::format(R"(<?xml version="1.0"?>)"
                                           R"(<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" )"
                                           R"(s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">)"
                                           R"(<s:Body><u:{0} xmlns:u="{1}">{2}</u:{0}></s:Body></s:Envelope>)",
                                           action, service_type, body_args);
  const std::string host_header = fmt::format("{}:{}", ipv4_to_dotted(target.address), target.port);
  const std::string request =
      fmt::format("POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: text/xml; charset=\"utf-8\"\r\n"
                  "SOAPAction: \"{}#{}\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                  control_path, host_header, service_type, action, envelope.size(), envelope);
  auto raw = http_request_pinned(target, request, k_max_upnp_soap_bytes, timeout);
  if (!raw) {
    return std::nullopt;
  }
  return extract_http_body_if_200(*raw);
}

std::optional<PortMapping> try_upnp_igd(const GatewayInfo& gw, std::uint16_t local_port, std::uint16_t suggested_port,
                                        const PortMapperOptions& options, std::pmr::memory_resource* resource) {
  if (options.disable_upnp) {
    return std::nullopt;
  }
  const dojio::Ipv4Endpoint ssdp_target =
      options.test_ssdp_target.value_or(dojio::Ipv4Endpoint{k_ssdp_multicast_ipv4, k_ssdp_port});
  auto sock = make_socket(dojio::AddressFamily::Inet, dojio::SocketType::Dgram, dojio::SocketProtocol::Udp);
  if (!sock) {
    return std::nullopt;
  }
  ScopedFd guard{*sock};
  if (auto bound = dojio::effio::bind(*sock, dojio::Ipv4Endpoint{0U, 0U}); !bound) {
    return std::nullopt;
  }
  const std::string msearch = fmt::format("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
                                          "MAN: \"ssdp:discover\"\r\nMX: 1\r\n"
                                          "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n");
  if (auto sent = dojio::effio::send_to(*sock, bytes_from_string(msearch, resource), dojio::IpEndpoint{ssdp_target});
      !sent) {
    return std::nullopt;
  }

  std::optional<ValidatedUpnpLocation> location;
  const auto deadline = std::chrono::steady_clock::now() + options.probe_timeout;
  while (std::chrono::steady_clock::now() < deadline) {
    const auto remaining = deadline - std::chrono::steady_clock::now();
    const dojio::FileDescriptor fd = *sock;
    auto recvd = dojio::effio::with_timeout(remaining, [fd, resource] {
      PmrVector<std::uint8_t> buf(2048U, resource);
      return dojio::effio::recv_from(fd, std::move(buf), 0);
    });
    if (!recvd || !*recvd) {
      break;
    }
    const auto* src4 = std::get_if<dojio::Ipv4Endpoint>(&(*recvd)->peer);
    if (src4 == nullptr || src4->address != gw.gateway_ip) {
      continue; // only trust SSDP replies originating from the default gateway
    }
    const std::string_view reply(reinterpret_cast<const char*>((*recvd)->buffer.data()),
                                 static_cast<std::size_t>((*recvd)->size));
    std::size_t pos = 0;
    while (pos < reply.size()) {
      const auto eol = reply.find("\r\n", pos);
      const std::string_view line = eol == std::string_view::npos ? reply.substr(pos) : reply.substr(pos, eol - pos);
      if (starts_with_ci(line, "location:")) {
        const std::string_view value = trim_ascii(line.substr(9U));
        if (auto validated = validate_upnp_location(value, gw.gateway_ip); validated) {
          location = std::move(*validated);
          break;
        }
        log(LogLevel::Warn, "portmapper: rejected untrusted UPnP LOCATION header");
      }
      if (eol == std::string_view::npos) {
        break;
      }
      pos = eol + 2U;
    }
    if (location.has_value()) {
      break;
    }
  }
  if (!location) {
    return std::nullopt;
  }

  const dojio::Ipv4Endpoint http_target{location->host_ip, location->port};
  const std::string desc_req = fmt::format("GET {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\n\r\n",
                                           location->path, ipv4_to_dotted(http_target.address), http_target.port);
  auto desc_raw = http_request_pinned(http_target, desc_req, k_max_upnp_xml_bytes, options.http_timeout);
  if (!desc_raw) {
    return std::nullopt;
  }
  auto desc_body = extract_http_body_if_200(*desc_raw);
  if (!desc_body) {
    return std::nullopt;
  }
  auto service = find_upnp_wan_service(*desc_body);
  if (!service) {
    return std::nullopt;
  }

  std::string control_path = service->second;
  dojio::Ipv4Endpoint control_target = http_target;
  if (starts_with_ci(control_path, "http://") || starts_with_ci(control_path, "https://")) {
    auto validated_ctrl = validate_upnp_location(control_path, gw.gateway_ip);
    if (!validated_ctrl) {
      log(LogLevel::Warn, "portmapper: rejected untrusted UPnP controlURL");
      return std::nullopt;
    }
    control_target = dojio::Ipv4Endpoint{validated_ctrl->host_ip, validated_ctrl->port};
    control_path = std::move(validated_ctrl->path);
  } else if (control_path.empty() || control_path.front() != '/') {
    control_path.insert(control_path.begin(), '/');
  }

  auto ext_ip_xml =
      send_upnp_soap(control_target, control_path, service->first, "GetExternalIPAddress", "", options.http_timeout);
  if (!ext_ip_xml) {
    return std::nullopt;
  }
  const auto ext_ip_text = extract_xml_tag(*ext_ip_xml, "NewExternalIPAddress");
  if (!ext_ip_text) {
    return std::nullopt;
  }
  const auto parsed_ext = dojio::Ipv4Endpoint::parse(*ext_ip_text, 0U);
  if (!parsed_ext || !is_usable_external_ipv4(parsed_ext->address, options.test_gateway.has_value())) {
    return std::nullopt;
  }

  const std::uint16_t ext_port = suggested_port != 0U ? suggested_port : local_port;
  const std::string add_args = fmt::format("<NewRemoteHost></NewRemoteHost>"
                                           "<NewExternalPort>{}</NewExternalPort>"
                                           "<NewProtocol>UDP</NewProtocol>"
                                           "<NewInternalPort>{}</NewInternalPort>"
                                           "<NewInternalClient>{}</NewInternalClient>"
                                           "<NewEnabled>1</NewEnabled>"
                                           "<NewPortMappingDescription>tailpeer</NewPortMappingDescription>"
                                           "<NewLeaseDuration>{}</NewLeaseDuration>",
                                           ext_port, local_port, ipv4_to_dotted(gw.local_ip), k_upnp_lease_seconds);
  auto add_xml =
      send_upnp_soap(control_target, control_path, service->first, "AddPortMapping", add_args, options.http_timeout);
  if (!add_xml) {
    return std::nullopt;
  }

  const auto now = std::chrono::steady_clock::now();
  PortMapping mapping;
  mapping.protocol = PortMapProtocol::UpnpIgd;
  mapping.external = dojio::Ipv4Endpoint{parsed_ext->address, ext_port};
  mapping.internal = dojio::Ipv4Endpoint{gw.local_ip, local_port};
  mapping.gateway = control_target;
  mapping.good_until = now + std::chrono::seconds{k_upnp_lease_seconds};
  mapping.renew_after = now + std::chrono::seconds{k_upnp_lease_seconds / 2U};
  mapping.upnp_control_path = std::move(control_path);
  mapping.upnp_service_type = std::move(service->first);
  mapping.upnp_http_port = control_target.port;
  return mapping;
}

} // namespace

std::optional<GatewayInfo> discover_default_ipv4_gateway() {
  const int raw_fd = ::open("/proc/net/route", O_RDONLY | O_CLOEXEC);
  if (raw_fd < 0) {
    return std::nullopt;
  }
  ScopedFd guard{dojio::FileDescriptor{raw_fd}};
  std::string content;
  std::array<char, 4096> buf{};
  constexpr std::size_t k_max_route_bytes = 64U * 1024U;
  while (content.size() < k_max_route_bytes) {
    const ssize_t n = ::read(raw_fd, buf.data(), buf.size());
    if (n <= 0) {
      break;
    }
    content.append(buf.data(), static_cast<std::size_t>(n));
  }

  std::string best_iface;
  std::uint32_t best_gw = 0;
  std::uint32_t best_metric = 0xFFFFFFFFU;
  bool found = false;

  std::size_t pos = 0;
  bool first_line = true;
  while (pos < content.size()) {
    const auto nl = content.find('\n', pos);
    const std::string_view line = nl == std::string_view::npos ? std::string_view(content).substr(pos)
                                                               : std::string_view(content).substr(pos, nl - pos);
    pos = nl == std::string_view::npos ? content.size() : nl + 1U;
    if (first_line) {
      first_line = false;
      continue;
    }
    // Columns: Iface Destination Gateway Flags RefCnt Use Metric Mask ...
    std::array<std::string_view, 8> cols{};
    std::size_t col = 0;
    std::size_t i = 0;
    while (i < line.size() && col < cols.size()) {
      while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) {
        i += 1U;
      }
      const std::size_t start = i;
      while (i < line.size() && line[i] != ' ' && line[i] != '\t') {
        i += 1U;
      }
      if (i > start) {
        cols[col] = line.substr(start, i - start);
        col += 1U;
      }
    }
    if (col < 7U) {
      continue;
    }
    const auto dest = parse_hex_u32(cols[1]);
    const auto gw_raw = parse_hex_u32(cols[2]);
    const auto flags = parse_hex_u32(cols[3]);
    const auto metric = parse_dec_u32(cols[6]);
    if (!dest || !gw_raw || !flags || !metric) {
      continue;
    }
    // RTF_UP (0x1) | RTF_GATEWAY (0x2) and Destination == 0.0.0.0
    if (*dest != 0U || (*flags & 0x0003U) != 0x0003U) {
      continue;
    }
    const std::uint32_t gw_ip = ntohl(*gw_raw);
    if (!is_private_gateway_ip(gw_ip)) {
      continue;
    }
    if (!found || *metric < best_metric) {
      found = true;
      best_metric = *metric;
      best_gw = gw_ip;
      best_iface = std::string(cols[0]);
    }
  }
  if (!found) {
    return std::nullopt;
  }
  const auto local_ip = interface_ipv4(best_iface);
  if (!local_ip) {
    return std::nullopt;
  }
  return GatewayInfo{best_gw, *local_ip};
}

std::optional<ValidatedUpnpLocation> validate_upnp_location(std::string_view location,
                                                            std::uint32_t expected_gateway_ip) {
  if (location.empty() || location.size() > 512U || has_invalid_http_chars(location)) {
    return std::nullopt;
  }
  if (!starts_with_ci(location, "http://")) {
    return std::nullopt;
  }
  const std::string_view rest = location.substr(7U);
  const auto slash = rest.find('/');
  const std::string_view authority = slash == std::string_view::npos ? rest : rest.substr(0U, slash);
  const std::string_view path = slash == std::string_view::npos ? std::string_view("/") : rest.substr(slash);
  if (authority.empty() || authority.find('@') != std::string_view::npos) {
    return std::nullopt;
  }
  std::string_view host = authority;
  std::uint16_t port = 80U;
  const auto colon = authority.rfind(':');
  if (colon != std::string_view::npos) {
    host = authority.substr(0U, colon);
    const std::string_view port_str = authority.substr(colon + 1U);
    const auto parsed_port = parse_dec_u32(port_str);
    if (!parsed_port || *parsed_port == 0U || *parsed_port > 65535U) {
      return std::nullopt;
    }
    port = static_cast<std::uint16_t>(*parsed_port);
  }
  const auto parsed_ip = dojio::Ipv4Endpoint::parse(host, port);
  if (!parsed_ip || parsed_ip->address != expected_gateway_ip) {
    return std::nullopt; // SSRF guard: must match literal default gateway IP
  }
  return ValidatedUpnpLocation{parsed_ip->address, port, std::string(path)};
}

Result<PortMapping> create_or_renew_port_mapping(std::uint16_t local_port, std::uint16_t suggested_external_port,
                                                 const PortMapperOptions& options, const PortMapping* existing,
                                                 std::pmr::memory_resource* resource) {
  if (local_port == 0U) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "portmapper: local_port is 0"));
  }
  const auto gw = options.test_gateway.has_value() ? options.test_gateway : discover_default_ipv4_gateway();
  if (!gw) {
    return tl::unexpected(make_error(ErrorOpcode::IoFailure, "portmapper: no private default IPv4 gateway"));
  }
  const std::uint16_t suggested = suggested_external_port != 0U ? suggested_external_port : local_port;

  if (auto pcp = try_pcp(*gw, local_port, suggested, options, existing, resource); pcp) {
    log(LogLevel::Debug, "portmapper: PCP mapped {} -> {}", endpoint_to_string(pcp->internal),
        endpoint_to_string(pcp->external));
    return *pcp;
  }
  if (auto pmp = try_nat_pmp(*gw, local_port, suggested, options, resource); pmp) {
    log(LogLevel::Debug, "portmapper: NAT-PMP mapped {} -> {}", endpoint_to_string(pmp->internal),
        endpoint_to_string(pmp->external));
    return *pmp;
  }
  if (auto upnp = try_upnp_igd(*gw, local_port, suggested, options, resource); upnp) {
    log(LogLevel::Debug, "portmapper: UPnP IGD mapped {} -> {}", endpoint_to_string(upnp->internal),
        endpoint_to_string(upnp->external));
    return *upnp;
  }
  return tl::unexpected(make_error(ErrorOpcode::IoFailure, "portmapper: no PCP, NAT-PMP, or UPnP IGD service found"));
}

void release_port_mapping(const PortMapping& mapping, const PortMapperOptions& options,
                          std::pmr::memory_resource* resource) {
  if (mapping.protocol == PortMapProtocol::None) {
    return;
  }
  if (mapping.protocol == PortMapProtocol::Pcp || mapping.protocol == PortMapProtocol::NatPmp) {
    const int raw_fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_UDP);
    if (raw_fd < 0) {
      return;
    }
    ScopedFd guard{dojio::FileDescriptor{raw_fd}};
    PmrVector<std::uint8_t> pkt = mapping.protocol == PortMapProtocol::Pcp
                                      ? build_pcp_map_request(mapping.internal.address, mapping.internal.port, 0U, 0U,
                                                              mapping.pcp_nonce, resource)
                                      : build_pmp_map_request(mapping.internal.port, 0U, 0U, resource);
    sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = htonl(mapping.gateway.address);
    dst.sin_port = htons(mapping.gateway.port);
    static_cast<void>(::sendto(raw_fd, pkt.data(), pkt.size(), MSG_DONTWAIT, reinterpret_cast<const sockaddr*>(&dst),
                               static_cast<socklen_t>(sizeof(dst))));
    return;
  }
  if (mapping.protocol == PortMapProtocol::UpnpIgd && !mapping.upnp_control_path.empty() &&
      !mapping.upnp_service_type.empty()) {
    const std::string del_args = fmt::format(
        "<NewRemoteHost></NewRemoteHost><NewExternalPort>{}</NewExternalPort><NewProtocol>UDP</NewProtocol>",
        mapping.external.port);
    static_cast<void>(send_upnp_soap(mapping.gateway, mapping.upnp_control_path, mapping.upnp_service_type,
                                     "DeletePortMapping", del_args, options.http_timeout));
  }
}

} // namespace tailpeer::detail
