#pragma once

/// Direct-style stdin/stdout stream pipe over a tunnel TCP stream.

#include <chrono>
#include <cstdint>
#include <memory_resource>

#include <dojio/dojio_memory.hpp>
#include <dojio/fd.hpp>

#include <tailpeer/client.hpp>
#include <tailpeer/error.hpp>
#include <tailpeer/server.hpp>

namespace tailpeer::services {

inline constexpr std::uint16_t k_default_send_recv_port = 1;
inline constexpr auto k_default_drain_timeout = std::chrono::seconds{5};

struct SendOptions {
  std::uint16_t port = k_default_send_recv_port;
  dojio::FileDescriptor input_fd{0};
  std::chrono::nanoseconds drain_timeout = k_default_drain_timeout;
};

struct RecvOptions {
  dojio::FileDescriptor output_fd{1};
  bool close_output_on_eof = false;
  std::chrono::nanoseconds drain_timeout = k_default_drain_timeout;
};

struct TransferStats {
  std::uint64_t bytes = 0;
};

/// Reads from options.input_fd and streams it to the server over client,
/// half-closing with FIN at EOF and draining the tunnel.
[[nodiscard]] Result<TransferStats> send_stream(Client& client, const SendOptions& options = {});

/// Accepts one incoming stream on server (port 1), writes it to
/// options.output_fd and drains the tunnel.
[[nodiscard]] Result<TransferStats> recv_stream(Server& server, const RecvOptions& options = {});

} // namespace tailpeer::services
