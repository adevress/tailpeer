#include <tailpeer/services/send_recv.hpp>

#include <cstddef>
#include <span>
#include <utility>

#include <dojio/fiber.hpp>
#include <dojio/operations.hpp>

#include "net_util.hpp"

namespace tailpeer::services {
namespace {

constexpr std::size_t k_transfer_chunk = 64U * 1024U;

} // namespace

Result<TransferStats> send_stream(Client& client, const SendOptions& options) {
  auto dialed = client.dial_tcp_port(options.port);
  if (!dialed) {
    return tl::unexpected(dialed.error());
  }
  TcpStream stream = std::move(*dialed);
  TransferStats stats{};
  for (;;) {
    auto chunk = dojio::effio::read(options.input_fd, PmrVector<std::byte>(k_transfer_chunk, default_resource()));
    if (!chunk) {
      return tl::unexpected(detail::from_dojio_error(chunk.error(), "cannot read the input"));
    }
    if (chunk->size == 0U) {
      break;
    }
    const auto bytes = std::span<const std::byte>(chunk->buffer.data(), static_cast<std::size_t>(chunk->size));
    if (auto written = stream.write(bytes); !written) {
      return tl::unexpected(written.error());
    }
    stats.bytes += chunk->size;
  }
  // FIN tells the peer the input reached EOF, then wait for the tunnel streams
  // to drain so the last bytes are not dropped when the client goes away.
  if (auto closed = stream.close_write(); !closed) {
    return tl::unexpected(closed.error());
  }
  if (auto drained = client.drain_tcp(options.drain_timeout); !drained) {
    return tl::unexpected(drained.error());
  }
  return stats;
}

Result<TransferStats> recv_stream(Server& server, const RecvOptions& options) {
  auto listener = server.listen_tcp(k_default_send_recv_port);
  if (!listener) {
    return tl::unexpected(listener.error());
  }
  auto accepted = listener->accept_tcp();
  if (!accepted) {
    return tl::unexpected(accepted.error());
  }
  TcpStream stream = std::move(*accepted);
  PmrVector<std::byte> buffer(k_transfer_chunk, default_resource());
  TransferStats stats{};
  for (;;) {
    auto chunk = stream.read(std::span<std::byte>(buffer.data(), buffer.size()));
    if (!chunk) {
      return tl::unexpected(chunk.error());
    }
    if (*chunk == 0U) {
      break;
    }
    const auto bytes = std::span<const std::byte>(buffer.data(), static_cast<std::size_t>(*chunk));
    if (auto written = detail::file_write_all(options.output_fd, bytes); !written) {
      return tl::unexpected(written.error());
    }
    stats.bytes += *chunk;
  }
  // Nothing more travels back on the pipe: abort the stream so the peer stops
  // draining and the server can observe the tunnel emptying.
  stream.close();
  if (options.close_output_on_eof && options.output_fd) {
    if (auto closed = dojio::effio::close(options.output_fd); !closed) {
      return tl::unexpected(detail::from_dojio_error(closed.error(), "cannot close the output"));
    }
  }
  if (auto drained = server.drain_tcp(options.drain_timeout); !drained) {
    return tl::unexpected(drained.error());
  }
  return stats;
}

} // namespace tailpeer::services
