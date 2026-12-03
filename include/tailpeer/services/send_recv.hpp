#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory_resource>

#include <dojio/fd.hpp>
#include <dojio/ring_engine.hpp>
#include <tailpeer/addr.hpp>
#include <tailpeer/client.hpp>
#include <tailpeer/error.hpp>
#include <tailpeer/pmr.hpp>
#include <tailpeer/server.hpp>

namespace tailpeer::services {

inline constexpr std::uint16_t k_default_send_recv_port = 1;
inline constexpr auto k_default_drain_timeout = std::chrono::seconds{5};

struct SendOptions {
  ClientOptions client;
  std::uint16_t port = k_default_send_recv_port;
  dojio::FileDescriptor input_fd{0};
  std::chrono::nanoseconds drain_timeout = k_default_drain_timeout;
};

struct RecvOptions {
  ServerOptions server;
  dojio::FileDescriptor output_fd{1};
  bool close_output_on_eof = false;
  std::chrono::nanoseconds drain_timeout = k_default_drain_timeout;
};

struct TransferStats {
  std::uint64_t bytes = 0;
};

namespace detail {
void send_stream_impl(dojio::RingEngine& ring, SendOptions options,
                      std::function<void(dojio::RingEngine&, Result<TransferStats>)> callback,
                      std::pmr::memory_resource* resource = default_resource());
void recv_stream_impl(dojio::RingEngine& ring, RecvOptions options,
                      std::function<void(dojio::RingEngine&, Result<Addr>)> on_listening,
                      std::function<void(dojio::RingEngine&, Result<TransferStats>)> callback,
                      std::pmr::memory_resource* resource = default_resource());
} // namespace detail

/// Reads from options.input_fd and streams to the remote server, half-closing
/// with a TCP FIN at EOF and draining the tunnel before completing.
template <typename Callback>
void send_stream(dojio::RingEngine& ring, SendOptions options, Callback callback,
                 std::pmr::memory_resource* resource = default_resource()) {
  detail::send_stream_impl(ring, std::move(options),
                           std::function<void(dojio::RingEngine&, Result<TransferStats>)>(std::move(callback)),
                           resource);
}

/// Starts a server, reports its address through on_listening, accepts one
/// incoming stream, writes it to options.output_fd and drains the tunnel.
template <typename OnListening, typename Callback>
void recv_stream(dojio::RingEngine& ring, RecvOptions options, OnListening on_listening, Callback callback,
                 std::pmr::memory_resource* resource = default_resource()) {
  detail::recv_stream_impl(ring, std::move(options),
                           std::function<void(dojio::RingEngine&, Result<Addr>)>(std::move(on_listening)),
                           std::function<void(dojio::RingEngine&, Result<TransferStats>)>(std::move(callback)),
                           resource);
}

} // namespace tailpeer::services
