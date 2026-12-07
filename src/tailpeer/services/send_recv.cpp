#include <tailpeer/services/send_recv.hpp>

#include <algorithm>
#include <chrono>
#include <memory>
#include <utility>

#include <dojio/dojio_memory.hpp>
#include <dojio/operations.hpp>

namespace tailpeer::services::detail {
namespace {

/// Shared state for one send_stream transfer. It travels between the dojio
/// completion callbacks as a dojio::SharedValue captured by value — never a
/// std::shared_ptr and never a reference capture — per
/// misc/DOJIO_USAGE_GUIDELINE.md rules #1/#2; the read loop resubmits through
/// the free function send_read_next directly (no std::function), per rule #4.
struct SendState {
  dojio::RingEngine* ring = nullptr;
  std::unique_ptr<Client> client;
  SendOptions options;
  std::function<void(dojio::RingEngine&, Result<TransferStats>)> callback;
  TcpStream stream;
  dojio::SharedValue<TransferStats> stats;
  std::pmr::memory_resource* resource = nullptr;
};

void send_read_next(dojio::SharedValue<SendState> state) {
  auto buffer = PmrVector<std::byte>(64U * 1024U, state->resource);
  state->ring->submit(
      dojio::read(state->options.input_fd, std::move(buffer)),
      [state](dojio::RingEngine& read_ring, dojio::Result<dojio::ReadResult<PmrVector<std::byte>>> result) {
        if (!result) {
          state->callback(read_ring, tl::unexpected(make_error(ErrorOpcode::IoFailure, "send read failed")));
          return;
        }
        if (result->size == 0) {
          state->stream.close_write([state](dojio::RingEngine&, Result<void>) {
            state->client->drain_tcp(state->options.drain_timeout,
                                     [state](dojio::RingEngine& r3, Result<void> drained) {
                                       if (!drained) {
                                         state->callback(r3, tl::unexpected(drained.error()));
                                         return;
                                       }
                                       state->callback(r3, *state->stats);
                                     });
          });
          return;
        }
        auto data = std::move(result->buffer);
        data.resize(static_cast<std::size_t>(result->size));
        state->stats->bytes += result->size;
        state->stream.write(std::move(data),
                            [state](dojio::RingEngine&, Result<dojio::WriteResult<PmrVector<std::byte>>> wr) {
                              if (!wr) {
                                return;
                              }
                              send_read_next(state);
                            });
      });
}

/// Shared state for one recv_stream transfer (one accepted connection).
struct RecvConnState {
  dojio::RingEngine* ring = nullptr;
  Server* server = nullptr; // owned by RecvState
  RecvOptions options;
  std::function<void(dojio::RingEngine&, Result<TransferStats>)> callback;
  dojio::SharedValue<TransferStats> stats;
  dojio::SharedValue<bool> finished;
  TcpStream stream;
  std::pmr::memory_resource* resource = nullptr;
};

void recv_read_next(dojio::SharedValue<RecvConnState> state) {
  auto buffer = PmrVector<std::byte>(64U * 1024U, state->resource);
  state->stream.read(
      std::move(buffer), [state](dojio::RingEngine& read_ring, Result<dojio::ReadResult<PmrVector<std::byte>>> result) {
        if (!result) {
          if (!*state->finished) {
            *state->finished = true;
            state->callback(read_ring, tl::unexpected(result.error()));
          }
          return;
        }
        if (result->size == 0) {
          state->stream.close();
          if (!*state->finished) {
            *state->finished = true;
            state->callback(read_ring, *state->stats);
          }
          return;
        }
        auto data = std::move(result->buffer);
        data.resize(static_cast<std::size_t>(result->size));
        state->stats->bytes += result->size;
        state->ring->submit(dojio::write(state->options.output_fd, std::move(data)),
                            [state](dojio::RingEngine&, dojio::Result<dojio::WriteResult<PmrVector<std::byte>>> wr) {
                              if (!wr) {
                                return;
                              }
                              recv_read_next(state);
                            });
      });
}

/// Shared state for the recv_stream server side.
struct RecvState {
  dojio::RingEngine* ring = nullptr;
  std::unique_ptr<Server> server;
  RecvOptions options;
  std::function<void(dojio::RingEngine&, Result<Addr>)> on_listening;
  std::function<void(dojio::RingEngine&, Result<TransferStats>)> callback;
  dojio::SharedValue<TransferStats> stats;
  dojio::SharedValue<bool> finished;
  std::pmr::memory_resource* resource = nullptr;
};

} // namespace

void send_stream_impl(dojio::RingEngine& ring, SendOptions options,
                      std::function<void(dojio::RingEngine&, Result<TransferStats>)> callback,
                      std::pmr::memory_resource* resource) {
  auto client_result = Client::create(ring, options.client, resource);
  if (!client_result) {
    callback(ring, tl::unexpected(client_result.error()));
    return;
  }
  auto state = dojio::SharedValue<SendState>::make(resource);
  state->ring = &ring;
  state->client = std::move(*client_result);
  state->options = std::move(options);
  state->callback = std::move(callback);
  state->stats = dojio::SharedValue<TransferStats>::make(resource);
  state->resource = resource;
  state->client->dial_tcp_port(state->options.port,
                               [state](dojio::RingEngine& r, Result<TcpStream> stream_result) mutable {
                                 if (!stream_result) {
                                   state->callback(r, tl::unexpected(stream_result.error()));
                                   return;
                                 }
                                 state->stream = std::move(*stream_result);
                                 send_read_next(state);
                               });
}

void recv_stream_impl(dojio::RingEngine& ring, RecvOptions options,
                      std::function<void(dojio::RingEngine&, Result<Addr>)> on_listening,
                      std::function<void(dojio::RingEngine&, Result<TransferStats>)> callback,
                      std::pmr::memory_resource* resource) {
  auto server_result = Server::create(ring, options.server, resource);
  if (!server_result) {
    callback(ring, tl::unexpected(server_result.error()));
    return;
  }
  auto state = dojio::SharedValue<RecvState>::make(resource);
  state->ring = &ring;
  state->server = std::move(*server_result);
  state->options = std::move(options);
  state->on_listening = std::move(on_listening);
  state->callback = std::move(callback);
  state->stats = dojio::SharedValue<TransferStats>::make(resource);
  state->finished = dojio::SharedValue<bool>::make(resource, false);
  state->resource = resource;

  state->server->set_on_tcp([state](dojio::RingEngine&, std::uint16_t, TcpStream stream) {
    auto conn = dojio::SharedValue<RecvConnState>::make(state->resource);
    conn->ring = state->ring;
    conn->server = state->server.get();
    conn->options = state->options;
    conn->callback = state->callback;
    conn->stats = state->stats;
    conn->finished = state->finished;
    conn->stream = std::move(stream);
    conn->resource = state->resource;
    recv_read_next(conn);
  });

  state->server->start([state](dojio::RingEngine& r, Result<Addr> addr) { state->on_listening(r, addr); });
}

} // namespace tailpeer::services::detail
