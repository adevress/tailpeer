#include <tailpeer/services/send_recv.hpp>

#include <algorithm>
#include <chrono>
#include <memory>
#include <utility>

#include <dojio/operations.hpp>

namespace tailpeer::services::detail {
namespace {

using StreamPtr = std::shared_ptr<TcpStream>;

} // namespace

void send_stream_impl(dojio::RingEngine& ring, SendOptions options,
                      std::function<void(dojio::RingEngine&, Result<TransferStats>)> callback,
                      std::pmr::memory_resource* resource) {
  auto client_result = Client::create(ring, options.client, resource);
  if (!client_result) {
    callback(ring, tl::unexpected(client_result.error()));
    return;
  }
  auto client = std::shared_ptr<Client>(std::move(*client_result));
  auto dial = [client, options, callback = std::move(callback), resource](dojio::RingEngine& r,
                                                                          Result<TcpStream> stream_result) mutable {
    if (!stream_result) {
      callback(r, tl::unexpected(stream_result.error()));
      return;
    }
    auto stream = std::make_shared<TcpStream>(std::move(*stream_result));
    auto stats = std::make_shared<TransferStats>();
    auto read_next = std::make_shared<std::function<void()>>();
    *read_next = [client, options, callback, stream, stats, read_next, resource]() {
      auto buffer = PmrVector<std::byte>(64U * 1024U, resource);
      client->ring().submit(
          dojio::read(options.input_fd, std::move(buffer)),
          [client, options, callback, stream, stats,
           read_next](dojio::RingEngine& read_ring, dojio::Result<dojio::ReadResult<PmrVector<std::byte>>> result) {
            if (!result) {
              callback(read_ring, tl::unexpected(make_error(ErrorOpcode::IoFailure, "send read failed")));
              return;
            }
            if (result->size == 0) {
              stream->close_write([client, options, callback, stats](dojio::RingEngine& r2, Result<void>) {
                (void)r2;
                client->drain_tcp(options.drain_timeout,
                                  [callback, stats](dojio::RingEngine& r3, Result<void> drained) {
                                    if (!drained) {
                                      callback(r3, tl::unexpected(drained.error()));
                                      return;
                                    }
                                    callback(r3, *stats);
                                  });
              });
              return;
            }
            auto data = std::move(result->buffer);
            data.resize(static_cast<std::size_t>(result->size));
            stats->bytes += result->size;
            stream->write(std::move(data),
                          [read_next](dojio::RingEngine&, Result<dojio::WriteResult<PmrVector<std::byte>>> wr) {
                            if (!wr) {
                              return;
                            }
                            (*read_next)();
                          });
          });
    };
    (*read_next)();
  };
  client->dial_tcp_port(options.port, std::move(dial));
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
  auto server = std::shared_ptr<Server>(std::move(*server_result));
  auto stats = std::make_shared<TransferStats>();
  auto finished = std::make_shared<bool>(false);

  server->set_on_tcp(
      [server, options, stats, finished, callback, resource](dojio::RingEngine&, std::uint16_t, TcpStream stream) {
        auto stream_state = std::make_shared<TcpStream>(std::move(stream));
        auto read_next = std::make_shared<std::function<void()>>();
        *read_next = [server, options, stats, finished, callback, stream_state, read_next, resource]() {
          auto buffer = PmrVector<std::byte>(64U * 1024U, resource);
          stream_state->read(std::move(buffer), [server, options, stats, finished, callback, stream_state,
                                                 read_next](dojio::RingEngine& read_ring,
                                                            Result<dojio::ReadResult<PmrVector<std::byte>>> result) {
            if (!result) {
              if (!*finished) {
                *finished = true;
                callback(read_ring, tl::unexpected(result.error()));
              }
              return;
            }
            if (result->size == 0) {
              stream_state->close();
              if (!*finished) {
                *finished = true;
                callback(read_ring, *stats);
              }
              return;
            }
            auto data = std::move(result->buffer);
            data.resize(static_cast<std::size_t>(result->size));
            stats->bytes += result->size;
            server->ring().submit(
                dojio::write(options.output_fd, std::move(data)),
                [read_next](dojio::RingEngine&, dojio::Result<dojio::WriteResult<PmrVector<std::byte>>> wr) {
                  if (!wr) {
                    return;
                  }
                  (*read_next)();
                });
          });
        };
        (*read_next)();
      });

  server->start([server, on_listening](dojio::RingEngine& r, Result<Addr> addr) {
    on_listening(r, addr);
    (void)server;
  });
}

} // namespace tailpeer::services::detail
