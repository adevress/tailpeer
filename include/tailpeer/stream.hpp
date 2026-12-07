#pragma once

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <memory_resource>
#include <span>
#include <utility>

#include <dojio/dojio_memory.hpp>
#include <dojio/fd.hpp>
#include <dojio/operations.hpp>
#include <dojio/ring_engine.hpp>
#include <tailpeer/error.hpp>
#include <tailpeer/key.hpp>
#include <tailpeer/netstack.hpp>
#include <tailpeer/pmr.hpp>

namespace tailpeer {

namespace detail {

using ReadCallback = std::function<void(dojio::RingEngine&, Result<PmrVector<std::byte>>)>;
using WriteCallback = std::function<void(dojio::RingEngine&, Result<std::uint64_t>)>;
using CloseWriteCallback = std::function<void(dojio::RingEngine&, Result<void>)>;
class StreamState;
class UdpFlowState;

// Accept callbacks hand over dojio::SharedValue handles (never std::shared_ptr)
// per misc/DOJIO_USAGE_GUIDELINE.md rule #2.
using TcpAcceptCallback = std::function<void(dojio::RingEngine&, Result<dojio::SharedValue<StreamState>>)>;
using UdpAcceptCallback = std::function<void(dojio::RingEngine&, Result<dojio::SharedValue<UdpFlowState>>)>;

class StreamState {
public:
  virtual ~StreamState() = default;
  virtual dojio::OperationId read_bytes(PmrVector<std::byte> buffer, ReadCallback callback) = 0;
  virtual dojio::OperationId write_bytes(PmrVector<std::byte> bytes, WriteCallback callback) = 0;
  virtual void close_write(CloseWriteCallback callback) = 0;
  virtual void close() = 0;
  [[nodiscard]] virtual dojio::Ipv6Endpoint local_endpoint() const noexcept = 0;
  [[nodiscard]] virtual dojio::Ipv6Endpoint remote_endpoint() const noexcept = 0;
  [[nodiscard]] virtual NodePublic peer_key() const noexcept = 0;
};

class UdpFlowState {
public:
  virtual ~UdpFlowState() = default;
  virtual dojio::OperationId recv_datagram(PmrVector<std::byte> buffer, ReadCallback callback) = 0;
  virtual dojio::OperationId send_datagram(PmrVector<std::byte> bytes, WriteCallback callback) = 0;
  virtual void close() = 0;
  [[nodiscard]] virtual dojio::Ipv6Endpoint local_endpoint() const noexcept = 0;
  [[nodiscard]] virtual dojio::Ipv6Endpoint remote_endpoint() const noexcept = 0;
  [[nodiscard]] virtual NodePublic peer_key() const noexcept = 0;
};

class ListenerState {
public:
  virtual ~ListenerState() = default;
  virtual dojio::OperationId accept_tcp(TcpAcceptCallback callback) = 0;
  virtual dojio::OperationId accept_udp(UdpAcceptCallback callback) = 0;
  [[nodiscard]] virtual std::uint16_t port() const noexcept = 0;
  virtual void close() = 0;
};

} // namespace detail

/// Value-based handle to an active userspace TCP connection over the tunnel.
class TcpStream {
public:
  TcpStream() = default;
  explicit TcpStream(dojio::SharedValue<detail::StreamState> state) : state_(std::move(state)) {}

  template <dojio::BufferLike Buffer, typename Callback>
  dojio::OperationId read(Buffer buffer, Callback callback, std::pmr::memory_resource* resource = default_resource()) {
    if (!state_) {
      return dojio::k_invalid_operation_id;
    }
    const std::size_t capacity = buffer.size();
    auto initial = PmrVector<std::byte>(capacity, resource);
    return state_->read_bytes(
        std::move(initial), [buffer = std::move(buffer), callback = std::move(callback),
                             capacity](dojio::RingEngine& ring, Result<PmrVector<std::byte>> result) mutable {
          if (!result) {
            callback(ring, tl::unexpected(result.error()));
            return;
          }
          Buffer out = std::move(buffer);
          const std::size_t count = std::min(capacity, result->size());
          if (count > 0) {
            std::copy(result->begin(), result->begin() + static_cast<std::ptrdiff_t>(count), out.data());
          }
          callback(ring, dojio::ReadResult<Buffer>{std::move(out), static_cast<std::uint64_t>(count)});
        });
  }

  template <dojio::BufferLike Buffer, typename Callback>
  dojio::OperationId write(Buffer buffer, Callback callback, std::pmr::memory_resource* resource = default_resource()) {
    if (!state_) {
      return dojio::k_invalid_operation_id;
    }
    const std::size_t count = buffer.size();
    auto bytes = PmrVector<std::byte>(count, resource);
    if (count > 0) {
      std::copy(buffer.data(), buffer.data() + static_cast<std::ptrdiff_t>(count), bytes.begin());
    }
    return state_->write_bytes(std::move(bytes), [buffer = std::move(buffer), callback = std::move(callback), count](
                                                     dojio::RingEngine& ring, Result<std::uint64_t> result) mutable {
      if (!result) {
        callback(ring, tl::unexpected(result.error()));
        return;
      }
      callback(ring, dojio::WriteResult<Buffer>{std::move(buffer), *result});
    });
  }

  template <typename Callback> void close_write(Callback callback) {
    if (!state_) {
      return;
    }
    state_->close_write(std::move(callback));
  }

  void close();

  [[nodiscard]] dojio::Ipv6Endpoint local_endpoint() const noexcept;
  [[nodiscard]] dojio::Ipv6Endpoint remote_endpoint() const noexcept;
  [[nodiscard]] NodePublic peer_key() const noexcept;
  [[nodiscard]] bool valid() const noexcept { return static_cast<bool>(state_); }

private:
  dojio::SharedValue<detail::StreamState> state_;
};

/// Value-based handle to a connected userspace UDP flow over the tunnel.
class UdpFlow {
public:
  UdpFlow() = default;
  explicit UdpFlow(dojio::SharedValue<detail::UdpFlowState> state) : state_(std::move(state)) {}

  template <dojio::BufferLike Buffer, typename Callback>
  dojio::OperationId recv_datagram(Buffer buffer, Callback callback,
                                   std::pmr::memory_resource* resource = default_resource()) {
    if (!state_) {
      return dojio::k_invalid_operation_id;
    }
    const std::size_t capacity = buffer.size();
    auto initial = PmrVector<std::byte>(capacity, resource);
    return state_->recv_datagram(
        std::move(initial), [buffer = std::move(buffer), callback = std::move(callback),
                             capacity](dojio::RingEngine& ring, Result<PmrVector<std::byte>> result) mutable {
          if (!result) {
            callback(ring, tl::unexpected(result.error()));
            return;
          }
          Buffer out = std::move(buffer);
          const std::size_t count = std::min(capacity, result->size());
          if (count > 0) {
            std::copy(result->begin(), result->begin() + static_cast<std::ptrdiff_t>(count), out.data());
          }
          callback(ring, dojio::ReadResult<Buffer>{std::move(out), static_cast<std::uint64_t>(count)});
        });
  }

  template <dojio::BufferLike Buffer, typename Callback>
  dojio::OperationId send_datagram(Buffer buffer, Callback callback,
                                   std::pmr::memory_resource* resource = default_resource()) {
    if (!state_) {
      return dojio::k_invalid_operation_id;
    }
    const std::size_t count = buffer.size();
    auto bytes = PmrVector<std::byte>(count, resource);
    if (count > 0) {
      std::copy(buffer.data(), buffer.data() + static_cast<std::ptrdiff_t>(count), bytes.begin());
    }
    return state_->send_datagram(std::move(bytes), [buffer = std::move(buffer), callback = std::move(callback), count](
                                                       dojio::RingEngine& ring, Result<std::uint64_t> result) mutable {
      if (!result) {
        callback(ring, tl::unexpected(result.error()));
        return;
      }
      callback(ring, dojio::WriteResult<Buffer>{std::move(buffer), *result});
    });
  }

  void close();

  [[nodiscard]] dojio::Ipv6Endpoint local_endpoint() const noexcept;
  [[nodiscard]] dojio::Ipv6Endpoint remote_endpoint() const noexcept;
  [[nodiscard]] NodePublic peer_key() const noexcept;
  [[nodiscard]] bool valid() const noexcept { return static_cast<bool>(state_); }

private:
  dojio::SharedValue<detail::UdpFlowState> state_;
};

/// Async listener for TCP or UDP streams on a tunnel port.
class Listener {
public:
  Listener() = default;
  explicit Listener(dojio::SharedValue<detail::ListenerState> state) : state_(std::move(state)) {}

  template <typename Callback> dojio::OperationId accept_tcp(Callback callback) {
    if (!state_) {
      return dojio::k_invalid_operation_id;
    }
    return state_->accept_tcp(
        [callback = std::move(callback)](dojio::RingEngine& ring,
                                         Result<dojio::SharedValue<detail::StreamState>> result) mutable {
          if (!result) {
            callback(ring, tl::unexpected(result.error()));
            return;
          }
          callback(ring, TcpStream(std::move(*result)));
        });
  }

  template <typename Callback> dojio::OperationId accept_udp(Callback callback) {
    if (!state_) {
      return dojio::k_invalid_operation_id;
    }
    return state_->accept_udp(
        [callback = std::move(callback)](dojio::RingEngine& ring,
                                         Result<dojio::SharedValue<detail::UdpFlowState>> result) mutable {
          if (!result) {
            callback(ring, tl::unexpected(result.error()));
            return;
          }
          callback(ring, UdpFlow(std::move(*result)));
        });
  }

  [[nodiscard]] std::uint16_t port() const noexcept;
  void close();
  [[nodiscard]] bool valid() const noexcept { return static_cast<bool>(state_); }

private:
  dojio::SharedValue<detail::ListenerState> state_;
};

namespace detail {

/// Shared state of proxy_tcp_to_fd. It travels between the dojio completion
/// callbacks as a dojio::SharedValue captured by value — never a
/// std::shared_ptr and never a reference capture — per
/// misc/DOJIO_USAGE_GUIDELINE.md rules #1/#2; the loops resubmit through the
/// free functions below directly (no std::function), per rule #4.
template <typename CompletionCallback> struct ProxyState {
  dojio::RingEngine* ring = nullptr;
  TcpStream stream;
  dojio::FileDescriptor fd;
  CompletionCallback done;
  bool read_done = false;
  bool write_done = false;
  bool finished = false;
  std::pmr::memory_resource* resource = default_resource();
};

template <typename CompletionCallback> void proxy_finish(dojio::SharedValue<ProxyState<CompletionCallback>> state) {
  auto& s = *state;
  if (!s.finished && s.read_done && s.write_done) {
    s.finished = true;
    s.done(*s.ring, Result<void>{});
  }
}

template <typename CompletionCallback> void proxy_read_loop(dojio::SharedValue<ProxyState<CompletionCallback>> state) {
  auto buffer = PmrVector<std::byte>(16 * 1024, state->resource);
  state->stream.read(
      std::move(buffer), [state](dojio::RingEngine& r, Result<dojio::ReadResult<PmrVector<std::byte>>> result) {
        if (!result || result->size == 0) {
          state->read_done = true;
          proxy_finish(state);
          return;
        }
        auto data = std::move(result->buffer);
        data.resize(static_cast<std::size_t>(result->size));
        r.submit(dojio::write(state->fd, std::move(data)),
                 [state](dojio::RingEngine& r2, dojio::Result<dojio::WriteResult<PmrVector<std::byte>>> wr) {
                   if (!wr) {
                     state->read_done = true;
                     proxy_finish(state);
                     return;
                   }
                   proxy_read_loop(state);
                 });
      });
}

template <typename CompletionCallback> void proxy_write_loop(dojio::SharedValue<ProxyState<CompletionCallback>> state) {
  auto buffer = PmrVector<std::byte>(16 * 1024, state->resource);
  state->ring->submit(dojio::read(state->fd, std::move(buffer)),
                      [state](dojio::RingEngine& r, dojio::Result<dojio::ReadResult<PmrVector<std::byte>>> result) {
                        if (!result || result->size == 0) {
                          state->stream.close_write([state](dojio::RingEngine&, Result<void>) {
                            state->write_done = true;
                            proxy_finish(state);
                          });
                          return;
                        }
                        auto data = std::move(result->buffer);
                        data.resize(static_cast<std::size_t>(result->size));
                        state->stream.write(
                            std::move(data),
                            [state](dojio::RingEngine&, Result<dojio::WriteResult<PmrVector<std::byte>>> wr) {
                              if (!wr) {
                                state->write_done = true;
                                proxy_finish(state);
                                return;
                              }
                              proxy_write_loop(state);
                            });
                      });
}

} // namespace detail

/// Bidirectional async proxy between a tunnel TcpStream and a local OS fd.
template <typename CompletionCallback>
void proxy_tcp_to_fd(dojio::RingEngine& ring, TcpStream tunnel_stream, dojio::FileDescriptor os_fd,
                     CompletionCallback on_done, std::pmr::memory_resource* resource = default_resource()) {
  auto state = dojio::SharedValue<detail::ProxyState<CompletionCallback>>::make(resource);
  state->ring = &ring;
  state->stream = std::move(tunnel_stream);
  state->fd = os_fd;
  state->done = std::move(on_done);
  state->resource = resource;
  detail::proxy_read_loop(state);
  detail::proxy_write_loop(state);
}

} // namespace tailpeer
