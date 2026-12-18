#pragma once

/// Direct-style tunnel stream, datagram flow and listener handles.
///
/// Every operation is an ordinary blocking-looking function called from inside
/// a dojio::effio fiber: it parks the calling fiber on the scheduler until the
/// operation completes and returns the result by value. There is no callback
/// and no continuation in this API.

#include <cstddef>
#include <cstdint>
#include <memory_resource>
#include <span>

#include <dojio/dojio_memory.hpp>
#include <dojio/socket.hpp>

#include <tailpeer/error.hpp>
#include <tailpeer/key.hpp>
#include <tailpeer/pmr.hpp>

namespace tailpeer {

namespace detail {
class StreamState;
class UdpFlowState;
class ListenerState;
} // namespace detail

/// Move-only handle to an active userspace TCP connection over the tunnel.
class TcpStream {
public:
  TcpStream() noexcept = default;
  explicit TcpStream(dojio::SharedValue<detail::StreamState> state) noexcept : state_(std::move(state)) {}
  TcpStream(TcpStream&&) noexcept = default;
  TcpStream& operator=(TcpStream&&) noexcept = default;
  TcpStream(const TcpStream&) = delete;
  TcpStream& operator=(const TcpStream&) = delete;

  /// Reads up to buffer.size() bytes, suspending the calling fiber until data
  /// is available, EOF is reached, or the stream fails. Returns the byte count
  /// (0 on EOF).
  [[nodiscard]] Result<std::uint64_t> read(std::span<std::byte> buffer);

  /// Reads up to max_bytes into a new PmrVector; an empty result means EOF.
  [[nodiscard]] Result<PmrVector<std::byte>> read_some(std::uint64_t max_bytes,
                                                       std::pmr::memory_resource* resource = default_resource());

  /// Writes all bytes, suspending the calling fiber for flow control / I/O.
  [[nodiscard]] Result<void> write(std::span<const std::byte> bytes);

  /// Half-closes the stream (FIN); the peer observes EOF after the data.
  [[nodiscard]] Result<void> close_write();

  /// Aborts the connection (Reset).
  void close();

  [[nodiscard]] dojio::Ipv6Endpoint local_endpoint() const noexcept;
  [[nodiscard]] dojio::Ipv6Endpoint remote_endpoint() const noexcept;
  [[nodiscard]] NodePublic peer_key() const noexcept;
  [[nodiscard]] bool valid() const noexcept { return static_cast<bool>(state_); }

private:
  dojio::SharedValue<detail::StreamState> state_;
};

/// Move-only handle to a connected userspace UDP flow over the tunnel.
class UdpFlow {
public:
  UdpFlow() noexcept = default;
  explicit UdpFlow(dojio::SharedValue<detail::UdpFlowState> state) noexcept : state_(std::move(state)) {}
  UdpFlow(UdpFlow&&) noexcept = default;
  UdpFlow& operator=(UdpFlow&&) noexcept = default;
  UdpFlow(const UdpFlow&) = delete;
  UdpFlow& operator=(const UdpFlow&) = delete;

  /// Receives one datagram (truncated to buffer.size()) into buffer; returns
  /// its size. Suspends until a datagram arrives or the flow fails.
  [[nodiscard]] Result<std::uint64_t> receive(std::span<std::byte> buffer);

  /// Convenience owning datagram receive.
  [[nodiscard]] Result<PmrVector<std::byte>> receive_some(std::uint64_t max_bytes,
                                                          std::pmr::memory_resource* resource = default_resource());

  /// Sends one datagram; rejects payloads over the tunnel MTU.
  [[nodiscard]] Result<void> send(std::span<const std::byte> bytes);

  void close();

  [[nodiscard]] dojio::Ipv6Endpoint local_endpoint() const noexcept;
  [[nodiscard]] dojio::Ipv6Endpoint remote_endpoint() const noexcept;
  [[nodiscard]] NodePublic peer_key() const noexcept;
  [[nodiscard]] bool valid() const noexcept { return static_cast<bool>(state_); }

private:
  dojio::SharedValue<detail::UdpFlowState> state_;
};

/// Move-only listener for incoming tunnel TCP streams or UDP flows on one port.
class Listener {
public:
  Listener() noexcept = default;
  explicit Listener(dojio::SharedValue<detail::ListenerState> state) noexcept : state_(std::move(state)) {}
  Listener(Listener&&) noexcept = default;
  Listener& operator=(Listener&&) noexcept = default;
  Listener(const Listener&) = delete;
  Listener& operator=(const Listener&) = delete;

  /// Suspends until a remote peer opens a TCP stream to this listener's port.
  [[nodiscard]] Result<TcpStream> accept_tcp();

  /// Suspends until a remote peer opens a UDP flow to this listener's port.
  [[nodiscard]] Result<UdpFlow> accept_udp();

  [[nodiscard]] std::uint16_t port() const noexcept;
  void close();
  [[nodiscard]] bool valid() const noexcept { return static_cast<bool>(state_); }

private:
  dojio::SharedValue<detail::ListenerState> state_;
};

namespace detail {

/// Direct-style backend of TcpStream (implemented by the tunnel module).
class StreamState {
public:
  virtual ~StreamState() = default;
  [[nodiscard]] virtual Result<std::uint64_t> read(std::span<std::byte> buffer) = 0;
  [[nodiscard]] virtual Result<void> write(std::span<const std::byte> bytes) = 0;
  [[nodiscard]] virtual Result<void> close_write() = 0;
  virtual void close() = 0;
  [[nodiscard]] virtual dojio::Ipv6Endpoint local_endpoint() const noexcept = 0;
  [[nodiscard]] virtual dojio::Ipv6Endpoint remote_endpoint() const noexcept = 0;
  [[nodiscard]] virtual NodePublic peer_key() const noexcept = 0;
};

/// Direct-style backend of UdpFlow.
class UdpFlowState {
public:
  virtual ~UdpFlowState() = default;
  [[nodiscard]] virtual Result<std::uint64_t> receive(std::span<std::byte> buffer) = 0;
  [[nodiscard]] virtual Result<void> send(std::span<const std::byte> bytes) = 0;
  virtual void close() = 0;
  [[nodiscard]] virtual dojio::Ipv6Endpoint local_endpoint() const noexcept = 0;
  [[nodiscard]] virtual dojio::Ipv6Endpoint remote_endpoint() const noexcept = 0;
  [[nodiscard]] virtual NodePublic peer_key() const noexcept = 0;
};

/// Direct-style backend of Listener.
class ListenerState {
public:
  virtual ~ListenerState() = default;
  [[nodiscard]] virtual Result<TcpStream> accept_tcp() = 0;
  [[nodiscard]] virtual Result<UdpFlow> accept_udp() = 0;
  [[nodiscard]] virtual std::uint16_t port() const noexcept = 0;
  virtual void close() = 0;
};

} // namespace detail

} // namespace tailpeer
