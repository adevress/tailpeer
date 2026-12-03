#pragma once

#include <array>
#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <memory_resource>
#include <optional>
#include <span>
#include <string>

#include <dojio/fd.hpp>
#include <dojio/ring_engine.hpp>

#include <tailpeer/addr.hpp>
#include <tailpeer/derp_frame.hpp>
#include <tailpeer/disco.hpp>
#include <tailpeer/error.hpp>
#include <tailpeer/key.hpp>
#include <tailpeer/magicsock.hpp>
#include <tailpeer/meow.hpp>
#include <tailpeer/pmr.hpp>
#include <tailpeer/stream.hpp>

namespace tailpeer::detail {

enum class TunnelFrameType : std::uint8_t {
  OpenTcp = 1,
  OpenTcpForward = 2,
  OpenUdp = 3,
  OpenUdpForward = 4,
  Data = 5,
  Fin = 6,
  Reset = 7,
  Datagram = 8,
  CloseUdp = 9,
};

struct TunnelFrame {
  TunnelFrame() = default;
  explicit TunnelFrame(std::pmr::memory_resource* resource) : payload(resource) {}

  TunnelFrameType type = TunnelFrameType::Data;
  std::uint32_t id = 0;
  PmrVector<std::uint8_t> payload;
};

[[nodiscard]] PmrVector<std::uint8_t> encode_tunnel_frame(TunnelFrameType type, std::uint32_t id,
                                                          std::span<const std::uint8_t> payload,
                                                          std::pmr::memory_resource* resource = default_resource());
[[nodiscard]] inline PmrVector<std::uint8_t>
encode_tunnel_frame(const TunnelFrame& frame, std::pmr::memory_resource* resource = default_resource()) {
  return encode_tunnel_frame(frame.type, frame.id, frame.payload, resource);
}
[[nodiscard]] Result<TunnelFrame> decode_tunnel_frame(std::span<const std::uint8_t> bytes,
                                                      std::pmr::memory_resource* resource = default_resource());

class AsyncConnection;
class DerpConnection;
class TunnelSession;
class TunnelStream;
class TunnelUdpFlow;
class TunnelListener;

/// A raw framed TCP connection driven by dojio.
class AsyncConnection : public std::enable_shared_from_this<AsyncConnection> {
public:
  using FrameHandler = std::function<void(std::shared_ptr<AsyncConnection>, DerpFrame)>;
  using CloseHandler = std::function<void(std::shared_ptr<AsyncConnection>)>;

  AsyncConnection(dojio::RingEngine& ring, dojio::FileDescriptor fd, FrameHandler on_frame, CloseHandler on_close,
                  std::pmr::memory_resource* resource = default_resource());
  ~AsyncConnection();

  void start();
  void send_frame(DerpFrameType type, PmrVector<std::uint8_t> payload);
  void close();
  [[nodiscard]] bool closed() const noexcept { return closed_; }

private:
  friend class DerpConnection;

  void read_loop();
  void write_loop();
  void fail();

  dojio::RingEngine& ring_;
  dojio::FileDescriptor fd_;
  std::pmr::memory_resource* resource_;
  FrameHandler on_frame_;
  CloseHandler on_close_;
  DerpFrameParser parser_;
  PmrDeque<PmrVector<std::uint8_t>> write_queue_;
  bool closed_ = false;
  bool writing_ = false;
};

/// DERP handshake + packet framing on top of AsyncConnection.
class DerpConnection : public std::enable_shared_from_this<DerpConnection> {
public:
  using ReadyHandler = std::function<void(std::shared_ptr<DerpConnection>, NodePublic)>;
  using PacketHandler = std::function<void(std::shared_ptr<DerpConnection>, PmrVector<std::uint8_t>)>;
  using MeowedHandler = std::function<void(std::shared_ptr<DerpConnection>)>;
  using MeowHandler = std::function<void(std::shared_ptr<DerpConnection>, MeowPing)>;
  using CloseHandler = std::function<void(std::shared_ptr<DerpConnection>)>;

  DerpConnection(dojio::RingEngine& ring, std::shared_ptr<AsyncConnection> connection, bool is_server,
                 NodePrivate local_key, NodePublic expected_remote, PresharedKey psk,
                 std::pmr::memory_resource* resource = default_resource());
  ~DerpConnection();

  void start();
  void send_packet(PmrVector<std::uint8_t> payload);
  void send_ping(std::array<std::uint8_t, 8> payload);
  void close();

  void set_ready_handler(ReadyHandler handler) { on_ready_ = std::move(handler); }
  void set_packet_handler(PacketHandler handler) { on_packet_ = std::move(handler); }
  void set_meowed_handler(MeowedHandler handler) { on_meowed_ = std::move(handler); }
  void set_meow_handler(MeowHandler handler) { on_meow_ = std::move(handler); }
  void set_close_handler(CloseHandler handler) { on_close_ = std::move(handler); }

  [[nodiscard]] bool ready() const noexcept { return ready_; }
  [[nodiscard]] NodePublic remote_key() const noexcept { return remote_key_; }
  [[nodiscard]] NodePublic local_key() const noexcept { return local_key_.public_key(); }
  [[nodiscard]] bool is_server() const noexcept { return is_server_; }

private:
  void handle_frame(DerpFrame frame);
  void send_meowed();

  dojio::RingEngine& ring_;
  std::pmr::memory_resource* resource_;
  std::shared_ptr<AsyncConnection> connection_;
  bool is_server_ = false;
  NodePrivate local_key_;
  NodePublic expected_remote_;
  PresharedKey psk_;
  NodePublic remote_key_;
  bool ready_ = false;
  ReadyHandler on_ready_;
  PacketHandler on_packet_;
  MeowedHandler on_meowed_;
  MeowHandler on_meow_;
  CloseHandler on_close_;
};

/// Abstract packet transport for a tunnel session: the same AEAD-framed tunnel
/// packets are carried either by the DERP control channel or by magicsock's
/// direct UDP path (instructions/udp-hole-punching.md §F.1), so path promotion is
/// seamless.
class PacketTransport {
public:
  virtual ~PacketTransport() = default;
  virtual void send_packet(PmrVector<std::uint8_t> payload) = 0;
  virtual void close() {}
};

/// PacketTransport over the DERP relay connection (control channel + fallback).
class DerpTransport : public PacketTransport {
public:
  explicit DerpTransport(std::shared_ptr<DerpConnection> connection) : connection_(std::move(connection)) {}
  void send_packet(PmrVector<std::uint8_t> payload) override {
    if (connection_) {
      connection_->send_packet(std::move(payload));
    }
  }
  void close() override {
    if (connection_) {
      connection_->close();
    }
  }
  [[nodiscard]] std::shared_ptr<DerpConnection> connection() const noexcept { return connection_; }

private:
  std::shared_ptr<DerpConnection> connection_;
};

/// PacketTransport over magicsock: direct UDP when the path is active, DERP
/// fallback otherwise (the path-selection rule lives in Magicsock::send_packet).
class MagicsockTransport : public PacketTransport {
public:
  MagicsockTransport(MagicsockPtr magicsock, NodePublic peer) : magicsock_(std::move(magicsock)), peer_(peer) {}
  void send_packet(PmrVector<std::uint8_t> payload) override {
    if (auto ms = magicsock_) {
      ms->send_packet(peer_, std::move(payload));
    }
  }
  void close() override {}
  [[nodiscard]] MagicsockPtr magicsock() const noexcept { return magicsock_; }
  [[nodiscard]] NodePublic peer() const noexcept { return peer_; }

private:
  MagicsockPtr magicsock_;
  NodePublic peer_;
};

/// A tunnel session multiplexes streams and datagrams over a PacketTransport.
class TunnelSession : public std::enable_shared_from_this<TunnelSession> {
public:
  using TcpHandler = std::function<void(std::uint16_t, class TcpStream)>;
  using UdpHandler = std::function<void(std::uint16_t, class UdpFlow)>;
  using TcpForwardHandler = std::function<void(IpEndpoint, class TcpStream)>;
  using UdpForwardHandler = std::function<void(IpEndpoint, class UdpFlow)>;

  TunnelSession(dojio::RingEngine& ring, std::shared_ptr<DerpConnection> connection, NodePublic local_key,
                NodePublic remote_key, PresharedKey psk, std::pmr::memory_resource* resource = default_resource());
  TunnelSession(dojio::RingEngine& ring, std::shared_ptr<PacketTransport> transport, NodePublic local_key,
                NodePublic remote_key, PresharedKey psk, std::pmr::memory_resource* resource = default_resource());
  ~TunnelSession();

  void set_handlers(TcpHandler on_tcp, UdpHandler on_udp, TcpForwardHandler on_tcp_forward,
                    UdpForwardHandler on_udp_forward);
  void register_listener(std::uint16_t port, std::shared_ptr<TunnelListener> listener);
  void unregister_listener(std::uint16_t port);

  Result<class TcpStream> open_tcp(std::uint16_t port);
  Result<class TcpStream> open_tcp_forward(IpEndpoint endpoint);
  Result<class UdpFlow> open_udp(std::uint16_t port);
  Result<class UdpFlow> open_udp_forward(IpEndpoint endpoint);

  void handle_payload(PmrVector<std::uint8_t> payload);
  void send_frame(const TunnelFrame& frame);
  void close();

  [[nodiscard]] dojio::RingEngine& ring() noexcept { return ring_; }
  [[nodiscard]] NodePublic local_key() const noexcept { return local_key_; }
  [[nodiscard]] NodePublic remote_key() const noexcept { return remote_key_; }
  [[nodiscard]] dojio::Ipv6Endpoint local_ula() const noexcept { return tc_addr_for_key(local_key_); }
  [[nodiscard]] dojio::Ipv6Endpoint remote_ula() const noexcept { return tc_addr_for_key(remote_key_); }
  [[nodiscard]] bool closed() const noexcept { return closed_; }
  [[nodiscard]] std::size_t active_streams() const noexcept { return streams_.size(); }
  [[nodiscard]] std::size_t active_flows() const noexcept { return flows_.size(); }
  [[nodiscard]] std::shared_ptr<PacketTransport> transport() const noexcept { return transport_; }

private:
  friend class TunnelStream;
  friend class TunnelUdpFlow;
  friend class TunnelListener;

  void send_data(std::uint32_t id, std::span<const std::uint8_t> bytes);
  void send_fin(std::uint32_t id);
  void send_reset(std::uint32_t id);
  void send_datagram(std::uint32_t id, std::span<const std::uint8_t> bytes);
  void send_close_udp(std::uint32_t id);
  void send_wire(PmrVector<std::uint8_t> bytes);
  std::uint32_t next_id();

  dojio::RingEngine& ring_;
  std::pmr::memory_resource* resource_;
  std::shared_ptr<PacketTransport> transport_;
  NodePublic local_key_;
  NodePublic remote_key_;
  PresharedKey psk_;
  bool closed_ = false;
  std::uint32_t next_id_ = 1;
  std::uint64_t send_counter_ = 0;
  std::uint64_t recv_counter_ = 0;
  PmrMap<std::uint32_t, std::shared_ptr<TunnelStream>> streams_;
  PmrMap<std::uint32_t, std::shared_ptr<TunnelUdpFlow>> flows_;
  PmrMap<std::uint16_t, std::shared_ptr<TunnelListener>> listeners_;
  TcpHandler on_tcp_;
  UdpHandler on_udp_;
  TcpForwardHandler on_tcp_forward_;
  UdpForwardHandler on_udp_forward_;
};

class TunnelStream : public detail::StreamState {
public:
  TunnelStream(dojio::RingEngine& ring, std::shared_ptr<TunnelSession> session, std::uint32_t id,
               dojio::Ipv6Endpoint local, dojio::Ipv6Endpoint remote, NodePublic peer,
               std::pmr::memory_resource* resource = default_resource());
  ~TunnelStream() override = default;

  dojio::OperationId read_bytes(PmrVector<std::byte> buffer, ReadCallback callback) override;
  dojio::OperationId write_bytes(PmrVector<std::byte> bytes, WriteCallback callback) override;
  void close_write(CloseWriteCallback callback) override;
  void close() override;
  [[nodiscard]] dojio::Ipv6Endpoint local_endpoint() const noexcept override { return local_; }
  [[nodiscard]] dojio::Ipv6Endpoint remote_endpoint() const noexcept override { return remote_; }
  [[nodiscard]] NodePublic peer_key() const noexcept override { return peer_; }

  void on_data(std::span<const std::uint8_t> bytes);
  void on_fin();
  void on_reset();
  [[nodiscard]] std::uint32_t id() const noexcept { return id_; }

private:
  void satisfy_read();
  void fail_pending(ErrorOpcode opcode);

  dojio::RingEngine& ring_;
  std::pmr::memory_resource* resource_;
  std::weak_ptr<TunnelSession> session_;
  std::uint32_t id_ = 0;
  dojio::Ipv6Endpoint local_{};
  dojio::Ipv6Endpoint remote_{};
  NodePublic peer_{};
  PmrDeque<PmrVector<std::uint8_t>> read_queue_;
  bool eof_ = false;
  bool closed_ = false;
  bool read_pending_ = false;
  PmrVector<std::byte> pending_buffer_;
  ReadCallback pending_callback_;
};

class TunnelUdpFlow : public detail::UdpFlowState {
public:
  TunnelUdpFlow(dojio::RingEngine& ring, std::shared_ptr<TunnelSession> session, std::uint32_t id,
                dojio::Ipv6Endpoint local, dojio::Ipv6Endpoint remote, NodePublic peer,
                std::pmr::memory_resource* resource = default_resource());
  ~TunnelUdpFlow() override = default;

  dojio::OperationId recv_datagram(PmrVector<std::byte> buffer, ReadCallback callback) override;
  dojio::OperationId send_datagram(PmrVector<std::byte> bytes, WriteCallback callback) override;
  void close() override;
  [[nodiscard]] dojio::Ipv6Endpoint local_endpoint() const noexcept override { return local_; }
  [[nodiscard]] dojio::Ipv6Endpoint remote_endpoint() const noexcept override { return remote_; }
  [[nodiscard]] NodePublic peer_key() const noexcept override { return peer_; }

  void on_datagram(std::span<const std::uint8_t> bytes);
  void on_reset();

private:
  void satisfy_read();

  dojio::RingEngine& ring_;
  std::pmr::memory_resource* resource_;
  std::weak_ptr<TunnelSession> session_;
  std::uint32_t id_ = 0;
  dojio::Ipv6Endpoint local_{};
  dojio::Ipv6Endpoint remote_{};
  NodePublic peer_{};
  PmrDeque<PmrVector<std::uint8_t>> datagrams_;
  bool closed_ = false;
  bool read_pending_ = false;
  PmrVector<std::byte> pending_buffer_;
  ReadCallback pending_callback_;
};

class TunnelListener : public detail::ListenerState {
public:
  TunnelListener(dojio::RingEngine& ring, std::uint16_t port, std::pmr::memory_resource* resource = default_resource());
  ~TunnelListener() override = default;

  dojio::OperationId accept_tcp(TcpAcceptCallback callback) override;
  dojio::OperationId accept_udp(UdpAcceptCallback callback) override;
  [[nodiscard]] std::uint16_t port() const noexcept override { return port_; }
  void close() override;

  void deliver_tcp(std::shared_ptr<detail::StreamState> stream);
  void deliver_udp(std::shared_ptr<detail::UdpFlowState> flow);
  void set_close_handler(std::function<void()> handler) { on_close_ = std::move(handler); }

private:
  dojio::RingEngine& ring_;
  std::pmr::memory_resource* resource_;
  std::uint16_t port_ = 0;
  bool closed_ = false;
  TcpAcceptCallback tcp_callback_;
  UdpAcceptCallback udp_callback_;
  PmrDeque<std::shared_ptr<detail::StreamState>> tcp_queue_;
  PmrDeque<std::shared_ptr<detail::UdpFlowState>> udp_queue_;
  std::function<void()> on_close_;
};

/// A direct DERP server listening on 127.0.0.1:<port>.
class DerpServer : public std::enable_shared_from_this<DerpServer> {
public:
  using ConnectionHandler = std::function<void(std::shared_ptr<DerpConnection>)>;
  using ErrorHandler = std::function<void(TailpeerError)>;

  DerpServer(dojio::RingEngine& ring, NodePrivate key, PresharedKey psk,
             std::pmr::memory_resource* resource = default_resource());
  ~DerpServer();

  Result<void> start(std::uint16_t port, ConnectionHandler handler, ErrorHandler on_error);
  void close();
  [[nodiscard]] std::uint16_t port() const noexcept { return port_; }

private:
  void accept_loop();

  dojio::RingEngine& ring_;
  std::pmr::memory_resource* resource_;
  NodePrivate key_;
  PresharedKey psk_;
  dojio::FileDescriptor fd_;
  std::uint16_t port_ = 0;
  bool closed_ = false;
  ConnectionHandler handler_;
  ErrorHandler on_error_;
};

/// A client-side direct DERP connection.
class DerpClient : public std::enable_shared_from_this<DerpClient> {
public:
  using ReadyHandler = std::function<void(std::shared_ptr<DerpConnection>)>;
  using ErrorHandler = std::function<void(TailpeerError)>;

  DerpClient(dojio::RingEngine& ring, NodePrivate key, NodePublic server_key, PresharedKey psk,
             std::pmr::memory_resource* resource = default_resource());
  ~DerpClient();

  void connect(dojio::Ipv4Endpoint endpoint, ReadyHandler on_ready, ErrorHandler on_error);
  void close();

private:
  dojio::RingEngine& ring_;
  std::pmr::memory_resource* resource_;
  NodePrivate key_;
  NodePublic server_key_;
  PresharedKey psk_;
  bool closed_ = false;
  std::shared_ptr<DerpConnection> connection_;
};

} // namespace tailpeer::detail

namespace tailpeer::detail {

/// Number of currently active streams in a tunnel session (used by drain_tcp).
inline std::size_t active_stream_count(const TunnelSession& session) { return session.active_streams(); }

} // namespace tailpeer::detail
