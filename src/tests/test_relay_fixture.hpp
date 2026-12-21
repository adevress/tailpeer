#pragma once

/// Direct-style loopback DERP relay fixture for hermetic tests.

#include <algorithm>
#include <arpa/inet.h>
#include <memory>
#include <memory_resource>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

#include <dojio/fiber.hpp>
#include <dojio/operations.hpp>

#include <tailpeer/addr.hpp>
#include <tailpeer/derp_frame.hpp>
#include <tailpeer/detail/fiber_sync.hpp>
#include <tailpeer/server.hpp>

#include "../tailpeer/net_util.hpp"

namespace tailpeer::test_support {

class TestRelay : public std::enable_shared_from_this<TestRelay> {
public:
  class ClientConnection {
  public:
    [[nodiscard]] bool ready() const noexcept { return ready_; }
    [[nodiscard]] bool note_preferred_received() const noexcept { return note_preferred_; }
    [[nodiscard]] NodePublic key() const noexcept { return key_; }

  private:
    friend class TestRelay;
    dojio::FileDescriptor fd_{};
    detail::FiberChannel<PmrVector<std::uint8_t>> outbound_{};
    NodePublic key_{};
    bool ready_ = false;
    bool note_preferred_ = false;
    bool closed_ = false;
  };

  static std::shared_ptr<TestRelay> create(dojio::effio::Switch& sw, bool with_stun = false) {
    auto relay = std::shared_ptr<TestRelay>(new TestRelay());
    relay->sw_ = &sw;
    relay->key_ = NodePrivate::generate();
    relay->psk_ = PresharedKey::generate();
    auto socket =
        detail::make_socket(dojio::AddressFamily::Inet, dojio::SocketType::Stream, dojio::SocketProtocol::Tcp);
    if (!socket) {
      return nullptr;
    }
    relay->listen_fd_ = *socket;
    const int one = 1;
    ::setsockopt(relay->listen_fd_.value(), SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    auto bound = dojio::effio::bind(relay->listen_fd_, dojio::Ipv4Endpoint::loopback(0));
    if (!bound) {
      return nullptr;
    }
    auto listening = dojio::effio::listen(relay->listen_fd_, 16);
    if (!listening) {
      return nullptr;
    }
    sockaddr_in addr{};
    socklen_t len = sizeof(addr);
    if (::getsockname(relay->listen_fd_.value(), reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
      return nullptr;
    }
    relay->derp_port_ = static_cast<std::uint16_t>(ntohs(addr.sin_port));

    relay->region_.region_id = 1;
    relay->region_.region_code = "test";
    relay->region_.region_name = "Test";
    DerpNode node;
    node.name = "test";
    node.region_id = 1;
    node.host_name = "127.0.0.1";
    node.ipv4 = "127.0.0.1";
    node.derp_port = static_cast<std::int32_t>(relay->derp_port_);
    node.insecure_for_tests = true;
    if (with_stun) {
      auto stun = StunServer::start(sw, 0);
      if (!stun) {
        return nullptr;
      }
      relay->stun_ = std::make_shared<StunServer>(std::move(*stun));
      node.stun_port = static_cast<std::int32_t>(relay->stun_->port());
    } else {
      node.stun_port = -1;
    }
    relay->region_.nodes.push_back(node);

    std::shared_ptr<TestRelay> self = relay;
    sw.fork([self]() mutable { self->accept_loop(); });
    return relay;
  }

  ~TestRelay() { close(); }

  [[nodiscard]] const DerpRegion& region() const noexcept { return region_; }
  [[nodiscard]] std::uint16_t derp_port() const noexcept { return derp_port_; }
  [[nodiscard]] std::uint16_t stun_port() const noexcept { return stun_ ? stun_->port() : 0; }
  [[nodiscard]] const std::vector<std::shared_ptr<ClientConnection>>& connections() const noexcept {
    return connections_;
  }

  void send_peer_gone(const NodePublic& peer, std::uint8_t reason = 0U) {
    PmrVector<std::uint8_t> payload;
    const auto raw = peer.raw();
    payload.insert(payload.end(), raw.begin(), raw.end());
    payload.push_back(reason);
    auto frame = encode_derp_frame(DerpFrameType::PeerGone, payload);
    for (const auto& connection : connections_) {
      if (connection && connection->ready_ && !connection->closed_) {
        connection->outbound_.push(frame);
      }
    }
  }

  /// Drops every active client TCP connection (shutdown) so peers observe the
  /// relay closure and exercise reconnection.
  void disconnect_all() {
    for (const auto& connection : connections_) {
      if (connection && connection->fd_.value() >= 0) {
        static_cast<void>(::shutdown(connection->fd_.value(), SHUT_RDWR));
      }
    }
  }

  void close() {
    if (closed_) {
      return;
    }
    closed_ = true;
    if (listen_fd_.value() >= 0) {
      static_cast<void>(::shutdown(listen_fd_.value(), SHUT_RDWR));
      ::close(listen_fd_.value());
      listen_fd_ = dojio::FileDescriptor{};
    }
    if (stun_) {
      stun_->close();
    }
    for (auto& connection : connections_) {
      if (connection) {
        close_connection(connection);
      }
    }
  }

private:
  TestRelay() = default;

  void accept_loop() {
    while (!closed_) {
      auto accepted = dojio::effio::accept(listen_fd_);
      if (!accepted) {
        if (closed_ || dojio::effio::check_cancelled()) {
          return;
        }
        continue;
      }
      auto connection = std::make_shared<ClientConnection>();
      connection->fd_ = accepted->fd;
      connections_.push_back(connection);
      std::shared_ptr<TestRelay> self = shared_from_this();
      if (sw_ != nullptr) {
        sw_->fork([self, connection]() mutable {
          self->serve_connection(connection);
          self->connections_.erase(std::remove(self->connections_.begin(), self->connections_.end(), connection),
                                   self->connections_.end());
        });
      } else {
        serve_connection(connection);
        connections_.erase(std::remove(connections_.begin(), connections_.end(), connection), connections_.end());
      }
    }
  }

  void serve_connection(const std::shared_ptr<ClientConnection>& connection) {
    static_cast<void>(
        detail::write_all(connection->fd_, std::span<const std::uint8_t>(encode_derp_frame(
                                               DerpFrameType::ServerKey, encode_derp_server_key(key_.public_key())))));
    DerpFrameParser parser;
    PmrVector<std::uint8_t> handshake_buf(4096);
    std::vector<DerpFrame> post_handshake_frames;
    bool handshook = false;
    while (!handshook && !closed_ && !connection->closed_) {
      auto got =
          detail::read_some(connection->fd_, std::span<std::uint8_t>(handshake_buf.data(), handshake_buf.size()));
      if (!got || *got == 0) {
        close_connection(connection);
        return;
      }
      auto frames = parser.feed(std::span<const std::uint8_t>(handshake_buf.data(), static_cast<std::size_t>(*got)));
      if (!frames) {
        close_connection(connection);
        return;
      }
      for (auto& frame : *frames) {
        if (handshook) {
          post_handshake_frames.push_back(std::move(frame));
          continue;
        }
        if (frame.type == DerpFrameType::ClientInfo) {
          auto info = decode_derp_client_info(key_, frame.payload);
          if (!info) {
            close_connection(connection);
            return;
          }
          connection->key_ = info->client;
          auto server_info = encode_derp_server_info(key_, connection->key_);
          if (!server_info) {
            close_connection(connection);
            return;
          }
          auto encoded = encode_derp_frame(DerpFrameType::ServerInfo, *server_info);
          if (!detail::write_all(connection->fd_, std::span<const std::uint8_t>(encoded))) {
            close_connection(connection);
            return;
          }
          connection->ready_ = true;
          handshook = true;
          continue;
        }
        if (frame.type == DerpFrameType::Ping) {
          connection->outbound_.push(encode_derp_frame(DerpFrameType::Pong, frame.payload));
        }
      }
    }
    if (!handshook) {
      close_connection(connection);
      return;
    }
    for (const auto& frame : post_handshake_frames) {
      handle_frame(connection, frame);
    }

    std::shared_ptr<TestRelay> self = shared_from_this();
    auto shared_parser = std::make_shared<DerpFrameParser>(std::move(parser));
    dojio::effio::Switch::run([self, connection, shared_parser](dojio::effio::Switch& cs) {
      dojio::effio::Switch* sw = &cs;
      cs.fork([connection, sw] {
        while (!connection->closed_) {
          auto bytes = connection->outbound_.pop();
          if (!bytes) {
            break;
          }
          if (!detail::write_all(connection->fd_, std::span<const std::uint8_t>(bytes->data(), bytes->size()))) {
            break;
          }
        }
        sw->cancel();
      });
      cs.fork([self, connection, sw, shared_parser] {
        PmrVector<std::uint8_t> buffer(16384);
        while (!connection->closed_) {
          auto got = detail::read_some(connection->fd_, std::span<std::uint8_t>(buffer.data(), buffer.size()));
          if (!got || *got == 0) {
            break;
          }
          auto frames =
              shared_parser->feed(std::span<const std::uint8_t>(buffer.data(), static_cast<std::size_t>(*got)));
          if (!frames) {
            break;
          }
          for (auto& frame : *frames) {
            self->handle_frame(connection, frame);
          }
        }
        sw->cancel();
      });
    });
    close_connection(connection);
  }

  void close_connection(const std::shared_ptr<ClientConnection>& connection) {
    if (connection->closed_) {
      return;
    }
    connection->closed_ = true;
    connection->ready_ = false;
    connection->outbound_.close();
    if (connection->fd_.value() >= 0) {
      ::close(connection->fd_.value());
      connection->fd_ = dojio::FileDescriptor{};
    }
  }

  void handle_frame(const std::shared_ptr<ClientConnection>& connection, const DerpFrame& frame) {
    switch (frame.type) {
    case DerpFrameType::Ping:
      connection->outbound_.push(encode_derp_frame(DerpFrameType::Pong, frame.payload));
      return;
    case DerpFrameType::NotePreferred:
      connection->note_preferred_ = true;
      return;
    case DerpFrameType::SendPacket: {
      auto packet = decode_derp_packet(frame.payload);
      if (!packet) {
        return;
      }
      route(connection, packet->first, std::move(packet->second));
      return;
    }
    default:
      return;
    }
  }

  void route(const std::shared_ptr<ClientConnection>& source, const NodePublic& dest, PmrVector<std::uint8_t> payload) {
    std::shared_ptr<ClientConnection> target;
    // Prefer the most recently connected ready peer if a reconnect overlapped.
    for (auto it = connections_.rbegin(); it != connections_.rend(); ++it) {
      const auto& connection = *it;
      if (connection && connection->ready_ && !connection->closed_ && connection->key_ == dest) {
        target = connection;
        break;
      }
    }
    if (target) {
      target->outbound_.push(encode_derp_frame(DerpFrameType::RecvPacket, encode_derp_packet(source->key_, payload)));
      return;
    }
    PmrVector<std::uint8_t> gone;
    const auto raw = dest.raw();
    gone.insert(gone.end(), raw.begin(), raw.end());
    gone.push_back(1U); // PeerGoneReasonNotHere
    source->outbound_.push(encode_derp_frame(DerpFrameType::PeerGone, gone));
  }

  NodePrivate key_{};
  PresharedKey psk_{};
  dojio::FileDescriptor listen_fd_{};
  std::uint16_t derp_port_ = 0;
  std::shared_ptr<StunServer> stun_;
  DerpRegion region_{};
  std::vector<std::shared_ptr<ClientConnection>> connections_;
  dojio::effio::Switch* sw_ = nullptr;
  bool closed_ = false;
};

} // namespace tailpeer::test_support
