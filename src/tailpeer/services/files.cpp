#include <tailpeer/services/files.hpp>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <dojio/operations.hpp>
#include <fmt/format.h>

namespace tailpeer::services {
namespace {

std::string trim(std::string_view text) {
  std::size_t begin = 0;
  while (begin < text.size() && (text[begin] == ' ' || text[begin] == '\t' || text[begin] == '\r')) {
    begin += 1;
  }
  std::size_t end = text.size();
  while (end > begin && (text[end - 1] == ' ' || text[end - 1] == '\t' || text[end - 1] == '\r')) {
    end -= 1;
  }
  return std::string(text.substr(begin, end - begin));
}

std::string safe_join(const std::string& root, std::string_view relative) {
  std::filesystem::path base(root);
  std::filesystem::path path(relative);
  if (path.is_absolute()) {
    path = path.relative_path();
  }
  auto joined = (base / path).lexically_normal();
  auto base_normal = base.lexically_normal();
  auto base_text = base_normal.string();
  auto joined_text = joined.string();
  if (base_text == "." || base_text.empty()) {
    return joined.lexically_normal().string();
  }
  if (joined_text.size() < base_text.size() || joined_text.compare(0, base_text.size(), base_text) != 0) {
    return base_text;
  }
  return joined_text;
}

class FileSession : public std::enable_shared_from_this<FileSession> {
public:
  FileSession(dojio::RingEngine& ring, TcpStream stream, FileServiceConfig config)
      : ring_(ring), stream_(std::move(stream)), config_(std::move(config)) {}

  void start() { read_line(); }

private:
  void read_line() {
    auto buffer = std::vector<std::byte>(4096);
    stream_.read(std::move(buffer), [self = shared_from_this()](
                                        dojio::RingEngine&,
                                        Result<dojio::ReadResult<std::vector<std::byte>>> result) {
      if (!result || result->size == 0) {
        return;
      }
      auto bytes = std::move(result->buffer);
      bytes.resize(static_cast<std::size_t>(result->size));
      for (const auto byte : bytes) {
        self->line_buffer_.push_back(static_cast<char>(byte));
      }
      auto newline = self->line_buffer_.find('\n');
      if (newline == std::string::npos) {
        self->read_line();
        return;
      }
      auto line = self->line_buffer_.substr(0, newline);
      self->line_buffer_.erase(0, newline + 1);
      self->handle(line);
    });
  }

  void handle(std::string_view line) {
    const auto text = trim(line);
    if (text.starts_with("LS ")) {
      handle_ls(trim(text.substr(3)));
    } else if (text.starts_with("GET ")) {
      handle_get(trim(text.substr(4)));
    } else if (text.starts_with("PUT ")) {
      handle_put(trim(text.substr(4)));
    } else {
      write_text("ERROR unknown command\n");
    }
  }

  void write_text(std::string text) {
    auto bytes = std::vector<std::byte>(text.size());
    std::memcpy(bytes.data(), text.data(), text.size());
    stream_.write(std::move(bytes), [self = shared_from_this()](
                                        dojio::RingEngine&,
                                        Result<dojio::WriteResult<std::vector<std::byte>>>) {
      self->read_line();
    });
  }

  void handle_ls(const std::string& path) {
    if (config_.mode == FileServeMode::WriteOnly || config_.mode == FileServeMode::WriteOnlyPlus) {
      write_text("ERROR read disabled\n");
      return;
    }
    const auto full = safe_join(config_.directory, path);
    std::string response;
    std::error_code error;
    if (std::filesystem::is_directory(full, error)) {
      for (const auto& entry : std::filesystem::directory_iterator(full, error)) {
        if (error) {
          break;
        }
        const auto name = entry.path().filename().string();
        std::uint64_t size = 0;
        bool is_dir = entry.is_directory(error);
        if (!is_dir) {
          size = static_cast<std::uint64_t>(entry.file_size(error));
        }
        response += fmt::format("{}\t{}\t{}\t{}\n", name, size, is_dir ? "d" : "f", is_dir ? 1 : 0);
      }
    } else if (std::filesystem::exists(full, error)) {
      const auto name = std::filesystem::path(full).filename().string();
      const auto size = static_cast<std::uint64_t>(std::filesystem::file_size(full, error));
      response += fmt::format("{}\t{}\tf\t0\n", name, size);
    } else {
      response = "ERROR not found\n";
    }
    response += "END\n";
    write_text(std::move(response));
  }

  void handle_get(const std::string& path) {
    if (config_.mode == FileServeMode::WriteOnly || config_.mode == FileServeMode::WriteOnlyPlus) {
      write_text("ERROR read disabled\n");
      return;
    }
    const auto full = safe_join(config_.directory, path);
    std::error_code error;
    if (!std::filesystem::is_regular_file(full, error)) {
      write_text("ERROR not found\n");
      return;
    }
    const auto size = static_cast<std::uint64_t>(std::filesystem::file_size(full, error));
    if (error) {
      write_text("ERROR stat failed\n");
      return;
    }
    auto header = fmt::format("SIZE {}\n", size);
    auto bytes = std::vector<std::byte>(header.size());
    std::memcpy(bytes.data(), header.data(), header.size());
    stream_.write(std::move(bytes), [self = shared_from_this(), full](
                                        dojio::RingEngine&,
                                        Result<dojio::WriteResult<std::vector<std::byte>>>) {
      self->send_file(full);
    });
  }

  void send_file(const std::string& path) {
    const int fd = ::open(path.c_str(), O_RDONLY);
    if (fd < 0) {
      return;
    }
    auto buffer = std::vector<std::byte>(64U * 1024U);
    const auto count = ::read(fd, buffer.data(), buffer.size());
    ::close(fd);
    if (count <= 0) {
      stream_.close();
      return;
    }
    buffer.resize(static_cast<std::size_t>(count));
    stream_.write(std::move(buffer), [self = shared_from_this()](dojio::RingEngine&,
                                                                Result<dojio::WriteResult<std::vector<std::byte>>>) {
      self->stream_.close();
    });
  }

  void handle_put(const std::string& path) {
    if (config_.mode == FileServeMode::ReadOnly) {
      write_text("ERROR write disabled\n");
      return;
    }
    const auto full = safe_join(config_.directory, path);
    auto header = std::string("READY\n");
    auto bytes = std::vector<std::byte>(header.size());
    std::memcpy(bytes.data(), header.data(), header.size());
    stream_.write(std::move(bytes), [self = shared_from_this(), full](
                                        dojio::RingEngine&,
                                        Result<dojio::WriteResult<std::vector<std::byte>>>) {
      self->receive_file(full);
    });
  }

  void receive_file(const std::string& path) {
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
      stream_.close();
      return;
    }
    auto read_next = std::make_shared<std::function<void()>>();
    *read_next = [self = shared_from_this(), fd, read_next]() {
      auto buffer = std::vector<std::byte>(64U * 1024U);
      self->stream_.read(
          std::move(buffer),
          [self, fd, read_next](dojio::RingEngine&,
                                Result<dojio::ReadResult<std::vector<std::byte>>> result) {
            if (!result || result->size == 0) {
              ::close(fd);
              self->stream_.close();
              return;
            }
            auto bytes = std::move(result->buffer);
            bytes.resize(static_cast<std::size_t>(result->size));
            const auto written = ::write(fd, bytes.data(), bytes.size());
            if (written <= 0) {
              ::close(fd);
              self->stream_.close();
              return;
            }
            (*read_next)();
          });
    };
    (*read_next)();
  }

  dojio::RingEngine& ring_;
  TcpStream stream_;
  FileServiceConfig config_;
  std::string line_buffer_;
};

} // namespace

Result<FileServiceConfig> FileServiceConfig::parse(std::string_view spec) {
  FileServiceConfig config;
  const auto colon = spec.rfind(':');
  if (colon == std::string_view::npos) {
    config.directory = std::string(spec);
    return config;
  }
  config.directory = std::string(spec.substr(0, colon));
  const auto mode = spec.substr(colon + 1);
  if (mode == "ro") {
    config.mode = FileServeMode::ReadOnly;
  } else if (mode == "rw") {
    config.mode = FileServeMode::ReadWrite;
  } else if (mode == "wo") {
    config.mode = FileServeMode::WriteOnly;
  } else if (mode == "wo+") {
    config.mode = FileServeMode::WriteOnlyPlus;
  } else {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "invalid file service mode"));
  }
  return config;
}

namespace detail {

void attach_file_service_impl(dojio::RingEngine& ring, Server& server, FileServiceConfig config,
                              std::function<void(dojio::RingEngine&, Result<void>)> callback) {
  server.set_on_tcp([config](dojio::RingEngine& r, std::uint16_t, TcpStream stream) {
    auto session = std::make_shared<FileSession>(r, std::move(stream), config);
    session->start();
  });
  callback(ring, Result<void>{});
}

void serve_files_impl(dojio::RingEngine& ring, ServerOptions server_opts, FileServiceConfig config,
                      std::function<void(dojio::RingEngine&, Result<Addr>)> on_listening,
                      std::function<void(dojio::RingEngine&, Result<void>)> callback) {
  auto server_result = Server::create(ring, std::move(server_opts));
  if (!server_result) {
    callback(ring, tl::unexpected(server_result.error()));
    return;
  }
  auto server = std::shared_ptr<Server>(std::move(*server_result));
  attach_file_service_impl(ring, *server, std::move(config), [](dojio::RingEngine&, Result<void>) {});
  server->start([server, on_listening](dojio::RingEngine& r, Result<Addr> addr) {
    on_listening(r, addr);
    (void)server;
  });
}

void list_files_impl(dojio::RingEngine& ring, LsOptions options,
                     std::function<void(dojio::RingEngine&, Result<std::vector<RemoteFileEntry>>)> callback) {
  auto client_result = Client::create(ring, options.client);
  if (!client_result) {
    callback(ring, tl::unexpected(client_result.error()));
    return;
  }
  auto client = std::shared_ptr<Client>(std::move(*client_result));
  client->dial_tcp_port(options.port, [client, options, callback = std::move(callback)](
                                         dojio::RingEngine& r, Result<TcpStream> stream_result) mutable {
    if (!stream_result) {
      callback(r, tl::unexpected(stream_result.error()));
      return;
    }
    auto stream = std::make_shared<TcpStream>(std::move(*stream_result));
    auto command = fmt::format("LS {}\n", options.remote_path);
    auto bytes = std::vector<std::byte>(command.size());
    std::memcpy(bytes.data(), command.data(), command.size());
    stream->write(std::move(bytes), [stream, callback](dojio::RingEngine& r2,
                                                       Result<dojio::WriteResult<std::vector<std::byte>>> wr) {
      if (!wr) {
        callback(r2, tl::unexpected(wr.error()));
        return;
      }
      auto buffer = std::vector<std::byte>(64U * 1024U);
      stream->read(std::move(buffer), [callback](dojio::RingEngine& r3,
                                                 Result<dojio::ReadResult<std::vector<std::byte>>> result) {
        if (!result) {
          callback(r3, tl::unexpected(result.error()));
          return;
        }
        auto data = std::move(result->buffer);
        data.resize(static_cast<std::size_t>(result->size));
        std::string text;
        text.reserve(data.size());
        for (const auto byte : data) {
          text.push_back(static_cast<char>(byte));
        }
        std::vector<RemoteFileEntry> entries;
        std::size_t start = 0;
        while (start < text.size()) {
          auto end = text.find('\n', start);
          if (end == std::string::npos) {
            break;
          }
          auto line = text.substr(start, end - start);
          start = end + 1;
          if (line == "END") {
            break;
          }
          if (line.starts_with("ERROR")) {
            break;
          }
          RemoteFileEntry entry;
          const auto first = line.find('\t');
          const auto second = line.find('\t', first + 1);
          const auto third = line.find('\t', second + 1);
          if (first == std::string::npos || second == std::string::npos || third == std::string::npos) {
            continue;
          }
          entry.name = line.substr(0, first);
          entry.size = std::stoull(line.substr(first + 1, second - first - 1));
          entry.is_dir = line.substr(third + 1) == "1";
          entries.push_back(std::move(entry));
        }
        callback(r3, entries);
      });
    });
  });
}

void copy_files_impl(dojio::RingEngine& ring, CpOptions options,
                     std::function<void(dojio::RingEngine&, Result<CopyStats>)> callback) {
  auto client_result = Client::create(ring, options.client);
  if (!client_result) {
    callback(ring, tl::unexpected(client_result.error()));
    return;
  }
  auto client = std::shared_ptr<Client>(std::move(*client_result));
  client->dial_tcp_port(options.port, [client, options, callback = std::move(callback)](
                                         dojio::RingEngine& r, Result<TcpStream> stream_result) mutable {
    if (!stream_result) {
      callback(r, tl::unexpected(stream_result.error()));
      return;
    }
    auto stream = std::make_shared<TcpStream>(std::move(*stream_result));
    auto stats = std::make_shared<CopyStats>();
    if (options.direction == CopyDirection::Download) {
      auto command = fmt::format("GET {}\n", options.sources.empty() ? "" : options.sources.front());
      auto bytes = std::vector<std::byte>(command.size());
      std::memcpy(bytes.data(), command.data(), command.size());
      stream->write(std::move(bytes), [stream, options, stats, callback](
                                          dojio::RingEngine& r2,
                                          Result<dojio::WriteResult<std::vector<std::byte>>> wr) {
        if (!wr) {
          callback(r2, tl::unexpected(wr.error()));
          return;
        }
        auto buffer = std::vector<std::byte>(64U * 1024U);
        stream->read(std::move(buffer), [options, stats, callback](
                                            dojio::RingEngine& r3,
                                            Result<dojio::ReadResult<std::vector<std::byte>>> result) {
          if (!result) {
            callback(r3, tl::unexpected(result.error()));
            return;
          }
          auto data = std::move(result->buffer);
          data.resize(static_cast<std::size_t>(result->size));
          const auto target = options.target.empty() ? "download.bin" : options.target;
          const int fd = ::open(target.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
          if (fd >= 0) {
            ::write(fd, data.data(), data.size());
            ::close(fd);
          }
          stats->files_copied = 1;
          stats->bytes_copied = data.size();
          callback(r3, *stats);
        });
      });
      return;
    }
    const auto source = options.sources.empty() ? "" : options.sources.front();
    const auto target = options.target.empty() ? "upload.bin" : options.target;
    auto command = fmt::format("PUT {}\n", target);
    auto bytes = std::vector<std::byte>(command.size());
    std::memcpy(bytes.data(), command.data(), command.size());
    stream->write(std::move(bytes), [stream, source, stats, callback](
                                        dojio::RingEngine& r2,
                                        Result<dojio::WriteResult<std::vector<std::byte>>> wr) {
      if (!wr) {
        callback(r2, tl::unexpected(wr.error()));
        return;
      }
      auto buffer = std::vector<std::byte>(64U * 1024U);
      stream->read(std::move(buffer), [stream, source, stats, callback](
                                          dojio::RingEngine& r3,
                                          Result<dojio::ReadResult<std::vector<std::byte>>> ready) {
        if (!ready) {
          callback(r3, tl::unexpected(ready.error()));
          return;
        }
        const int fd = ::open(source.c_str(), O_RDONLY);
        if (fd < 0) {
          callback(r3, tl::unexpected(make_error(ErrorOpcode::IoFailure, "source open failed")));
          return;
        }
        auto data = std::vector<std::byte>(64U * 1024U);
        const auto count = ::read(fd, data.data(), data.size());
        ::close(fd);
        if (count <= 0) {
          stream->close_write([callback, stats](dojio::RingEngine& r4, Result<void>) {
            stats->files_copied = 1;
            callback(r4, *stats);
          });
          return;
        }
        data.resize(static_cast<std::size_t>(count));
        stats->bytes_copied = data.size();
        stream->write(std::move(data), [stream, stats, callback](
                                           dojio::RingEngine& r4,
                                           Result<dojio::WriteResult<std::vector<std::byte>>> written) {
          if (!written) {
            callback(r4, tl::unexpected(written.error()));
            return;
          }
          stream->close_write([callback, stats](dojio::RingEngine& r5, Result<void>) {
            stats->files_copied = 1;
            callback(r5, *stats);
          });
        });
      });
    });
  });
}

Result<void> attach_file_service(dojio::RingEngine& ring, Server& server, FileServiceConfig config) {
  attach_file_service_impl(ring, server, std::move(config), [](dojio::RingEngine&, Result<void>) {});
  return {};
}

} // namespace detail

Result<void> attach_file_service(dojio::RingEngine& ring, Server& server, FileServiceConfig config) {
  return detail::attach_file_service(ring, server, std::move(config));
}

std::string format_ls_entry(const RemoteFileEntry& entry, bool long_format) {
  if (!long_format) {
    return entry.name;
  }
  return fmt::format("{} {:>10} {}", entry.is_dir ? "d" : "f", entry.size, entry.name);
}

bool split_remote_arg(std::string_view arg, std::string& out_host, std::string& out_path) {
  const auto colon = arg.find(':');
  if (colon == std::string_view::npos || colon == 0) {
    return false;
  }
  out_host = std::string(arg.substr(0, colon));
  out_path = std::string(arg.substr(colon + 1));
  return true;
}

} // namespace tailpeer::services
