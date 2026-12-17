#include <tailpeer/services/files.hpp>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <iterator>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <dojio/dojio_memory.hpp>
#include <dojio/operations.hpp>
#include <fmt/format.h>

#include "log.hpp"

namespace tailpeer::services {
namespace {

using LsCallback = std::function<void(dojio::RingEngine&, Result<PmrVector<RemoteFileEntry>>)>;
using CopyCallback = std::function<void(dojio::RingEngine&, Result<CopyStats>)>;
using HeaderCallback = std::function<void(dojio::RingEngine&, Result<std::pair<std::string, std::string>>)>;

constexpr std::size_t k_transfer_chunk = 64U * 1024U;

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

bool has_read_access(FileServeMode mode) { return mode == FileServeMode::ReadOnly || mode == FileServeMode::ReadWrite; }

bool has_write_access(FileServeMode mode) { return mode != FileServeMode::ReadOnly; }

PmrVector<std::byte> to_bytes(std::string_view text, std::pmr::memory_resource* resource) {
  auto bytes = PmrVector<std::byte>(text.size(), resource);
  if (!text.empty()) {
    std::memcpy(bytes.data(), text.data(), text.size());
  }
  return bytes;
}

/// Appends the first `count` bytes of `bytes` to `out` in place, avoiding the
/// temporary string that a per-chunk to_text() + append() would allocate.
void append_bytes(std::string& out, const PmrVector<std::byte>& bytes, std::size_t count) {
  const auto old_size = out.size();
  out.resize(old_size + count);
  if (count > 0) {
    std::memcpy(out.data() + old_size, bytes.data(), count);
  }
}

/// Writes all of `data` to `fd`, tolerating short writes. Returns false on error.
bool write_all(int fd, const std::byte* data, std::size_t size) {
  std::size_t offset = 0;
  while (offset < size) {
    const auto written = ::write(fd, data + offset, size - offset);
    if (written < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }
    offset += static_cast<std::size_t>(written);
  }
  return true;
}

// ---------------------------------------------------------------------------
// Server side: one FileSession per incoming tunnel stream. Speaks a minimal
// line-based protocol:
//   LS <path>\n   -> one "<name>\t<size>\t<f|d>\t<is_dir>\n" line per entry,
//                    followed by "END\n", or "ERROR <reason>\n".
//   GET <path>\n  -> "SIZE <n>\n" followed by <n> raw bytes, or "ERROR ...\n".
//   PUT <path>\n  -> "READY\n" followed by raw bytes up to FIN, then "OK\n".
// ---------------------------------------------------------------------------
class FileSession;

/// One chunk of a file upload/download. The stream completion resubmits through
/// these free functions directly (no std::function self-reference), per
/// DOJIO_USAGE_GUIDELINE.md rule #4; the session and the fd travel in
/// SharedValue copies captured by value, per rules #1/#2.
void send_file_step(dojio::SharedValue<FileSession> self, dojio::SharedValue<int> fd);
void receive_file_step(dojio::SharedValue<FileSession> self, dojio::SharedValue<int> fd);

/// Data of one server-side file session. Owned by a dojio::SharedValue and kept
/// alive by the stream callbacks (they capture the handle by value); the steps
/// are free functions so the session never references itself.
struct FileSession {
  FileSession(TcpStream session_stream, FileServiceConfig session_config, std::pmr::memory_resource* session_resource)
      : stream(std::move(session_stream)), config(std::move(session_config)), resource(session_resource) {}

  TcpStream stream;
  FileServiceConfig config;
  std::pmr::memory_resource* resource;
  std::string line_buffer;
};

void file_read_line(dojio::SharedValue<FileSession> self);
void file_handle(dojio::SharedValue<FileSession> self, const std::string& text);
void file_write_text(dojio::SharedValue<FileSession> self, std::string text);
void file_handle_ls(dojio::SharedValue<FileSession> self, const std::string& path);
void file_handle_get(dojio::SharedValue<FileSession> self, const std::string& path);
void file_handle_put(dojio::SharedValue<FileSession> self, const std::string& path);
void file_send_file(dojio::SharedValue<FileSession> self, const std::string& path);
void file_receive_file(dojio::SharedValue<FileSession> self, const std::string& path);
void file_acknowledge_write(dojio::SharedValue<FileSession> self);

void file_read_line(dojio::SharedValue<FileSession> self) {
  auto buffer = PmrVector<std::byte>(4096, self->resource);
  self->stream.read(std::move(buffer),
                    [self](dojio::RingEngine&, Result<dojio::ReadResult<PmrVector<std::byte>>> result) {
                      if (!result || result->size == 0) {
                        return;
                      }
                      auto bytes = std::move(result->buffer);
                      const auto count = static_cast<std::size_t>(result->size);
                      bytes.resize(count);
                      append_bytes(self->line_buffer, bytes, count);
                      auto newline = self->line_buffer.find('\n');
                      if (newline == std::string::npos) {
                        file_read_line(self);
                        return;
                      }
                      auto line = self->line_buffer.substr(0, newline);
                      self->line_buffer.erase(0, newline + 1);
                      file_handle(self, trim(line));
                    });
}

void file_handle(dojio::SharedValue<FileSession> self, const std::string& text) {
  tailpeer::detail::log(LogLevel::Debug, "files: server received request \"{}\"", text);
  if (text.starts_with("LS ")) {
    file_handle_ls(self, trim(text.substr(3)));
  } else if (text.starts_with("GET ")) {
    file_handle_get(self, trim(text.substr(4)));
  } else if (text.starts_with("PUT ")) {
    file_handle_put(self, trim(text.substr(4)));
  } else {
    tailpeer::detail::log(LogLevel::Warn, "files: server rejected unknown request \"{}\"", text);
    file_write_text(self, "ERROR unknown command\n");
  }
}

void file_write_text(dojio::SharedValue<FileSession> self, std::string text) {
  self->stream.write(
      to_bytes(text, self->resource),
      [self](dojio::RingEngine&, Result<dojio::WriteResult<PmrVector<std::byte>>>) { file_read_line(self); });
}

void file_handle_ls(dojio::SharedValue<FileSession> self, const std::string& path) {
  if (!has_read_access(self->config.mode)) {
    file_write_text(self, "ERROR read disabled\n");
    return;
  }
  const auto full = safe_join(self->config.directory, path);
  std::string response;
  response.reserve(256U);
  std::size_t entries = 0;
  std::error_code error;
  if (std::filesystem::is_directory(full, error)) {
    for (const auto& entry : std::filesystem::directory_iterator(full, error)) {
      entries += 1U;
      if (error) {
        break;
      }
      const auto name = entry.path().filename().string();
      std::uint64_t size = 0;
      bool is_dir = entry.is_directory(error);
      if (!is_dir) {
        size = static_cast<std::uint64_t>(entry.file_size(error));
      }
      // format_to appends directly: no per-entry temporary string.
      fmt::format_to(std::back_inserter(response), "{}\t{}\t{}\t{}\n", name, size, is_dir ? "d" : "f", is_dir ? 1 : 0);
    }
  } else if (std::filesystem::exists(full, error)) {
    const auto name = std::filesystem::path(full).filename().string();
    const auto size = static_cast<std::uint64_t>(std::filesystem::file_size(full, error));
    fmt::format_to(std::back_inserter(response), "{}\t{}\tf\t0\n", name, size);
  } else {
    response = "ERROR not found\n";
  }
  response += "END\n";
  tailpeer::detail::log(LogLevel::Debug, "files: server listing \"{}\" -> {} entries", full, entries);
  file_write_text(self, std::move(response));
}

void file_handle_get(dojio::SharedValue<FileSession> self, const std::string& path) {
  if (!has_read_access(self->config.mode)) {
    file_write_text(self, "ERROR read disabled\n");
    return;
  }
  const auto full = safe_join(self->config.directory, path);
  std::error_code error;
  if (!std::filesystem::is_regular_file(full, error)) {
    file_write_text(self, "ERROR not found\n");
    return;
  }
  const auto size = static_cast<std::uint64_t>(std::filesystem::file_size(full, error));
  if (error) {
    file_write_text(self, "ERROR stat failed\n");
    return;
  }
  tailpeer::detail::log(LogLevel::Debug, "files: server sending \"{}\" ({} bytes)", full, size);
  auto header = fmt::format("SIZE {}\n", size);
  self->stream.write(to_bytes(header, self->resource),
                     [self, full](dojio::RingEngine&, Result<dojio::WriteResult<PmrVector<std::byte>>>) {
                       file_send_file(self, full);
                     });
}

void file_send_file(dojio::SharedValue<FileSession> self, const std::string& path) {
  auto fd = dojio::SharedValue<int>::make(self->resource, ::open(path.c_str(), O_RDONLY));
  if (*fd < 0) {
    self->stream.close();
    return;
  }
  send_file_step(self, fd);
}

void file_handle_put(dojio::SharedValue<FileSession> self, const std::string& path) {
  if (!has_write_access(self->config.mode)) {
    file_write_text(self, "ERROR write disabled\n");
    return;
  }
  const auto full = safe_join(self->config.directory, path);
  tailpeer::detail::log(LogLevel::Debug, "files: server receiving \"{}\"", full);
  self->stream.write(to_bytes("READY\n", self->resource),
                     [self, full](dojio::RingEngine&, Result<dojio::WriteResult<PmrVector<std::byte>>>) {
                       file_receive_file(self, full);
                     });
}

void file_receive_file(dojio::SharedValue<FileSession> self, const std::string& path) {
  auto fd = dojio::SharedValue<int>::make(self->resource, ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644));
  if (*fd < 0) {
    self->stream.close();
    return;
  }
  receive_file_step(self, fd);
}

void file_acknowledge_write(dojio::SharedValue<FileSession> self) {
  self->stream.write(to_bytes("OK\n", self->resource),
                     [self](dojio::RingEngine&, Result<dojio::WriteResult<PmrVector<std::byte>>>) {
                       self->stream.close_write([](dojio::RingEngine&, Result<void>) {});
                     });
}

void file_session_start(dojio::SharedValue<FileSession> self) { file_read_line(self); }

void send_file_step(dojio::SharedValue<FileSession> self, dojio::SharedValue<int> fd) {
  auto buffer = PmrVector<std::byte>(k_transfer_chunk, self->resource);
  const auto count = ::read(*fd, buffer.data(), buffer.size());
  if (count <= 0) {
    ::close(*fd);
    *fd = -1;
    self->stream.close_write([](dojio::RingEngine&, Result<void>) {});
    return;
  }
  buffer.resize(static_cast<std::size_t>(count));
  self->stream.write(std::move(buffer),
                     [self, fd](dojio::RingEngine&, Result<dojio::WriteResult<PmrVector<std::byte>>> written) {
                       if (!written) {
                         if (*fd >= 0) {
                           ::close(*fd);
                           *fd = -1;
                         }
                         self->stream.close();
                         return;
                       }
                       send_file_step(self, fd);
                     });
}

void receive_file_step(dojio::SharedValue<FileSession> self, dojio::SharedValue<int> fd) {
  auto buffer = PmrVector<std::byte>(k_transfer_chunk, self->resource);
  self->stream.read(std::move(buffer),
                    [self, fd](dojio::RingEngine&, Result<dojio::ReadResult<PmrVector<std::byte>>> result) {
                      if (!result) {
                        if (*fd >= 0) {
                          ::close(*fd);
                          *fd = -1;
                        }
                        self->stream.close();
                        return;
                      }
                      if (result->size == 0) {
                        if (*fd >= 0) {
                          ::close(*fd);
                          *fd = -1;
                        }
                        file_acknowledge_write(self);
                        return;
                      }
                      auto bytes = std::move(result->buffer);
                      const auto count = static_cast<std::size_t>(result->size);
                      if (!write_all(*fd, bytes.data(), count)) {
                        ::close(*fd);
                        *fd = -1;
                        self->stream.close();
                        return;
                      }
                      receive_file_step(self, fd);
                    });
}

// ---------------------------------------------------------------------------
// Client side helpers.
// ---------------------------------------------------------------------------

/// Reads a newline-terminated response header, tolerating it spanning reads.
/// The callback receives the header line and any bytes already read past it.
/// Data of one newline-terminated response header read. Owned by a
/// dojio::SharedValue and kept alive by the stream callback.
struct HeaderReader {
  HeaderReader(TcpStream reader_stream, HeaderCallback reader_callback, std::pmr::memory_resource* reader_resource)
      : stream(std::move(reader_stream)), resource(reader_resource), callback(std::move(reader_callback)) {}

  TcpStream stream;
  std::pmr::memory_resource* resource;
  HeaderCallback callback;
  std::string buffer;
};

void header_reader_read_more(dojio::SharedValue<HeaderReader> self) {
  auto buffer = PmrVector<std::byte>(4096, self->resource);
  self->stream.read(
      std::move(buffer), [self](dojio::RingEngine& ring, Result<dojio::ReadResult<PmrVector<std::byte>>> result) {
        if (!result) {
          self->callback(ring, tl::unexpected(result.error()));
          return;
        }
        if (result->size == 0) {
          self->callback(ring, tl::unexpected(make_error(ErrorOpcode::Closed, "connection closed before response")));
          return;
        }
        auto bytes = std::move(result->buffer);
        const auto count = static_cast<std::size_t>(result->size);
        bytes.resize(count);
        append_bytes(self->buffer, bytes, count);
        auto newline = self->buffer.find('\n');
        if (newline == std::string::npos) {
          header_reader_read_more(self);
          return;
        }
        auto header = self->buffer.substr(0, newline);
        auto rest = self->buffer.substr(newline + 1);
        auto callback = std::move(self->callback);
        callback(ring, std::make_pair(std::move(header), std::move(rest)));
      });
}

std::optional<std::uint64_t> parse_size_header(const std::string& header) {
  if (!header.starts_with("SIZE ")) {
    return std::nullopt;
  }
  try {
    return static_cast<std::uint64_t>(std::stoull(header.substr(5)));
  } catch (...) {
    return std::nullopt;
  }
}

/// Client for `LS <path>`: reads until the "END" terminator and parses entries.
/// Data of one `LS <path>` client operation.
struct LsOperation {
  LsOperation(std::unique_ptr<Client> ls_client, TcpStream ls_stream, std::string ls_path, LsCallback ls_callback,
              std::pmr::memory_resource* ls_resource)
      : client(std::move(ls_client)), stream(std::move(ls_stream)), remote_path(std::move(ls_path)),
        callback(std::move(ls_callback)), resource(ls_resource) {}

  std::unique_ptr<Client> client;
  TcpStream stream;
  std::string remote_path;
  LsCallback callback;
  std::pmr::memory_resource* resource;
  std::string buffer;
};

void ls_read_more(dojio::SharedValue<LsOperation> self);
void ls_finish(dojio::RingEngine& ring, dojio::SharedValue<LsOperation> self);

[[nodiscard]] bool ls_complete(const LsOperation& self) {
  if (self.buffer.size() >= 4U && self.buffer.compare(self.buffer.size() - 4U, 4U, "END\n") == 0) {
    return true;
  }
  return self.buffer.rfind("ERROR", 0) == 0 && self.buffer.find('\n') != std::string::npos;
}

void ls_start(dojio::SharedValue<LsOperation> self) {
  tailpeer::detail::log(LogLevel::Debug, "files: client requesting LS \"{}\" over the tunnel", self->remote_path);
  self->stream.write(to_bytes(fmt::format("LS {}\n", self->remote_path), self->resource),
                     [self](dojio::RingEngine& r, Result<dojio::WriteResult<PmrVector<std::byte>>> written) {
                       if (!written) {
                         self->callback(r, tl::unexpected(written.error()));
                         return;
                       }
                       ls_read_more(self);
                     });
}

void ls_read_more(dojio::SharedValue<LsOperation> self) {
  auto buffer = PmrVector<std::byte>(k_transfer_chunk, self->resource);
  self->stream.read(std::move(buffer),
                    [self](dojio::RingEngine& r, Result<dojio::ReadResult<PmrVector<std::byte>>> result) {
                      if (!result) {
                        self->callback(r, tl::unexpected(result.error()));
                        return;
                      }
                      if (result->size == 0) {
                        ls_finish(r, self);
                        return;
                      }
                      auto bytes = std::move(result->buffer);
                      const auto count = static_cast<std::size_t>(result->size);
                      bytes.resize(count);
                      append_bytes(self->buffer, bytes, count);
                      if (ls_complete(*self)) {
                        ls_finish(r, self);
                        return;
                      }
                      ls_read_more(self);
                    });
}

void ls_finish(dojio::RingEngine& ring, dojio::SharedValue<LsOperation> self) {
  // One pass to count the lines so the result vector allocates exactly once.
  std::size_t line_count = 0;
  for (const char c : self->buffer) {
    if (c == '\n') {
      line_count += 1U;
    }
  }
  PmrVector<RemoteFileEntry> entries(self->resource);
  entries.reserve(line_count);
  std::size_t start = 0;
  while (start < self->buffer.size()) {
    auto end = self->buffer.find('\n', start);
    if (end == std::string::npos) {
      break;
    }
    // Parse over a view to avoid a substr() allocation per line.
    const std::string_view line(self->buffer.data() + start, end - start);
    start = end + 1;
    if (line == "END") {
      break;
    }
    if (line.starts_with("ERROR")) {
      self->callback(ring, tl::unexpected(make_error(ErrorOpcode::IoFailure, trim(line.substr(5)))));
      return;
    }
    RemoteFileEntry entry;
    const auto first = line.find('\t');
    const auto second = line.find('\t', first + 1);
    const auto third = line.find('\t', second + 1);
    if (first == std::string::npos || second == std::string::npos || third == std::string::npos) {
      continue;
    }
    entry.name = std::string(line.substr(0, first));
    try {
      entry.size = static_cast<std::uint64_t>(std::stoull(std::string(line.substr(first + 1, second - first - 1))));
    } catch (...) {
      entry.size = 0;
    }
    entry.is_dir = line.substr(third + 1) == "1";
    entries.push_back(std::move(entry));
  }
  tailpeer::detail::log(LogLevel::Debug, "files: LS \"{}\" complete, {} entries", self->remote_path, entries.size());
  self->callback(ring, std::move(entries));
}

/// Data of one `GET <path>` client operation.
struct DownloadOperation {
  DownloadOperation(std::unique_ptr<Client> dl_client, TcpStream dl_stream, std::string dl_remote, std::string dl_local,
                    CopyCallback dl_callback, std::pmr::memory_resource* dl_resource)
      : client(std::move(dl_client)), stream(std::move(dl_stream)), remote_path(std::move(dl_remote)),
        local_path(std::move(dl_local)), callback(std::move(dl_callback)), resource(dl_resource) {}

  std::unique_ptr<Client> client;
  TcpStream stream;
  dojio::SharedValue<HeaderReader> header_reader;
  std::string remote_path;
  std::string local_path;
  CopyCallback callback;
  std::pmr::memory_resource* resource;
  std::uint64_t total = 0;
  std::uint64_t received = 0;
  int fd = -1;
};

void download_fail(dojio::RingEngine& ring, dojio::SharedValue<DownloadOperation> self, const TailpeerError& error);
void download_read_header(dojio::SharedValue<DownloadOperation> self);
void download_consume(dojio::RingEngine& ring, dojio::SharedValue<DownloadOperation> self, const std::string& bytes);
void download_read_body(dojio::RingEngine& ring, dojio::SharedValue<DownloadOperation> self);
void download_finish(dojio::RingEngine& ring, dojio::SharedValue<DownloadOperation> self);

void download_fail(dojio::RingEngine& ring, dojio::SharedValue<DownloadOperation> self, const TailpeerError& error) {
  if (self->fd >= 0) {
    ::close(self->fd);
    self->fd = -1;
  }
  self->callback(ring, tl::unexpected(error));
}

void download_start(dojio::SharedValue<DownloadOperation> self) {
  tailpeer::detail::log(LogLevel::Debug, "files: client requesting GET \"{}\" -> \"{}\"", self->remote_path,
                        self->local_path);
  self->stream.write(to_bytes(fmt::format("GET {}\n", self->remote_path), self->resource),
                     [self](dojio::RingEngine& r, Result<dojio::WriteResult<PmrVector<std::byte>>> written) {
                       if (!written) {
                         download_fail(r, self, written.error());
                         return;
                       }
                       download_read_header(self);
                     });
}

void download_read_header(dojio::SharedValue<DownloadOperation> self) {
  self->header_reader = dojio::SharedValue<HeaderReader>::make(
      self->resource, self->stream,
      [self](dojio::RingEngine& r, Result<std::pair<std::string, std::string>> result) {
        self->header_reader.reset();
        if (!result) {
          download_fail(r, self, result.error());
          return;
        }
        auto header = std::move(result->first);
        if (header.starts_with("ERROR")) {
          download_fail(r, self, make_error(ErrorOpcode::IoFailure, trim(header.substr(5))));
          return;
        }
        auto size = parse_size_header(header);
        if (!size) {
          download_fail(r, self, make_error(ErrorOpcode::IoFailure, "malformed SIZE response"));
          return;
        }
        self->total = *size;
        self->fd = ::open(self->local_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (self->fd < 0) {
          download_fail(r, self, make_error(ErrorOpcode::IoFailure, "cannot open local target", errno));
          return;
        }
        download_consume(r, self, result->second);
      },
      self->resource);
  header_reader_read_more(self->header_reader);
}

void download_consume(dojio::RingEngine& ring, dojio::SharedValue<DownloadOperation> self, const std::string& bytes) {
  if (!bytes.empty()) {
    if (!write_all(self->fd, reinterpret_cast<const std::byte*>(bytes.data()), bytes.size())) {
      download_fail(ring, self, make_error(ErrorOpcode::IoFailure, "cannot write local target", errno));
      return;
    }
    self->received += bytes.size();
  }
  if (self->received >= self->total) {
    download_finish(ring, self);
    return;
  }
  download_read_body(ring, self);
}

void download_read_body(dojio::RingEngine& ring, dojio::SharedValue<DownloadOperation> self) {
  (void)ring;
  auto buffer = PmrVector<std::byte>(k_transfer_chunk, self->resource);
  self->stream.read(
      std::move(buffer), [self](dojio::RingEngine& read_ring, Result<dojio::ReadResult<PmrVector<std::byte>>> result) {
        if (!result) {
          download_fail(read_ring, self, result.error());
          return;
        }
        if (result->size == 0) {
          if (self->received >= self->total) {
            download_finish(read_ring, self);
          } else {
            download_fail(read_ring, self, make_error(ErrorOpcode::Closed, "connection closed mid-transfer"));
          }
          return;
        }
        auto bytes = std::move(result->buffer);
        const auto count = static_cast<std::size_t>(result->size);
        if (!write_all(self->fd, bytes.data(), count)) {
          download_fail(read_ring, self, make_error(ErrorOpcode::IoFailure, "cannot write local target", errno));
          return;
        }
        self->received += count;
        if (self->received >= self->total) {
          download_finish(read_ring, self);
          return;
        }
        download_read_body(read_ring, self);
      });
}

void download_finish(dojio::RingEngine& ring, dojio::SharedValue<DownloadOperation> self) {
  if (self->fd >= 0) {
    ::close(self->fd);
    self->fd = -1;
  }
  CopyStats stats;
  stats.files_copied = 1;
  stats.bytes_copied = self->received;
  self->callback(ring, stats);
}

/// Data of one `PUT <path>` client operation.
struct UploadOperation {
  UploadOperation(std::unique_ptr<Client> ul_client, TcpStream ul_stream, std::string ul_local, std::string ul_remote,
                  CopyCallback ul_callback, std::pmr::memory_resource* ul_resource)
      : client(std::move(ul_client)), stream(std::move(ul_stream)), local_path(std::move(ul_local)),
        remote_path(std::move(ul_remote)), callback(std::move(ul_callback)), resource(ul_resource) {}

  std::unique_ptr<Client> client;
  TcpStream stream;
  dojio::SharedValue<HeaderReader> header_reader;
  std::string local_path;
  std::string remote_path;
  CopyCallback callback;
  std::pmr::memory_resource* resource;
  int fd = -1;
  std::uint64_t bytes_sent = 0;
  bool expecting_ready = false;
};

void upload_fail(dojio::RingEngine& ring, dojio::SharedValue<UploadOperation> self, const TailpeerError& error);
void upload_read_reply(dojio::RingEngine& ring, dojio::SharedValue<UploadOperation> self);
void upload_send_next(dojio::RingEngine& ring, dojio::SharedValue<UploadOperation> self);
void upload_finish(dojio::RingEngine& ring, dojio::SharedValue<UploadOperation> self);

void upload_fail(dojio::RingEngine& ring, dojio::SharedValue<UploadOperation> self, const TailpeerError& error) {
  if (self->fd >= 0) {
    ::close(self->fd);
    self->fd = -1;
  }
  self->callback(ring, tl::unexpected(error));
}

void upload_start(dojio::SharedValue<UploadOperation> self) {
  tailpeer::detail::log(LogLevel::Debug, "files: client uploading \"{}\" -> \"{}\"", self->local_path,
                        self->remote_path);
  self->stream.write(to_bytes(fmt::format("PUT {}\n", self->remote_path), self->resource),
                     [self](dojio::RingEngine& r, Result<dojio::WriteResult<PmrVector<std::byte>>> written) {
                       if (!written) {
                         upload_fail(r, self, written.error());
                         return;
                       }
                       self->expecting_ready = true;
                       upload_read_reply(r, self);
                     });
}

void upload_read_reply(dojio::RingEngine& ring, dojio::SharedValue<UploadOperation> self) {
  (void)ring;
  self->header_reader = dojio::SharedValue<HeaderReader>::make(
      self->resource, self->stream,
      [self](dojio::RingEngine& reply_ring, Result<std::pair<std::string, std::string>> result) {
        self->header_reader.reset();
        if (!result) {
          upload_fail(reply_ring, self, result.error());
          return;
        }
        auto header = std::move(result->first);
        if (header.starts_with("ERROR")) {
          upload_fail(reply_ring, self, make_error(ErrorOpcode::IoFailure, trim(header.substr(5))));
          return;
        }
        if (self->expecting_ready) {
          if (header != "READY") {
            upload_fail(reply_ring, self, make_error(ErrorOpcode::IoFailure, "unexpected server reply"));
            return;
          }
          self->expecting_ready = false;
          self->fd = ::open(self->local_path.c_str(), O_RDONLY);
          if (self->fd < 0) {
            upload_fail(reply_ring, self, make_error(ErrorOpcode::IoFailure, "cannot open local source", errno));
            return;
          }
          upload_send_next(reply_ring, self);
          return;
        }
        upload_finish(reply_ring, self);
      },
      self->resource);
  header_reader_read_more(self->header_reader);
}

void upload_send_next(dojio::RingEngine& ring, dojio::SharedValue<UploadOperation> self) {
  (void)ring;
  auto buffer = PmrVector<std::byte>(k_transfer_chunk, self->resource);
  const auto count = ::read(self->fd, buffer.data(), buffer.size());
  if (count < 0) {
    upload_fail(ring, self, make_error(ErrorOpcode::IoFailure, "cannot read local source", errno));
    return;
  }
  if (count == 0) {
    ::close(self->fd);
    self->fd = -1;
    self->stream.close_write([self](dojio::RingEngine& write_ring, Result<void>) {
      self->expecting_ready = false;
      upload_read_reply(write_ring, self);
    });
    return;
  }
  buffer.resize(static_cast<std::size_t>(count));
  self->bytes_sent += static_cast<std::uint64_t>(count);
  self->stream.write(std::move(buffer),
                     [self](dojio::RingEngine& write_ring, Result<dojio::WriteResult<PmrVector<std::byte>>> written) {
                       if (!written) {
                         upload_fail(write_ring, self, written.error());
                         return;
                       }
                       upload_send_next(write_ring, self);
                     });
}

void upload_finish(dojio::RingEngine& ring, dojio::SharedValue<UploadOperation> self) {
  CopyStats stats;
  stats.files_copied = 1;
  stats.bytes_copied = self->bytes_sent;
  self->callback(ring, stats);
}

} // namespace

Result<FileServiceConfig> FileServiceConfig::parse(std::string_view spec) {
  FileServiceConfig config;
  const auto colon = spec.rfind(':');
  if (colon != std::string_view::npos) {
    const auto suffix = spec.substr(colon + 1);
    std::optional<FileServeMode> mode;
    if (suffix == "ro") {
      mode = FileServeMode::ReadOnly;
    } else if (suffix == "rw") {
      mode = FileServeMode::ReadWrite;
    } else if (suffix == "wo") {
      mode = FileServeMode::WriteOnly;
    } else if (suffix == "wo+") {
      mode = FileServeMode::WriteOnlyPlus;
    }
    if (mode.has_value()) {
      config.directory = std::string(spec.substr(0, colon));
      config.mode = *mode;
      return config;
    }
  }
  config.directory = std::string(spec);
  return config;
}

namespace detail {

void attach_file_service_impl(dojio::RingEngine& ring, Server& server, FileServiceConfig config,
                              std::function<void(dojio::RingEngine&, Result<void>)> callback,
                              std::pmr::memory_resource* resource) {
  server.set_on_tcp([config, resource](dojio::RingEngine&, std::uint16_t, TcpStream stream) {
    auto session = dojio::SharedValue<FileSession>::make(resource, std::move(stream), config, resource);
    file_session_start(std::move(session));
  });
  callback(ring, Result<void>{});
}

void serve_files_impl(dojio::RingEngine& ring, ServerOptions server_opts, FileServiceConfig config,
                      std::function<void(dojio::RingEngine&, Result<Addr>)> on_listening,
                      std::function<void(dojio::RingEngine&, Result<void>)> callback,
                      std::pmr::memory_resource* resource) {
  auto server_result = Server::create(ring, std::move(server_opts), resource);
  if (!server_result) {
    callback(ring, tl::unexpected(server_result.error()));
    return;
  }
  // Keep the server alive for the lifetime of the engine through a
  // SharedValue holder captured by value in its own handlers (never a
  // std::shared_ptr between callbacks, per DOJIO_USAGE_GUIDELINE.md rule #2).
  struct ServerHolder {
    std::unique_ptr<Server> server;
  };
  auto holder = dojio::SharedValue<ServerHolder>::make(resource);
  holder->server = std::move(*server_result);
  Server* server = holder->server.get();
  server->set_on_tcp([holder, config, resource](dojio::RingEngine&, std::uint16_t, TcpStream stream) {
    auto session = dojio::SharedValue<FileSession>::make(resource, std::move(stream), config, resource);
    file_session_start(std::move(session));
  });
  (void)callback;
  server->start([holder, on_listening](dojio::RingEngine& r, Result<Addr> addr) {
    (void)holder;
    on_listening(r, addr);
  });
}

void list_files_impl(dojio::RingEngine& ring, LsOptions options, LsCallback callback,
                     std::pmr::memory_resource* resource) {
  auto client_result = Client::create(ring, options.client, resource);
  if (!client_result) {
    callback(ring, tl::unexpected(client_result.error()));
    return;
  }
  // The dial callback and the operation share the client through a SharedValue
  // state captured by value (never a std::shared_ptr between callbacks, per
  // DOJIO_USAGE_GUIDELINE.md rule #2).
  struct LsDialState {
    std::unique_ptr<Client> client;
    LsOptions options;
    LsCallback callback;
    std::pmr::memory_resource* resource = nullptr;
  };
  auto state = dojio::SharedValue<LsDialState>::make(resource);
  state->client = std::move(*client_result);
  state->options = options;
  state->callback = std::move(callback);
  state->resource = resource;
  state->client->dial_tcp_port(options.port, [state](dojio::RingEngine& r, Result<TcpStream> stream_result) mutable {
    if (!stream_result) {
      state->callback(r, tl::unexpected(stream_result.error()));
      return;
    }
    auto operation =
        dojio::SharedValue<LsOperation>::make(state->resource, std::move(state->client), std::move(*stream_result),
                                              state->options.remote_path, std::move(state->callback), state->resource);
    ls_start(std::move(operation));
  });
}

void copy_files_impl(dojio::RingEngine& ring, CpOptions options, CopyCallback callback,
                     std::pmr::memory_resource* resource) {
  if (options.sources.size() != 1U) {
    callback(ring, tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "copy_files supports exactly one source")));
    return;
  }
  if (options.recursive) {
    callback(ring, tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "recursive copy is not supported yet")));
    return;
  }
  auto client_result = Client::create(ring, options.client, resource);
  if (!client_result) {
    callback(ring, tl::unexpected(client_result.error()));
    return;
  }
  // The dial callback and the operation share the client through a SharedValue
  // state captured by value (never a std::shared_ptr between callbacks, per
  // DOJIO_USAGE_GUIDELINE.md rule #2).
  struct CpDialState {
    std::unique_ptr<Client> client;
    CpOptions options;
    CopyCallback callback;
    std::pmr::memory_resource* resource = nullptr;
  };
  auto state = dojio::SharedValue<CpDialState>::make(resource);
  state->client = std::move(*client_result);
  state->options = options;
  state->callback = std::move(callback);
  state->resource = resource;
  state->client->dial_tcp_port(options.port, [state](dojio::RingEngine& r, Result<TcpStream> stream_result) mutable {
    if (!stream_result) {
      state->callback(r, tl::unexpected(stream_result.error()));
      return;
    }
    if (state->options.direction == CopyDirection::Download) {
      auto operation = dojio::SharedValue<DownloadOperation>::make(
          state->resource, std::move(state->client), std::move(*stream_result), state->options.sources.front(),
          state->options.target, std::move(state->callback), state->resource);
      download_start(std::move(operation));
      return;
    }
    auto operation = dojio::SharedValue<UploadOperation>::make(
        state->resource, std::move(state->client), std::move(*stream_result), state->options.sources.front(),
        state->options.target, std::move(state->callback), state->resource);
    upload_start(std::move(operation));
  });
}

Result<void> attach_file_service(dojio::RingEngine& ring, Server& server, FileServiceConfig config,
                                 std::pmr::memory_resource* resource) {
  attach_file_service_impl(ring, server, std::move(config), [](dojio::RingEngine&, Result<void>) {}, resource);
  return {};
}

} // namespace detail

Result<void> attach_file_service(dojio::RingEngine& ring, Server& server, FileServiceConfig config,
                                 std::pmr::memory_resource* resource) {
  return detail::attach_file_service(ring, server, std::move(config), resource);
}

std::string format_ls_entry(const RemoteFileEntry& entry, bool long_format) {
  if (!long_format) {
    return entry.name;
  }
  return fmt::format("{} {:>10} {}", entry.is_dir ? "d" : "f", entry.size, entry.name);
}

bool split_remote_arg(std::string_view arg, std::string& out_host, std::string& out_path) {
  const auto colon = arg.find(':');
  // Mirror tailcat's scp-style parsing: the host must be at least two
  // characters and cannot contain a path separator, so Windows drive paths
  // and relative paths with a colon stay local.
  if (colon == std::string_view::npos || colon <= 1) {
    return false;
  }
  const auto host = arg.substr(0, colon);
  if (host.find('/') != std::string_view::npos || host.find('\\') != std::string_view::npos) {
    return false;
  }
  out_host = std::string(host);
  out_path = std::string(arg.substr(colon + 1));
  return true;
}

} // namespace tailpeer::services
