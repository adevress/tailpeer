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

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <dojio/dojio_memory.hpp>
#include <dojio/operations.hpp>
#include <dojio/timer.hpp>
#include <fmt/format.h>

#include "crypto.hpp"
#include "log.hpp"

namespace tailpeer::services {
namespace {

using LsCallback = std::function<void(dojio::RingEngine&, Result<PmrVector<RemoteFileEntry>>)>;
using CopyCallback = std::function<void(dojio::RingEngine&, Result<CopyStats>)>;
using HeaderCallback = std::function<void(dojio::RingEngine&, Result<std::pair<std::string, std::string>>)>;

constexpr std::size_t k_transfer_chunk = 64U * 1024U;

/// Caps on request/response buffers so a peer that never sends a delimiter
/// cannot grow them without bound (H-07).
constexpr std::size_t k_max_request_line = 8U * 1024U;
constexpr std::size_t k_max_response_header = 8U * 1024U;
constexpr std::size_t k_max_ls_response = 8U * 1024U * 1024U;

/// Drops a self-handle only after the current stack unwinds. Destroying the
/// owned state directly from a stream callback can free an object that is still
/// on the stack (H-07); the handle rides a zero-duration ring timer and is
/// released when the ring destroys that callback.
template <typename T> void retire_self(dojio::RingEngine& ring, dojio::SharedValue<T>& self) {
  if (!self) {
    return;
  }
  auto handle = std::move(self);
  ring.submit(dojio::Timer{std::chrono::nanoseconds{0}},
              [handle](dojio::RingEngine&, dojio::Result<dojio::TimeoutResult>) {});
}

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

/// Default mode for created files (PUT): rw-r--r--.
constexpr mode_t k_created_file_mode = 0644;

/// Resolves request paths strictly beneath the configured root directory.
///
/// The root is opened once at session start; every request component is walked
/// with openat(O_NOFOLLOW | O_DIRECTORY), so absolute paths, "..", NUL bytes and
/// symlinks can never escape the root (C-02). All failures (invalid path or
/// open error) return an owned fd of -1 and leave errno set.
class SecureRoot {
public:
  SecureRoot() = default;

  explicit SecureRoot(std::string_view directory) {
    const std::string path = directory.empty() ? std::string(".") : std::string(directory);
    fd_ = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  }

  ~SecureRoot() {
    if (fd_ >= 0) {
      ::close(fd_);
    }
  }

  SecureRoot(const SecureRoot&) = delete;
  SecureRoot& operator=(const SecureRoot&) = delete;
  SecureRoot(SecureRoot&& other) noexcept : fd_(std::exchange(other.fd_, -1)) {}
  SecureRoot& operator=(SecureRoot&& other) noexcept {
    if (this != &other) {
      if (fd_ >= 0) {
        ::close(fd_);
      }
      fd_ = std::exchange(other.fd_, -1);
    }
    return *this;
  }

  [[nodiscard]] bool valid() const noexcept { return fd_ >= 0; }

  /// Opens `relative` below the root with `flags` and `mode` (O_NOFOLLOW and
  /// O_CLOEXEC are always added). An empty/reduced path resolves to the root
  /// directory itself. Returns an owned fd, or -1 on an invalid or escaping path.
  [[nodiscard]] int open(std::string_view relative, int flags, mode_t mode = 0) const {
    if (fd_ < 0) {
      errno = ENOENT;
      return -1;
    }
    // Strip any leading slashes: absolute requests are interpreted relative to
    // the root rather than rejected, matching the previous CLI behaviour.
    std::size_t start = 0;
    while (start < relative.size() && relative[start] == '/') {
      start += 1U;
    }

    int current = ::dup(fd_);
    if (current < 0) {
      return -1;
    }

    // Walk every component but the last; each must be a real directory and a
    // symlink at any level is refused (O_NOFOLLOW fails with ELOOP).
    std::size_t pos = start;
    for (;;) {
      const std::size_t slash = relative.find('/', pos);
      if (slash == std::string_view::npos) {
        break;
      }
      const std::string_view component = relative.substr(pos, slash - pos);
      pos = slash + 1U;
      if (component.empty() || component == ".") {
        continue;
      }
      if (component == ".." || component.find('\0') != std::string_view::npos) {
        ::close(current);
        errno = ELOOP;
        return -1;
      }
      const std::string name(component);
      const int next = ::openat(current, name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
      ::close(current);
      if (next < 0) {
        return -1;
      }
      current = next;
    }

    const std::string_view last = relative.substr(pos);
    if (last.empty() || last == ".") {
      // The root (or an all-"."/slash path): only read/listing is meaningful.
      if ((flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC)) != 0) {
        ::close(current);
        errno = EISDIR;
        return -1;
      }
      return current;
    }
    if (last == ".." || last.find('\0') != std::string_view::npos) {
      ::close(current);
      errno = ELOOP;
      return -1;
    }
    const std::string name(last);
    const int fd = ::openat(current, name.c_str(), flags | O_NOFOLLOW | O_CLOEXEC, mode);
    ::close(current);
    return fd;
  }

private:
  int fd_ = -1;
};

std::string base_name(std::string_view path) {
  while (!path.empty() && path.back() == '/') {
    path.remove_suffix(1U);
  }
  const auto slash = path.find_last_of('/');
  return std::string(slash == std::string_view::npos ? path : path.substr(slash + 1U));
}

/// True when errno denotes an escaping/symlinked path rather than a plain miss.
bool is_access_denied(int error) noexcept {
  return error == ELOOP || error == EACCES || error == EPERM || error == EINVAL || error == ENOTDIR;
}

bool has_read_access(FileServeMode mode) { return mode == FileServeMode::ReadOnly || mode == FileServeMode::ReadWrite; }

bool has_write_access(FileServeMode mode) { return mode != FileServeMode::ReadOnly; }

/// True for the drop-box modes (`:wo`, `:wo+`): uploads are stored under a
/// server-chosen name and can never overwrite or probe an existing path (H-03).
bool is_drop_box(FileServeMode mode) {
  return mode == FileServeMode::WriteOnly || mode == FileServeMode::WriteOnlyPlus;
}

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

class FileSession {
public:
  friend void send_file_step(dojio::SharedValue<FileSession> self, dojio::SharedValue<int> fd);
  friend void receive_file_step(dojio::SharedValue<FileSession> self, dojio::SharedValue<int> fd);

  FileSession(dojio::RingEngine& ring, TcpStream stream, FileServiceConfig config, std::pmr::memory_resource* resource)
      : ring_(ring), resource_(resource), stream_(std::move(stream)), config_(std::move(config)),
        root_(config_.directory) {}

  /// The session is owned by a dojio::SharedValue (never a std::shared_ptr, per
  /// misc/DOJIO_USAGE_GUIDELINE.md rule #2); the stream read/write callbacks
  /// capture a copy of self_ by value.
  void set_self(dojio::SharedValue<FileSession> self) { self_ = std::move(self); }

  void start() { read_line(); }

  /// Breaks the self-reference cycle when the session terminates, without
  /// destroying the session inside a stream callback (H-07).
  void release_self() { retire_self(ring_, self_); }

private:
  void read_line() {
    auto buffer = PmrVector<std::byte>(4096, resource_);
    stream_.read(std::move(buffer),
                 [self = self_](dojio::RingEngine&, Result<dojio::ReadResult<PmrVector<std::byte>>> result) {
                   if (!result || result->size == 0) {
                     self->release_self();
                     return;
                   }
                   auto bytes = std::move(result->buffer);
                   const auto count = static_cast<std::size_t>(result->size);
                   bytes.resize(count);
                   append_bytes(self->line_buffer_, bytes, count);
                   if (self->line_buffer_.size() > k_max_request_line) {
                     self->release_self();
                     return;
                   }
                   auto newline = self->line_buffer_.find('\n');
                   if (newline == std::string::npos) {
                     self->read_line();
                     return;
                   }
                   auto line = self->line_buffer_.substr(0, newline);
                   self->line_buffer_.erase(0, newline + 1);
                   self->handle(trim(line));
                 });
  }

  void handle(const std::string& text) {
    tailpeer::detail::log(LogLevel::Debug, "files: server received request \"{}\"", text);
    if (text.starts_with("LS ")) {
      handle_ls(trim(text.substr(3)));
    } else if (text.starts_with("GET ")) {
      handle_get(trim(text.substr(4)));
    } else if (text.starts_with("PUT ")) {
      handle_put(trim(text.substr(4)));
    } else {
      tailpeer::detail::log(LogLevel::Warn, "files: server rejected unknown request \"{}\"", text);
      write_text("ERROR unknown command\n");
    }
  }

  void write_text(std::string text) {
    stream_.write(
        to_bytes(text, resource_),
        [self = self_](dojio::RingEngine&, Result<dojio::WriteResult<PmrVector<std::byte>>>) { self->read_line(); });
  }

  void handle_ls(const std::string& path) {
    if (!has_read_access(config_.mode)) {
      write_text("ERROR read disabled\n");
      return;
    }
    const int fd = root_.open(path, O_RDONLY);
    if (fd < 0) {
      write_text(is_access_denied(errno) ? "ERROR access denied\n" : "ERROR not found\n");
      return;
    }
    struct stat st{};
    if (::fstat(fd, &st) != 0) {
      ::close(fd);
      write_text("ERROR stat failed\n");
      return;
    }
    std::string response;
    response.reserve(256U);
    std::size_t entries = 0;
    if (S_ISDIR(st.st_mode)) {
      DIR* dir = ::fdopendir(fd); // takes ownership of fd
      if (dir == nullptr) {
        ::close(fd);
        write_text("ERROR not found\n");
        return;
      }
      for (;;) {
        errno = 0;
        dirent* entry = ::readdir(dir);
        if (entry == nullptr) {
          break;
        }
        const std::string_view name{entry->d_name};
        if (name == "." || name == "..") {
          continue;
        }
        struct stat entry_stat{};
        const bool have_stat = ::fstatat(::dirfd(dir), entry->d_name, &entry_stat, AT_SYMLINK_NOFOLLOW) == 0;
        const bool is_dir = have_stat && S_ISDIR(entry_stat.st_mode);
        const std::uint64_t size =
            have_stat && S_ISREG(entry_stat.st_mode) ? static_cast<std::uint64_t>(entry_stat.st_size) : 0U;
        // format_to appends directly: no per-entry temporary string. A symlink
        // is reported as a plain file and is never followed (C-02).
        fmt::format_to(std::back_inserter(response), "{}\t{}\t{}\t{}\n", name, size, is_dir ? "d" : "f",
                       is_dir ? 1 : 0);
        entries += 1U;
      }
      ::closedir(dir);
    } else if (S_ISREG(st.st_mode)) {
      const std::uint64_t size = static_cast<std::uint64_t>(st.st_size);
      fmt::format_to(std::back_inserter(response), "{}\t{}\tf\t0\n", base_name(path), size);
      entries = 1U;
      ::close(fd);
    } else {
      ::close(fd);
      write_text("ERROR not found\n");
      return;
    }
    response += "END\n";
    tailpeer::detail::log(LogLevel::Debug, "files: server listing \"{}\" -> {} entries", path, entries);
    write_text(std::move(response));
  }

  void handle_get(const std::string& path) {
    if (!has_read_access(config_.mode)) {
      write_text("ERROR read disabled\n");
      return;
    }
    const int fd = root_.open(path, O_RDONLY);
    if (fd < 0) {
      write_text(is_access_denied(errno) ? "ERROR access denied\n" : "ERROR not found\n");
      return;
    }
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
      ::close(fd);
      write_text("ERROR not found\n");
      return;
    }
    const auto size = static_cast<std::uint64_t>(st.st_size);
    tailpeer::detail::log(LogLevel::Debug, "files: server sending \"{}\" ({} bytes)", path, size);
    auto header = fmt::format("SIZE {}\n", size);
    stream_.write(to_bytes(header, resource_),
                  [self = self_, fd](dojio::RingEngine&, Result<dojio::WriteResult<PmrVector<std::byte>>> written) {
                    if (!written) {
                      ::close(fd);
                      self->stream_.close();
                      return;
                    }
                    self->send_file_fd(fd);
                  });
  }

  void send_file_fd(int fd) {
    if (fd < 0) {
      stream_.close();
      return;
    }
    auto holder = dojio::SharedValue<int>::make(resource_, fd);
    send_file_step(self_, holder);
  }

  /// Creates a fresh, server-chosen upload name in the root. `O_EXCL` guarantees
  /// that an existing file is never truncated, and a name collision is retried,
  /// so uploaders cannot infer filesystem state (H-03).
  int open_dropped_file() {
    for (int attempt = 0; attempt < 16; attempt += 1) {
      std::array<std::uint8_t, 16> token{};
      crypto::random_bytes(token);
      std::string name = "upload-";
      for (const auto byte : token) {
        fmt::format_to(std::back_inserter(name), "{:02x}", byte);
      }
      const int fd = root_.open(name, O_WRONLY | O_CREAT | O_EXCL, k_created_file_mode);
      if (fd >= 0) {
        return fd;
      }
      if (errno != EEXIST) {
        return -1;
      }
    }
    errno = EEXIST;
    return -1;
  }

  void handle_put(const std::string& path) {
    if (!has_write_access(config_.mode)) {
      write_text("ERROR write disabled\n");
      return;
    }
    int fd = -1;
    if (is_drop_box(config_.mode)) {
      // Drop box: the client-supplied path is ignored entirely; the server
      // chooses the name, so no overwrite and no existence oracle is possible.
      fd = open_dropped_file();
    } else {
      fd = root_.open(path, O_WRONLY | O_CREAT | O_TRUNC, k_created_file_mode);
    }
    if (fd < 0) {
      write_text(is_access_denied(errno) ? "ERROR access denied\n" : "ERROR cannot create\n");
      return;
    }
    tailpeer::detail::log(LogLevel::Debug, "files: server receiving upload (mode drop box: {})",
                          is_drop_box(config_.mode));
    stream_.write(to_bytes("READY\n", resource_),
                  [self = self_, fd](dojio::RingEngine&, Result<dojio::WriteResult<PmrVector<std::byte>>> written) {
                    if (!written) {
                      ::close(fd);
                      self->stream_.close();
                      return;
                    }
                    self->receive_file_fd(fd);
                  });
  }

  void receive_file_fd(int fd) {
    if (fd < 0) {
      stream_.close();
      return;
    }
    auto holder = dojio::SharedValue<int>::make(resource_, fd);
    receive_file_step(self_, holder);
  }

  void acknowledge_write() {
    stream_.write(to_bytes("OK\n", resource_),
                  [self = self_](dojio::RingEngine&, Result<dojio::WriteResult<PmrVector<std::byte>>>) {
                    self->stream_.close_write([](dojio::RingEngine&, Result<void>) {});
                  });
  }

  dojio::RingEngine& ring_;
  std::pmr::memory_resource* resource_;
  TcpStream stream_;
  FileServiceConfig config_;
  SecureRoot root_;
  std::string line_buffer_;
  dojio::SharedValue<FileSession> self_;
};

void send_file_step(dojio::SharedValue<FileSession> self, dojio::SharedValue<int> fd) {
  auto buffer = PmrVector<std::byte>(k_transfer_chunk, self->resource_);
  const auto count = ::read(*fd, buffer.data(), buffer.size());
  if (count <= 0) {
    ::close(*fd);
    *fd = -1;
    self->stream_.close_write([](dojio::RingEngine&, Result<void>) {});
    return;
  }
  buffer.resize(static_cast<std::size_t>(count));
  self->stream_.write(std::move(buffer),
                      [self, fd](dojio::RingEngine&, Result<dojio::WriteResult<PmrVector<std::byte>>> written) {
                        if (!written) {
                          if (*fd >= 0) {
                            ::close(*fd);
                            *fd = -1;
                          }
                          self->stream_.close();
                          return;
                        }
                        send_file_step(self, fd);
                      });
}

void receive_file_step(dojio::SharedValue<FileSession> self, dojio::SharedValue<int> fd) {
  auto buffer = PmrVector<std::byte>(k_transfer_chunk, self->resource_);
  self->stream_.read(std::move(buffer),
                     [self, fd](dojio::RingEngine&, Result<dojio::ReadResult<PmrVector<std::byte>>> result) {
                       if (!result) {
                         if (*fd >= 0) {
                           ::close(*fd);
                           *fd = -1;
                         }
                         self->stream_.close();
                         return;
                       }
                       if (result->size == 0) {
                         if (*fd >= 0) {
                           ::close(*fd);
                           *fd = -1;
                         }
                         self->acknowledge_write();
                         return;
                       }
                       auto bytes = std::move(result->buffer);
                       const auto count = static_cast<std::size_t>(result->size);
                       if (!write_all(*fd, bytes.data(), count)) {
                         ::close(*fd);
                         *fd = -1;
                         self->stream_.close();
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
class HeaderReader {
public:
  HeaderReader(dojio::RingEngine& ring, TcpStream stream, HeaderCallback callback, std::pmr::memory_resource* resource)
      : ring_(ring), stream_(std::move(stream)), resource_(resource), callback_(std::move(callback)) {}

  /// Owned by a dojio::SharedValue captured by value in the stream callbacks
  /// (DOJIO_USAGE_GUIDELINE.md rule #2).
  void set_self(dojio::SharedValue<HeaderReader> self) { self_ = std::move(self); }

  void start() { read_more(); }

  /// Breaks the self-reference cycle when the read terminates, without
  /// destroying the reader inside a stream callback (H-07).
  void release_self() { retire_self(ring_, self_); }

private:
  void read_more() {
    auto buffer = PmrVector<std::byte>(4096, resource_);
    stream_.read(std::move(buffer), [self = self_](dojio::RingEngine& ring,
                                                   Result<dojio::ReadResult<PmrVector<std::byte>>> result) {
      if (!result) {
        auto callback = std::move(self->callback_);
        self->release_self();
        callback(ring, tl::unexpected(result.error()));
        return;
      }
      if (result->size == 0) {
        auto callback = std::move(self->callback_);
        self->release_self();
        callback(ring, tl::unexpected(make_error(ErrorOpcode::Closed, "connection closed before response")));
        return;
      }
      auto bytes = std::move(result->buffer);
      const auto count = static_cast<std::size_t>(result->size);
      bytes.resize(count);
      append_bytes(self->buffer_, bytes, count);
      if (self->buffer_.size() > k_max_response_header) {
        auto callback = std::move(self->callback_);
        self->release_self();
        callback(ring, tl::unexpected(make_error(ErrorOpcode::IoFailure, "response header too large")));
        return;
      }
      auto newline = self->buffer_.find('\n');
      if (newline == std::string::npos) {
        self->read_more();
        return;
      }
      auto header = self->buffer_.substr(0, newline);
      auto rest = self->buffer_.substr(newline + 1);
      auto callback = std::move(self->callback_);
      self->release_self();
      callback(ring, std::make_pair(std::move(header), std::move(rest)));
    });
  }

  dojio::RingEngine& ring_;
  TcpStream stream_;
  std::pmr::memory_resource* resource_;
  HeaderCallback callback_;
  std::string buffer_;
  dojio::SharedValue<HeaderReader> self_;
};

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
class LsOperation {
public:
  LsOperation(dojio::RingEngine& ring, std::unique_ptr<Client> client, TcpStream stream, std::string remote_path,
              LsCallback callback, std::pmr::memory_resource* resource)
      : client_(std::move(client)), ring_(ring), resource_(resource), stream_(std::move(stream)),
        remote_path_(std::move(remote_path)), callback_(std::move(callback)) {}

  /// Owned by a dojio::SharedValue captured by value in the stream callbacks
  /// (DOJIO_USAGE_GUIDELINE.md rule #2).
  void set_self(dojio::SharedValue<LsOperation> self) { self_ = std::move(self); }

  /// Breaks the self-reference cycle when the operation terminates, without
  /// destroying it inside a stream callback (H-07).
  void release_self() { retire_self(ring_, self_); }

  void start() {
    tailpeer::detail::log(LogLevel::Debug, "files: client requesting LS \"{}\" over the tunnel", remote_path_);
    stream_.write(to_bytes(fmt::format("LS {}\n", remote_path_), resource_),
                  [self = self_](dojio::RingEngine&, Result<dojio::WriteResult<PmrVector<std::byte>>> written) {
                    if (!written) {
                      auto callback = std::move(self->callback_);
                      self->release_self();
                      callback(self->ring_, tl::unexpected(written.error()));
                      return;
                    }
                    self->read_more();
                  });
  }

private:
  void read_more() {
    auto buffer = PmrVector<std::byte>(k_transfer_chunk, resource_);
    stream_.read(std::move(buffer),
                 [self = self_](dojio::RingEngine& ring, Result<dojio::ReadResult<PmrVector<std::byte>>> result) {
                   if (!result) {
                     auto callback = std::move(self->callback_);
                     self->release_self();
                     callback(ring, tl::unexpected(result.error()));
                     return;
                   }
                   if (result->size == 0) {
                     self->finish(ring);
                     return;
                   }
                   auto bytes = std::move(result->buffer);
                   const auto count = static_cast<std::size_t>(result->size);
                   bytes.resize(count);
                   append_bytes(self->buffer_, bytes, count);
                   if (self->buffer_.size() > k_max_ls_response) {
                     auto callback = std::move(self->callback_);
                     self->release_self();
                     callback(ring, tl::unexpected(make_error(ErrorOpcode::IoFailure, "LS response too large")));
                     return;
                   }
                   if (self->complete()) {
                     self->finish(ring);
                     return;
                   }
                   self->read_more();
                 });
  }

  bool complete() const {
    if (buffer_.size() >= 4U && buffer_.compare(buffer_.size() - 4U, 4U, "END\n") == 0) {
      return true;
    }
    return buffer_.rfind("ERROR", 0) == 0 && buffer_.find('\n') != std::string::npos;
  }

  void finish(dojio::RingEngine& ring) {
    // One pass to count the lines so the result vector allocates exactly once.
    std::size_t line_count = 0;
    for (const char c : buffer_) {
      if (c == '\n') {
        line_count += 1U;
      }
    }
    PmrVector<RemoteFileEntry> entries(resource_);
    entries.reserve(line_count);
    std::size_t start = 0;
    while (start < buffer_.size()) {
      auto end = buffer_.find('\n', start);
      if (end == std::string::npos) {
        break;
      }
      // Parse over a view to avoid a substr() allocation per line.
      const std::string_view line(buffer_.data() + start, end - start);
      start = end + 1;
      if (line == "END") {
        break;
      }
      if (line.starts_with("ERROR")) {
        auto callback = std::move(callback_);
        release_self();
        callback(ring, tl::unexpected(make_error(ErrorOpcode::IoFailure, trim(line.substr(5)))));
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
    tailpeer::detail::log(LogLevel::Debug, "files: LS \"{}\" complete, {} entries", remote_path_, entries.size());
    auto callback = std::move(callback_);
    release_self();
    callback(ring, std::move(entries));
  }

  std::unique_ptr<Client> client_;
  dojio::RingEngine& ring_;
  std::pmr::memory_resource* resource_;
  TcpStream stream_;
  std::string remote_path_;
  LsCallback callback_;
  std::string buffer_;
  dojio::SharedValue<LsOperation> self_;
};

/// Client for `GET <path>`: streams the remote file into a local path.
class DownloadOperation {
public:
  DownloadOperation(dojio::RingEngine& ring, std::unique_ptr<Client> client, TcpStream stream, std::string remote_path,
                    std::string local_path, CopyCallback callback, std::pmr::memory_resource* resource)
      : client_(std::move(client)), ring_(ring), resource_(resource), stream_(std::move(stream)),
        remote_path_(std::move(remote_path)), local_path_(std::move(local_path)), callback_(std::move(callback)) {}

  /// Owned by a dojio::SharedValue captured by value in the stream callbacks
  /// (DOJIO_USAGE_GUIDELINE.md rule #2).
  void set_self(dojio::SharedValue<DownloadOperation> self) { self_ = std::move(self); }

  void start() {
    tailpeer::detail::log(LogLevel::Debug, "files: client requesting GET \"{}\" -> \"{}\"", remote_path_, local_path_);
    stream_.write(to_bytes(fmt::format("GET {}\n", remote_path_), resource_),
                  [self = self_](dojio::RingEngine&, Result<dojio::WriteResult<PmrVector<std::byte>>> written) {
                    if (!written) {
                      self->fail(written.error());
                      return;
                    }
                    self->read_header();
                  });
  }

private:
  void fail(const TailpeerError& error) {
    if (fd_ >= 0) {
      ::close(fd_);
      fd_ = -1;
    }
    auto callback = std::move(callback_);
    retire_self(ring_, self_);
    callback(ring_, tl::unexpected(error));
  }

  void read_header() {
    header_reader_ = dojio::SharedValue<HeaderReader>::make(
        resource_, ring_, stream_,
        [self = self_](dojio::RingEngine& ring, Result<std::pair<std::string, std::string>> result) {
          self->header_reader_.reset();
          if (!result) {
            self->fail(result.error());
            return;
          }
          auto header = std::move(result->first);
          if (header.starts_with("ERROR")) {
            self->fail(make_error(ErrorOpcode::IoFailure, trim(header.substr(5))));
            return;
          }
          auto size = parse_size_header(header);
          if (!size) {
            self->fail(make_error(ErrorOpcode::IoFailure, "malformed SIZE response"));
            return;
          }
          self->total_ = *size;
          self->fd_ = ::open(self->local_path_.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
          if (self->fd_ < 0) {
            self->fail(make_error(ErrorOpcode::IoFailure, "cannot open local target", errno));
            return;
          }
          self->consume(ring, result->second);
        },
        resource_);
    header_reader_->set_self(header_reader_);
    header_reader_->start();
  }

  void consume(dojio::RingEngine& ring, const std::string& bytes) {
    if (!bytes.empty()) {
      if (!write_all(fd_, reinterpret_cast<const std::byte*>(bytes.data()), bytes.size())) {
        fail(make_error(ErrorOpcode::IoFailure, "cannot write local target", errno));
        return;
      }
      received_ += bytes.size();
    }
    if (received_ >= total_) {
      finish(ring);
      return;
    }
    read_body(ring);
  }

  void read_body(dojio::RingEngine& ring) {
    auto buffer = PmrVector<std::byte>(k_transfer_chunk, resource_);
    stream_.read(std::move(buffer),
                 [self = self_](dojio::RingEngine& read_ring, Result<dojio::ReadResult<PmrVector<std::byte>>> result) {
                   if (!result) {
                     self->fail(result.error());
                     return;
                   }
                   if (result->size == 0) {
                     if (self->received_ >= self->total_) {
                       self->finish(read_ring);
                     } else {
                       self->fail(make_error(ErrorOpcode::Closed, "connection closed mid-transfer"));
                     }
                     return;
                   }
                   auto bytes = std::move(result->buffer);
                   const auto count = static_cast<std::size_t>(result->size);
                   if (!write_all(self->fd_, bytes.data(), count)) {
                     self->fail(make_error(ErrorOpcode::IoFailure, "cannot write local target", errno));
                     return;
                   }
                   self->received_ += count;
                   if (self->received_ >= self->total_) {
                     self->finish(read_ring);
                     return;
                   }
                   self->read_body(read_ring);
                 });
    (void)ring;
  }

  void finish(dojio::RingEngine& ring) {
    if (fd_ >= 0) {
      ::close(fd_);
      fd_ = -1;
    }
    CopyStats stats;
    stats.files_copied = 1;
    stats.bytes_copied = received_;
    auto callback = std::move(callback_);
    retire_self(ring_, self_);
    callback(ring, stats);
  }

  std::unique_ptr<Client> client_;
  dojio::RingEngine& ring_;
  std::pmr::memory_resource* resource_;
  TcpStream stream_;
  dojio::SharedValue<HeaderReader> header_reader_;
  std::string remote_path_;
  std::string local_path_;
  CopyCallback callback_;
  std::uint64_t total_ = 0;
  std::uint64_t received_ = 0;
  int fd_ = -1;
  dojio::SharedValue<DownloadOperation> self_;
};

/// Client for `PUT <path>`: streams a local file to the remote server.
class UploadOperation {
public:
  UploadOperation(dojio::RingEngine& ring, std::unique_ptr<Client> client, TcpStream stream, std::string local_path,
                  std::string remote_path, CopyCallback callback, std::pmr::memory_resource* resource)
      : client_(std::move(client)), ring_(ring), resource_(resource), stream_(std::move(stream)),
        local_path_(std::move(local_path)), remote_path_(std::move(remote_path)), callback_(std::move(callback)) {}

  /// Owned by a dojio::SharedValue captured by value in the stream callbacks
  /// (DOJIO_USAGE_GUIDELINE.md rule #2).
  void set_self(dojio::SharedValue<UploadOperation> self) { self_ = std::move(self); }

  void start() {
    tailpeer::detail::log(LogLevel::Debug, "files: client uploading \"{}\" -> \"{}\"", local_path_, remote_path_);
    stream_.write(to_bytes(fmt::format("PUT {}\n", remote_path_), resource_),
                  [self = self_](dojio::RingEngine& ring, Result<dojio::WriteResult<PmrVector<std::byte>>> written) {
                    if (!written) {
                      self->fail(written.error());
                      return;
                    }
                    self->expecting_ready_ = true;
                    self->read_reply(ring);
                  });
  }

private:
  void fail(const TailpeerError& error) {
    if (fd_ >= 0) {
      ::close(fd_);
      fd_ = -1;
    }
    auto callback = std::move(callback_);
    retire_self(ring_, self_);
    callback(ring_, tl::unexpected(error));
  }

  void read_reply(dojio::RingEngine& ring) {
    header_reader_ = dojio::SharedValue<HeaderReader>::make(
        resource_, ring_, stream_,
        [self = self_](dojio::RingEngine& reply_ring, Result<std::pair<std::string, std::string>> result) {
          self->header_reader_.reset();
          if (!result) {
            self->fail(result.error());
            return;
          }
          auto header = std::move(result->first);
          if (header.starts_with("ERROR")) {
            self->fail(make_error(ErrorOpcode::IoFailure, trim(header.substr(5))));
            return;
          }
          if (self->expecting_ready_) {
            if (header != "READY") {
              self->fail(make_error(ErrorOpcode::IoFailure, "unexpected server reply"));
              return;
            }
            self->expecting_ready_ = false;
            self->fd_ = ::open(self->local_path_.c_str(), O_RDONLY);
            if (self->fd_ < 0) {
              self->fail(make_error(ErrorOpcode::IoFailure, "cannot open local source", errno));
              return;
            }
            self->send_next(reply_ring);
            return;
          }
          self->finish(reply_ring);
        },
        resource_);
    header_reader_->set_self(header_reader_);
    header_reader_->start();
    (void)ring;
  }

  void send_next(dojio::RingEngine& ring) {
    (void)ring;
    auto buffer = PmrVector<std::byte>(k_transfer_chunk, resource_);
    const auto count = ::read(fd_, buffer.data(), buffer.size());
    if (count < 0) {
      fail(make_error(ErrorOpcode::IoFailure, "cannot read local source", errno));
      return;
    }
    if (count == 0) {
      ::close(fd_);
      fd_ = -1;
      stream_.close_write([self = self_](dojio::RingEngine& write_ring, Result<void>) {
        self->expecting_ready_ = false;
        self->read_reply(write_ring);
      });
      return;
    }
    buffer.resize(static_cast<std::size_t>(count));
    bytes_sent_ += static_cast<std::uint64_t>(count);
    stream_.write(std::move(buffer), [self = self_](dojio::RingEngine& write_ring,
                                                    Result<dojio::WriteResult<PmrVector<std::byte>>> written) {
      if (!written) {
        self->fail(written.error());
        return;
      }
      self->send_next(write_ring);
    });
  }

  void finish(dojio::RingEngine& ring) {
    CopyStats stats;
    stats.files_copied = 1;
    stats.bytes_copied = bytes_sent_;
    auto callback = std::move(callback_);
    retire_self(ring_, self_);
    callback(ring, stats);
  }

  std::unique_ptr<Client> client_;
  dojio::RingEngine& ring_;
  std::pmr::memory_resource* resource_;
  TcpStream stream_;
  dojio::SharedValue<HeaderReader> header_reader_;
  std::string local_path_;
  std::string remote_path_;
  CopyCallback callback_;
  int fd_ = -1;
  std::uint64_t bytes_sent_ = 0;
  bool expecting_ready_ = false;
  dojio::SharedValue<UploadOperation> self_;
};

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
  server.set_on_tcp([config, resource](dojio::RingEngine& r, std::uint16_t port, TcpStream stream) {
    // Serve strictly on the configured port (H-08), not all 65,536 ports.
    if (port != config.port) {
      stream.close();
      return;
    }
    auto session = dojio::SharedValue<FileSession>::make(resource, r, std::move(stream), config, resource);
    session->set_self(session);
    session->start();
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
  server->set_on_tcp([holder, config, resource](dojio::RingEngine& r, std::uint16_t port, TcpStream stream) {
    // Serve strictly on the configured port (H-08), not all 65,536 ports.
    if (port != config.port) {
      stream.close();
      return;
    }
    auto session = dojio::SharedValue<FileSession>::make(resource, r, std::move(stream), config, resource);
    session->set_self(session);
    session->start();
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
        dojio::SharedValue<LsOperation>::make(state->resource, r, std::move(state->client), std::move(*stream_result),
                                              state->options.remote_path, std::move(state->callback), state->resource);
    operation->set_self(operation);
    operation->start();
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
          state->resource, r, std::move(state->client), std::move(*stream_result), state->options.sources.front(),
          state->options.target, std::move(state->callback), state->resource);
      operation->set_self(operation);
      operation->start();
      return;
    }
    auto operation = dojio::SharedValue<UploadOperation>::make(
        state->resource, r, std::move(state->client), std::move(*stream_result), state->options.sources.front(),
        state->options.target, std::move(state->callback), state->resource);
    operation->set_self(operation);
    operation->start();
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
