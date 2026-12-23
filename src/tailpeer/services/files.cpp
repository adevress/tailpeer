#include <tailpeer/services/files.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <dojio/dojio_memory.hpp>
#include <dojio/fiber.hpp>
#include <dojio/operations.hpp>
#include <fmt/format.h>

#include "crypto.hpp"
#include "log.hpp"
#include "net_util.hpp"

namespace tailpeer::services {
namespace {

constexpr std::size_t k_transfer_chunk = 64U * 1024U;
constexpr std::size_t k_read_buffer_size = 8U * 1024U;
constexpr std::uint64_t k_max_line_length = 64U * 1024U;
constexpr std::uint64_t k_max_ls_entries = 10000U;
constexpr std::uint64_t k_max_upload_size = 1024ULL * 1024ULL * 1024ULL;
constexpr std::uint64_t k_max_download_size = 1024ULL * 1024ULL * 1024ULL;
constexpr std::uint64_t k_max_concurrent_connections = 64U;
constexpr std::size_t k_no_newline = static_cast<std::size_t>(-1);
constexpr std::size_t k_max_path_components = 128U;
constexpr std::size_t k_ls_flush_threshold = 16U * 1024U;
constexpr std::int32_t k_dir_open_flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
constexpr std::int32_t k_read_open_flags = O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC;
constexpr std::int32_t k_write_open_flags = O_WRONLY | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC;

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

bool has_control_newline(std::string_view text) noexcept {
  for (const char c : text) {
    if (c == '\n' || c == '\r' || c == '\0') {
      return true;
    }
  }
  return false;
}

/// Owns a regular descriptor outside the dojio operation lifetime. Closing is
/// synchronous in the destructor so returning from a suspended fiber never leaves
/// a descriptor open; filesystem operations themselves still go through dojio.
class OwnedFd {
public:
  OwnedFd() noexcept = default;
  explicit OwnedFd(dojio::FileDescriptor fd) noexcept : fd_(fd) {}
  OwnedFd(const OwnedFd&) = delete;
  OwnedFd& operator=(const OwnedFd&) = delete;
  OwnedFd(OwnedFd&& other) noexcept : fd_(std::exchange(other.fd_, dojio::FileDescriptor{})) {}
  OwnedFd& operator=(OwnedFd&& other) noexcept {
    if (this != &other) {
      reset();
      fd_ = std::exchange(other.fd_, dojio::FileDescriptor{});
    }
    return *this;
  }
  ~OwnedFd() { reset(); }

  void reset() noexcept {
    if (fd_) {
      static_cast<void>(::close(fd_.value()));
      fd_ = dojio::FileDescriptor{};
    }
  }

  [[nodiscard]] dojio::FileDescriptor get() const noexcept { return fd_; }
  [[nodiscard]] bool valid() const noexcept { return static_cast<bool>(fd_); }
  [[nodiscard]] dojio::FileDescriptor release() noexcept {
    const dojio::FileDescriptor fd = fd_;
    fd_ = dojio::FileDescriptor{};
    return fd;
  }

private:
  dojio::FileDescriptor fd_{};
};

/// Splits a wire path into lexical components rooted at the served directory.
/// ".." can never escape the root: reader modes clamp the traversal to the root
/// (preserving LS ".." -> root), write modes reject it. All later filesystem
/// access is descriptor-relative and opens every component with O_NOFOLLOW.
Result<std::vector<std::string>> parse_relative_path(std::string_view path, bool clamp_lexical_traversal) {
  if (has_control_newline(path)) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "path contains invalid control characters"));
  }
  std::vector<std::string> components;
  std::size_t begin = 0;
  while (begin <= path.size()) {
    const std::size_t slash = path.find('/', begin);
    const std::size_t end = slash == std::string_view::npos ? path.size() : slash;
    const std::string_view component = path.substr(begin, end - begin);
    if (component.empty() || component == ".") {
      // Skip empty and "." components.
    } else if (component == "..") {
      if (components.empty()) {
        if (clamp_lexical_traversal) {
          return std::vector<std::string>{};
        }
        return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "path escapes served root"));
      }
      components.pop_back();
    } else {
      if (components.size() >= k_max_path_components) {
        return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "path has too many components"));
      }
      components.emplace_back(component);
    }
    if (slash == std::string_view::npos) {
      break;
    }
    begin = slash + 1U;
  }
  return components;
}

Result<OwnedFd> open_root_directory(const std::string& directory) {
  auto opened = dojio::effio::open(directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (!opened) {
    return tl::unexpected(detail::from_dojio_error(opened.error(), "cannot open served root directory"));
  }
  return OwnedFd{opened->fd};
}

Result<OwnedFd> open_directory_chain(OwnedFd current, std::span<const std::string> components) {
  for (const auto& component : components) {
    auto opened = dojio::effio::open_at(current.get(), component, k_dir_open_flags, 0U);
    if (!opened) {
      return tl::unexpected(detail::from_dojio_error(opened.error(), "cannot open served directory component"));
    }
    current = OwnedFd{opened->fd};
  }
  return current;
}

Result<OwnedFd> open_parent_directory(OwnedFd root, const std::vector<std::string>& components) {
  if (components.empty()) {
    return root;
  }
  return open_directory_chain(std::move(root), std::span<const std::string>(components.data(), components.size() - 1U));
}

std::string random_dropbox_name() {
  std::array<std::uint8_t, 16> bytes{};
  crypto::random_bytes(bytes);
  static constexpr char k_hex[] = "0123456789abcdef";
  std::string name = "upload-";
  name.reserve(7U + 32U);
  for (const std::uint8_t byte : bytes) {
    name.push_back(k_hex[(byte >> 4U) & 0x0FU]);
    name.push_back(k_hex[byte & 0x0FU]);
  }
  return name;
}

bool has_read_access(FileServeMode mode) { return mode == FileServeMode::ReadOnly || mode == FileServeMode::ReadWrite; }

bool has_write_access(FileServeMode mode) { return mode != FileServeMode::ReadOnly; }

/// Reinterprets text as the byte span TcpStream::write takes, so protocol
/// strings are written without an intermediate copy.
std::span<const std::byte> as_bytes(std::string_view text) noexcept {
  return std::as_bytes(std::span<const char>(text.data(), text.size()));
}

Result<void> write_text(TcpStream& stream, std::string_view text) { return stream.write(as_bytes(text)); }

/// Parses a non-negative decimal integer; a malformed field yields 0, which is
/// what the old stoull-based parser reported for a bad entry.
std::uint64_t parse_uint(std::string_view text) {
  std::uint64_t value = 0;
  for (const char c : text) {
    if (c < '0' || c > '9') {
      return 0;
    }
    const std::uint64_t digit = static_cast<std::uint64_t>(c - '0');
    if (value > (std::numeric_limits<std::uint64_t>::max() - digit) / 10U) {
      return std::numeric_limits<std::uint64_t>::max();
    }
    value = (value * 10U) + digit;
  }
  return value;
}

std::optional<std::uint64_t> parse_size_header(std::string_view header) {
  if (!header.starts_with("SIZE ")) {
    return std::nullopt;
  }
  const auto digits = header.substr(5);
  if (digits.empty()) {
    return std::nullopt;
  }
  for (const char c : digits) {
    if (c < '0' || c > '9') {
      return std::nullopt;
    }
  }
  return parse_uint(digits);
}

Result<OwnedFd> open_local_file(std::string_view path, std::int32_t flags, std::uint32_t mode) {
  auto opened = dojio::effio::open_at(dojio::FileDescriptor{dojio::k_at_fdcwd}, path, flags, mode);
  if (!opened) {
    return tl::unexpected(detail::from_dojio_error(opened.error(), fmt::format("cannot open \"{}\"", path)));
  }
  return OwnedFd{opened->fd};
}

/// Closes a client tunnel stream when the operation returns, so the peer's
/// server fiber parked in drain_peer is released even on error paths.
class StreamGuard {
public:
  explicit StreamGuard(TcpStream& stream) : stream_(stream) {}
  StreamGuard(const StreamGuard&) = delete;
  StreamGuard& operator=(const StreamGuard&) = delete;
  ~StreamGuard() { stream_.close(); }

private:
  TcpStream& stream_;
};

/// Buffered reader over one tunnel stream. Line reads and the raw body reads of
/// the PUT / GET paths share the same pending buffer, so a peer that pipelines
/// the body right after the request line loses nothing. Reading a line is
/// bounded by k_max_line_length.
class StreamReader {
public:
  StreamReader(TcpStream& stream, std::pmr::memory_resource* resource)
      : stream_(stream), buffer_(k_read_buffer_size, resource) {}

  StreamReader(const StreamReader&) = delete;
  StreamReader& operator=(const StreamReader&) = delete;
  StreamReader(StreamReader&&) = delete;
  StreamReader& operator=(StreamReader&&) = delete;

  /// Reads one newline-terminated line without its terminator. Returns an empty
  /// optional when the peer closed before the start of a new line.
  [[nodiscard]] Result<std::optional<std::string>> read_line() {
    std::string line;
    for (;;) {
      const std::size_t newline = find_newline();
      const std::size_t segment_end = newline != k_no_newline ? newline : end_;
      const std::uint64_t length = static_cast<std::uint64_t>(line.size() + (segment_end - begin_));
      if (length > k_max_line_length) {
        return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "protocol line exceeds the length limit"));
      }
      line.append(text() + begin_, segment_end - begin_);
      if (newline != k_no_newline) {
        begin_ = newline + 1U;
        return std::optional<std::string>(std::move(line));
      }
      begin_ = 0;
      end_ = 0;
      auto filled = fill();
      if (!filled) {
        return tl::unexpected(filled.error());
      }
      if (!*filled) {
        if (line.empty()) {
          return std::optional<std::string>{};
        }
        return tl::unexpected(make_error(ErrorOpcode::EndOfFile, "connection closed mid-line"));
      }
    }
  }

  /// Reads up to out.size() bytes, serving buffered bytes first. 0 means EOF.
  [[nodiscard]] Result<std::uint64_t> read(std::span<std::byte> out) {
    if (begin_ < end_) {
      const std::size_t count = std::min(end_ - begin_, out.size());
      std::memcpy(out.data(), buffer_.data() + begin_, count);
      begin_ += count;
      return static_cast<std::uint64_t>(count);
    }
    return stream_.read(out);
  }

private:
  [[nodiscard]] Result<bool> fill() {
    auto count = stream_.read(std::span<std::byte>(buffer_.data(), buffer_.size()));
    if (!count) {
      return tl::unexpected(count.error());
    }
    begin_ = 0;
    end_ = static_cast<std::size_t>(*count);
    return *count != 0U;
  }

  [[nodiscard]] std::size_t find_newline() const noexcept {
    for (std::size_t index = begin_; index < end_; index += 1U) {
      if (buffer_[index] == std::byte{'\n'}) {
        return index;
      }
    }
    return k_no_newline;
  }

  [[nodiscard]] const char* text() const noexcept { return reinterpret_cast<const char*>(buffer_.data()); }

  TcpStream& stream_;
  PmrVector<std::byte> buffer_;
  std::size_t begin_ = 0;
  std::size_t end_ = 0;
};

// ---------------------------------------------------------------------------
// Server side: one request per incoming tunnel stream. The line protocol is
//   LS <path>\n   -> one "<name>\t<size>\t<f|d>\t<is_dir>\n" line per entry,
//                    followed by "END\n", or "ERROR <reason>\n".
//   GET <path>\n  -> "SIZE <n>\n" followed by <n> raw bytes, or "ERROR ...\n".
//   PUT <path>\n  -> "READY\n" followed by raw bytes up to FIN, then "OK\n".
// ---------------------------------------------------------------------------

/// Streams LS response lines in bounded chunks so a large directory listing is
/// never staged in memory as one string.
class LsResponseWriter {
public:
  explicit LsResponseWriter(TcpStream& stream) : stream_(stream) { buffer_.reserve(k_ls_flush_threshold + 512U); }

  Result<void> append(std::string_view text) {
    buffer_.append(text);
    if (buffer_.size() >= k_ls_flush_threshold) {
      return flush();
    }
    return {};
  }

  Result<void> flush() {
    if (buffer_.empty()) {
      return {};
    }
    if (auto written = write_text(stream_, buffer_); !written) {
      return written;
    }
    buffer_.clear();
    return {};
  }

private:
  TcpStream& stream_;
  std::string buffer_;
};

Result<void> serve_ls(TcpStream& stream, const FileServiceConfig& config, const std::string& path,
                      std::pmr::memory_resource* resource) {
  if (!has_read_access(config.mode)) {
    return write_text(stream, "ERROR read disabled\n");
  }
  auto components = parse_relative_path(path, true);
  if (!components) {
    return write_text(stream, "ERROR invalid path\n");
  }
  auto root = open_root_directory(config.directory);
  if (!root) {
    return write_text(stream, "ERROR invalid path\n");
  }
  OwnedFd target;
  if (components->empty()) {
    target = std::move(*root);
  } else {
    auto parent = open_parent_directory(std::move(*root), *components);
    if (!parent) {
      return write_text(stream, "ERROR invalid path\n");
    }
    auto opened = dojio::effio::open_at(parent->get(), components->back(), k_read_open_flags, 0U);
    if (!opened) {
      return write_text(stream, "ERROR not found\n");
    }
    target = OwnedFd{opened->fd};
  }
  const auto stat_result = dojio::effio::fstat(target.get());
  if (!stat_result) {
    return write_text(stream, "ERROR not found\n");
  }
  LsResponseWriter writer(stream);
  std::uint64_t entries = 0;
  const bool is_directory = S_ISDIR(stat_result->st_mode);
  if (is_directory) {
    const dojio::FileDescriptor dir_fd = target.get();
    dojio::DirHandle handle{target.release(), resource};
    dojio::effio::DirStream dir_stream{std::move(handle), dojio::ReaddirOptions{}, resource};
    for (;;) {
      auto next = dir_stream.next();
      if (!next) {
        if (auto flushed = writer.flush(); !flushed) {
          return flushed;
        }
        return write_text(stream, "ERROR listing failed\n");
      }
      if (!next->has_value()) {
        break;
      }
      if (entries >= k_max_ls_entries) {
        break;
      }
      const dojio::DirEntry entry = **next;
      const std::string name(entry.name);
      if (has_control_newline(name) || name.find('\t') != std::string::npos) {
        continue;
      }
      entries += 1U;
      bool entry_is_dir = entry.type == dojio::DirEntryType::Directory;
      std::uint64_t size = 0;
      if (entry.type != dojio::DirEntryType::Symlink) {
        auto child = dojio::effio::open_at(dir_fd, name, k_read_open_flags, 0U);
        if (child) {
          OwnedFd child_fd{child->fd};
          auto child_stat = dojio::effio::fstat(child_fd.get());
          if (child_stat) {
            entry_is_dir = S_ISDIR(child_stat->st_mode);
            if (!entry_is_dir && S_ISREG(child_stat->st_mode) && child_stat->st_size >= 0) {
              size = static_cast<std::uint64_t>(child_stat->st_size);
            }
          }
        }
      }
      if (auto appended = writer.append(
              fmt::format("{}\t{}\t{}\t{}\n", name, size, entry_is_dir ? "d" : "f", entry_is_dir ? "1" : "0"));
          !appended) {
        return appended;
      }
    }
  } else if (S_ISREG(stat_result->st_mode) && !components->empty()) {
    entries = 1U;
    const std::string& name = components->back();
    if (!has_control_newline(name) && name.find('\t') == std::string::npos) {
      const std::uint64_t size = stat_result->st_size >= 0 ? static_cast<std::uint64_t>(stat_result->st_size) : 0U;
      if (auto appended = writer.append(fmt::format("{}\t{}\tf\t0\n", name, size)); !appended) {
        return appended;
      }
    }
  } else {
    return write_text(stream, "ERROR not found\n");
  }
  if (auto appended = writer.append("END\n"); !appended) {
    return appended;
  }
  detail::log(LogLevel::Debug, "files: server listing \"{}\" -> {} entries", path, entries);
  return writer.flush();
}

Result<void> serve_get(TcpStream& stream, const FileServiceConfig& config, const std::string& path,
                       std::pmr::memory_resource* resource) {
  if (!has_read_access(config.mode)) {
    return write_text(stream, "ERROR read disabled\n");
  }
  auto components = parse_relative_path(path, false);
  if (!components || components->empty()) {
    return write_text(stream, "ERROR invalid path\n");
  }
  auto root = open_root_directory(config.directory);
  if (!root) {
    return write_text(stream, "ERROR invalid path\n");
  }
  auto parent = open_parent_directory(std::move(*root), *components);
  if (!parent) {
    return write_text(stream, "ERROR not found\n");
  }
  auto opened = dojio::effio::open_at(parent->get(), components->back(), k_read_open_flags, 0U);
  if (!opened) {
    return write_text(stream, "ERROR not found\n");
  }
  OwnedFd file{opened->fd};
  const auto stat_result = dojio::effio::fstat(file.get());
  if (!stat_result || !S_ISREG(stat_result->st_mode) || stat_result->st_size < 0) {
    return write_text(stream, "ERROR not found\n");
  }
  const auto size = static_cast<std::uint64_t>(stat_result->st_size);
  detail::log(LogLevel::Debug, "files: server sending \"{}\" ({} bytes)", path, size);
  if (auto header = write_text(stream, fmt::format("SIZE {}\n", size)); !header) {
    return header;
  }
  std::uint64_t remaining = size;
  PmrVector<std::byte> buffer(k_transfer_chunk, resource);
  while (remaining > 0U) {
    const std::size_t to_read = static_cast<std::size_t>(std::min<std::uint64_t>(k_transfer_chunk, remaining));
    buffer.resize(to_read);
    auto read_result = dojio::effio::read(file.get(), std::move(buffer));
    if (!read_result) {
      return tl::unexpected(detail::from_dojio_error(read_result.error(), "cannot read the served file"));
    }
    const std::uint64_t count = read_result->size;
    buffer = std::move(read_result->buffer);
    if (count == 0U) {
      break;
    }
    const auto bytes = std::span<const std::byte>(buffer.data(), static_cast<std::size_t>(count));
    if (auto written = stream.write(bytes); !written) {
      return written;
    }
    remaining -= std::min<std::uint64_t>(remaining, count);
  }
  return {};
}

Result<void> serve_put(TcpStream& stream, StreamReader& reader, const FileServiceConfig& config,
                       const std::string& path, std::pmr::memory_resource* resource) {
  if (!has_write_access(config.mode)) {
    return write_text(stream, "ERROR write disabled\n");
  }
  auto root = open_root_directory(config.directory);
  if (!root) {
    return write_text(stream, "ERROR invalid path\n");
  }
  OwnedFd parent;
  std::string leaf;
  std::int32_t open_flags = k_write_open_flags;
  if (config.mode == FileServeMode::WriteOnly || config.mode == FileServeMode::WriteOnlyPlus) {
    // Drop-box hardening: write-only modes ignore the sender's filename and
    // create every upload under a fresh server-chosen name with O_EXCL.
    parent = std::move(*root);
    leaf = random_dropbox_name();
    open_flags |= O_EXCL;
  } else {
    auto components = parse_relative_path(path, false);
    if (!components || components->empty()) {
      return write_text(stream, "ERROR invalid path\n");
    }
    auto opened_parent = open_parent_directory(std::move(*root), *components);
    if (!opened_parent) {
      return write_text(stream, "ERROR invalid path\n");
    }
    parent = std::move(*opened_parent);
    leaf = components->back();
    open_flags |= O_TRUNC;
  }
  detail::log(LogLevel::Debug, "files: server receiving \"{}\"", leaf);
  auto opened = dojio::effio::open_at(parent.get(), leaf, open_flags, 0644U);
  if (!opened) {
    return write_text(stream, "ERROR cannot open target\n");
  }
  OwnedFd file{opened->fd};
  const auto stat_result = dojio::effio::fstat(file.get());
  if (!stat_result || !S_ISREG(stat_result->st_mode)) {
    file.reset();
    return write_text(stream, "ERROR cannot open target\n");
  }
  const auto cleanup_partial = [&file, &parent, &leaf]() {
    file.reset();
    static_cast<void>(dojio::effio::unlink_at(parent.get(), leaf, 0U));
  };
  if (auto ready = write_text(stream, "READY\n"); !ready) {
    cleanup_partial();
    return ready;
  }
  PmrVector<std::byte> buffer(k_transfer_chunk, resource);
  std::uint64_t total = 0;
  for (;;) {
    auto chunk = reader.read(std::span<std::byte>(buffer.data(), buffer.size()));
    if (!chunk) {
      cleanup_partial();
      return tl::unexpected(chunk.error());
    }
    if (*chunk == 0U) {
      break;
    }
    if (total > k_max_upload_size || *chunk > k_max_upload_size - total) {
      cleanup_partial();
      return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "upload exceeds the maximum file size"));
    }
    total += *chunk;
    const auto bytes = std::span<const std::byte>(buffer.data(), static_cast<std::size_t>(*chunk));
    if (auto written = detail::file_write_all(file.get(), bytes); !written) {
      cleanup_partial();
      return tl::unexpected(written.error());
    }
  }
  file.reset();
  return write_text(stream, "OK\n");
}

Result<void> serve_request(TcpStream& stream, StreamReader& reader, const FileServiceConfig& config,
                           const std::string& request, std::pmr::memory_resource* resource) {
  if (request.starts_with("LS ")) {
    return serve_ls(stream, config, trim(request.substr(3)), resource);
  }
  if (request.starts_with("GET ")) {
    return serve_get(stream, config, trim(request.substr(4)), resource);
  }
  if (request.starts_with("PUT ")) {
    return serve_put(stream, reader, config, trim(request.substr(4)), resource);
  }
  detail::log(LogLevel::Warn, "files: server rejected unknown request \"{}\"", request);
  return write_text(stream, "ERROR unknown command\n");
}

/// Discards whatever the peer still sends so the response stays queued until the
/// peer is done with the stream, exactly like the old read loop that kept a
/// session alive after its reply.
void drain_peer(StreamReader& reader) {
  std::array<std::byte, 512> sink{};
  for (;;) {
    auto count = reader.read(std::span<std::byte>(sink.data(), sink.size()));
    if (!count || *count == 0U) {
      return;
    }
  }
}

void serve_connection(TcpStream stream, FileServiceConfig config, std::pmr::memory_resource* resource) {
  StreamReader reader(stream, resource);
  auto request_line = reader.read_line();
  if (!request_line) {
    detail::log(LogLevel::Warn, "files: cannot read the request line: {}", request_line.error().message);
    stream.close();
    return;
  }
  if (!request_line->has_value()) {
    return;
  }
  const std::string request = trim(**request_line);
  detail::log(LogLevel::Debug, "files: server received request \"{}\"", request);
  if (auto served = serve_request(stream, reader, config, request, resource); !served) {
    detail::log(LogLevel::Warn, "files: request \"{}\" failed: {}", request, served.error().message);
    stream.close();
    return;
  }
  if (auto closed = stream.close_write(); !closed) {
    detail::log(LogLevel::Warn, "files: cannot half-close the session: {}", closed.error().message);
    stream.close();
    return;
  }
  drain_peer(reader);
}

// ---------------------------------------------------------------------------
// Client side helpers.
// ---------------------------------------------------------------------------

/// Reads the next reply line from the server and turns an ERROR reply into an
/// IoFailure, as the old header reader did.
Result<std::string> read_reply_line(StreamReader& reader) {
  auto line = reader.read_line();
  if (!line) {
    return tl::unexpected(line.error());
  }
  if (!line->has_value()) {
    return tl::unexpected(make_error(ErrorOpcode::Closed, "connection closed before response"));
  }
  std::string text = trim(**line);
  if (text.starts_with("ERROR")) {
    return tl::unexpected(make_error(ErrorOpcode::IoFailure, trim(text.substr(5))));
  }
  return text;
}

std::string make_partial_target_path(std::string_view target) {
  const std::size_t slash = target.rfind('/');
  const std::string directory =
      slash == std::string_view::npos ? std::string{} : std::string(target.substr(0, slash + 1U));
  const std::string base =
      slash == std::string_view::npos ? std::string(target) : std::string(target.substr(slash + 1U));
  std::array<std::uint8_t, 8> bytes{};
  crypto::random_bytes(bytes);
  static constexpr char k_hex[] = "0123456789abcdef";
  std::string suffix;
  suffix.reserve(bytes.size() * 2U);
  for (const std::uint8_t byte : bytes) {
    suffix.push_back(k_hex[(byte >> 4U) & 0x0FU]);
    suffix.push_back(k_hex[byte & 0x0FU]);
  }
  return directory + "." + base + ".tailpeer-" + suffix + ".part";
}

Result<CopyStats> download_file(TcpStream& stream, StreamReader& reader, const CpOptions& options,
                                std::pmr::memory_resource* resource) {
  const std::string& remote_path = options.sources.front();
  if (has_control_newline(remote_path)) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "remote path contains invalid newline character"));
  }
  if (options.target.empty() || options.target.back() == '/') {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "download target must name a file"));
  }
  detail::log(LogLevel::Debug, "files: client requesting GET \"{}\" -> \"{}\"", remote_path, options.target);
  if (auto sent = write_text(stream, fmt::format("GET {}\n", remote_path)); !sent) {
    return tl::unexpected(sent.error());
  }
  auto header = read_reply_line(reader);
  if (!header) {
    return tl::unexpected(header.error());
  }
  const auto size = parse_size_header(*header);
  if (!size) {
    return tl::unexpected(make_error(ErrorOpcode::IoFailure, "malformed SIZE response"));
  }
  if (*size > k_max_download_size) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "download exceeds the maximum file size"));
  }
  const std::string temp_path = make_partial_target_path(options.target);
  auto opened = open_local_file(temp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644U);
  if (!opened) {
    return tl::unexpected(opened.error());
  }
  OwnedFd file = std::move(*opened);
  const auto cleanup_partial = [&temp_path]() { static_cast<void>(dojio::effio::unlink(temp_path)); };
  PmrVector<std::byte> buffer(k_transfer_chunk, resource);
  std::uint64_t received = 0;
  while (received < *size) {
    const std::size_t to_read = static_cast<std::size_t>(std::min<std::uint64_t>(buffer.size(), *size - received));
    auto chunk = reader.read(std::span<std::byte>(buffer.data(), to_read));
    if (!chunk) {
      file.reset();
      cleanup_partial();
      return tl::unexpected(chunk.error());
    }
    if (*chunk == 0U) {
      file.reset();
      cleanup_partial();
      return tl::unexpected(make_error(ErrorOpcode::Closed, "connection closed mid-transfer"));
    }
    const auto bytes = std::span<const std::byte>(buffer.data(), static_cast<std::size_t>(*chunk));
    if (auto written = detail::file_write_all(file.get(), bytes); !written) {
      file.reset();
      cleanup_partial();
      return tl::unexpected(written.error());
    }
    received += *chunk;
  }
  file.reset();
  if (::rename(temp_path.c_str(), options.target.c_str()) != 0) {
    cleanup_partial();
    return tl::unexpected(make_error(ErrorOpcode::IoFailure,
                                     fmt::format("cannot move downloaded file to \"{}\": {}", options.target, errno),
                                     errno));
  }
  return CopyStats{.files_copied = 1, .bytes_copied = received};
}

Result<CopyStats> upload_file(TcpStream& stream, StreamReader& reader, const CpOptions& options,
                              std::pmr::memory_resource* resource) {
  if (has_control_newline(options.target)) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "remote target contains invalid newline character"));
  }
  const std::string& local_path = options.sources.front();
  detail::log(LogLevel::Debug, "files: client uploading \"{}\" -> \"{}\"", local_path, options.target);
  if (auto sent = write_text(stream, fmt::format("PUT {}\n", options.target)); !sent) {
    return tl::unexpected(sent.error());
  }
  auto ready = read_reply_line(reader);
  if (!ready) {
    return tl::unexpected(ready.error());
  }
  if (*ready != "READY") {
    return tl::unexpected(make_error(ErrorOpcode::IoFailure, "unexpected server reply"));
  }
  auto opened = open_local_file(local_path, O_RDONLY | O_CLOEXEC, 0U);
  if (!opened) {
    return tl::unexpected(opened.error());
  }
  OwnedFd file = std::move(*opened);
  std::uint64_t bytes_sent = 0;
  PmrVector<std::byte> buffer(k_transfer_chunk, resource);
  for (;;) {
    buffer.resize(k_transfer_chunk);
    auto chunk = dojio::effio::read(file.get(), std::move(buffer));
    if (!chunk) {
      return tl::unexpected(detail::from_dojio_error(chunk.error(), "cannot read the local source"));
    }
    const std::uint64_t count = chunk->size;
    buffer = std::move(chunk->buffer);
    if (count == 0U) {
      break;
    }
    const auto bytes = std::span<const std::byte>(buffer.data(), static_cast<std::size_t>(count));
    if (auto written = stream.write(bytes); !written) {
      return tl::unexpected(written.error());
    }
    bytes_sent += count;
  }
  file.reset();
  if (auto closed = stream.close_write(); !closed) {
    return tl::unexpected(closed.error());
  }
  auto acknowledgement = read_reply_line(reader);
  if (!acknowledgement) {
    return tl::unexpected(acknowledgement.error());
  }
  if (*acknowledgement != "OK") {
    return tl::unexpected(make_error(ErrorOpcode::IoFailure, "unexpected server reply"));
  }
  return CopyStats{.files_copied = 1, .bytes_copied = bytes_sent};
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

Result<void> attach_file_service(dojio::effio::Switch& sw, Server& server, FileServiceConfig config,
                                 std::pmr::memory_resource* resource) {
  auto listener = server.listen_tcp(config.port);
  if (!listener) {
    return tl::unexpected(listener.error());
  }
  detail::log(LogLevel::Debug, "files: service listening on tunnel port {}", config.port);
  // The accept loop belongs to sw; each accepted stream is served by its own
  // fiber forked into the same switch (bounded by k_max_concurrent_connections),
  // with the stream and config captured by value so no fiber outlives what it
  // references.
  auto active_connections = dojio::SharedValue<std::uint64_t>::make_with_allocator(resource, 0U);
  dojio::effio::Switch* sw_ptr = &sw;
  sw.fork([sw_ptr, listener = std::move(*listener), config, resource, active_connections]() mutable {
    for (;;) {
      auto accepted = listener.accept_tcp();
      if (!accepted) {
        detail::log(LogLevel::Warn, "files: accept failed: {}", accepted.error().message);
        return;
      }
      if (*active_connections >= k_max_concurrent_connections) {
        detail::log(LogLevel::Warn, "files: rejecting connection (limit {} reached)", k_max_concurrent_connections);
        accepted->close();
        continue;
      }
      *active_connections += 1U;
      sw_ptr->fork([stream = std::move(*accepted), config, resource, active_connections]() mutable {
        struct ActiveGuard {
          dojio::SharedValue<std::uint64_t> count;
          ~ActiveGuard() {
            if (*count > 0U) {
              *count -= 1U;
            }
          }
        } guard{active_connections};
        serve_connection(std::move(stream), config, resource);
      });
    }
  });
  return {};
}

Result<PmrVector<RemoteFileEntry>> list_files(Client& client, const LsOptions& options,
                                              std::pmr::memory_resource* resource) {
  if (has_control_newline(options.remote_path)) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "remote path contains invalid newline character"));
  }
  detail::log(LogLevel::Debug, "files: client requesting LS \"{}\" over the tunnel", options.remote_path);
  auto dialed = client.dial_tcp_port(options.port);
  if (!dialed) {
    return tl::unexpected(dialed.error());
  }
  TcpStream stream = std::move(*dialed);
  StreamGuard guard(stream);
  StreamReader reader(stream, resource);
  if (auto sent = write_text(stream, fmt::format("LS {}\n", options.remote_path)); !sent) {
    return tl::unexpected(sent.error());
  }
  PmrVector<RemoteFileEntry> entries(resource);
  for (;;) {
    auto line = reader.read_line();
    if (!line) {
      return tl::unexpected(line.error());
    }
    if (!line->has_value()) {
      return tl::unexpected(make_error(ErrorOpcode::Closed, "connection closed before response"));
    }
    const std::string& text = **line;
    if (text == "END") {
      break;
    }
    if (text.starts_with("ERROR")) {
      return tl::unexpected(make_error(ErrorOpcode::IoFailure, trim(text.substr(5))));
    }
    if (entries.size() >= k_max_ls_entries) {
      return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "remote directory listing exceeds entry limit"));
    }
    // Entry lines are "<name>\t<size>\t<f|d>\t<is_dir>"; the mode and the
    // modification time stay unset, as the server does not report them.
    const auto first = text.find('\t');
    if (first == std::string::npos) {
      continue;
    }
    const auto second = text.find('\t', first + 1U);
    if (second == std::string::npos) {
      continue;
    }
    const auto third = text.find('\t', second + 1U);
    if (third == std::string::npos) {
      continue;
    }
    RemoteFileEntry entry;
    entry.name = text.substr(0, first);
    entry.size = parse_uint(std::string_view(text).substr(first + 1U, second - first - 1U));
    entry.is_dir = std::string_view(text).substr(third + 1U) == "1";
    entries.push_back(std::move(entry));
  }
  detail::log(LogLevel::Debug, "files: LS \"{}\" complete, {} entries", options.remote_path, entries.size());
  return entries;
}

Result<CopyStats> copy_files(Client& client, const CpOptions& options, std::pmr::memory_resource* resource) {
  if (options.sources.size() != 1U) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "copy_files supports exactly one source"));
  }
  auto dialed = client.dial_tcp_port(options.port);
  if (!dialed) {
    return tl::unexpected(dialed.error());
  }
  TcpStream stream = std::move(*dialed);
  StreamGuard guard(stream);
  StreamReader reader(stream, resource);
  if (options.direction == CopyDirection::Download) {
    return download_file(stream, reader, options, resource);
  }
  return upload_file(stream, reader, options, resource);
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
