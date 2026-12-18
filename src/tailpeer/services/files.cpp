#include <tailpeer/services/files.hpp>

#include <algorithm>
#include <array>
#include <cstring>
#include <filesystem>
#include <iterator>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>

#include <fcntl.h>
#include <sys/stat.h>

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

bool is_inside_root(const std::string& base_text, const std::string& target_text) noexcept {
  if (target_text == base_text) {
    return true;
  }
  if (base_text == "/") {
    return !target_text.empty() && target_text[0] == '/';
  }
  return target_text.size() > base_text.size() && target_text.compare(0, base_text.size(), base_text) == 0 &&
         target_text[base_text.size()] == std::filesystem::path::preferred_separator;
}

Result<std::string> safe_join(const std::string& root, std::string_view relative, bool clamp_lexical_traversal) {
  if (has_control_newline(relative)) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "path contains invalid control characters"));
  }
  std::error_code error;
  std::filesystem::path base = std::filesystem::weakly_canonical(std::filesystem::path(root), error);
  if (error || base.empty()) {
    return tl::unexpected(make_error(ErrorOpcode::IoFailure, "cannot resolve served root directory"));
  }
  std::filesystem::path path(relative);
  if (path.is_absolute()) {
    path = path.relative_path();
  }
  const std::filesystem::path joined = (base / path).lexically_normal();
  const std::string base_text = base.string();
  const bool lexically_inside = is_inside_root(base_text, joined.string());
  if (!lexically_inside) {
    if (clamp_lexical_traversal) {
      return base_text;
    }
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "path escapes served root"));
  }
  std::filesystem::path canonical_target = std::filesystem::weakly_canonical(joined, error);
  if (error) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "cannot canonicalize requested path"));
  }
  const std::string target_text = canonical_target.string();
  if (!is_inside_root(base_text, target_text)) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "path escapes served root via symlink"));
  }
  return target_text;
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

Result<dojio::FileDescriptor> open_file(std::string_view path, std::int32_t flags, std::uint32_t mode) {
  auto opened = dojio::effio::open(path, flags, mode);
  if (!opened) {
    return tl::unexpected(detail::from_dojio_error(opened.error(), fmt::format("cannot open \"{}\"", path)));
  }
  return opened->fd;
}

void close_file(dojio::FileDescriptor fd) {
  if (fd) {
    static_cast<void>(dojio::effio::close(fd));
  }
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
  StreamReader(TcpStream stream, std::pmr::memory_resource* resource)
      : stream_(std::move(stream)), buffer_(k_read_buffer_size, resource) {}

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

  TcpStream stream_;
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

Result<void> serve_ls(TcpStream& stream, const FileServiceConfig& config, const std::string& path) {
  if (!has_read_access(config.mode)) {
    return write_text(stream, "ERROR read disabled\n");
  }
  const auto full_result = safe_join(config.directory, path, true);
  if (!full_result) {
    return write_text(stream, "ERROR invalid path\n");
  }
  const std::string& full = *full_result;
  std::string response;
  response.reserve(256U);
  std::uint64_t entries = 0;
  std::error_code error;
  if (std::filesystem::is_directory(full, error)) {
    for (const auto& entry : std::filesystem::directory_iterator(full, error)) {
      if (entries >= k_max_ls_entries || error) {
        break;
      }
      const auto name = entry.path().filename().string();
      if (has_control_newline(name) || name.find('\t') != std::string::npos) {
        continue;
      }
      entries += 1U;
      std::error_code entry_error;
      std::uint64_t size = 0;
      const bool is_dir = entry.is_directory(entry_error);
      if (!entry_error && !is_dir) {
        const auto file_sz = entry.file_size(entry_error);
        if (!entry_error) {
          size = static_cast<std::uint64_t>(file_sz);
        }
      }
      fmt::format_to(std::back_inserter(response), "{}\t{}\t{}\t{}\n", name, size, is_dir ? "d" : "f",
                     is_dir ? "1" : "0");
    }
  } else if (std::filesystem::exists(full, error)) {
    const auto name = std::filesystem::path(full).filename().string();
    if (!has_control_newline(name) && name.find('\t') == std::string::npos) {
      std::error_code size_error;
      const auto size = static_cast<std::uint64_t>(std::filesystem::file_size(full, size_error));
      fmt::format_to(std::back_inserter(response), "{}\t{}\tf\t0\n", name, size_error ? 0ULL : size);
    }
  } else {
    response = "ERROR not found\n";
  }
  response += "END\n";
  detail::log(LogLevel::Debug, "files: server listing \"{}\" -> {} entries", full, entries);
  return write_text(stream, response);
}

Result<void> serve_get(TcpStream& stream, const FileServiceConfig& config, const std::string& path,
                       std::pmr::memory_resource* resource) {
  if (!has_read_access(config.mode)) {
    return write_text(stream, "ERROR read disabled\n");
  }
  const auto full_result = safe_join(config.directory, path, false);
  if (!full_result) {
    return write_text(stream, "ERROR invalid path\n");
  }
  const std::string& full = *full_result;
  // Open with O_NOFOLLOW and fstat the opened descriptor to prevent TOCTOU
  // symlink/file swaps between validation and read.
  auto opened = open_file(full, O_RDONLY | O_NOFOLLOW, 0U);
  if (!opened) {
    return write_text(stream, "ERROR not found\n");
  }
  const dojio::FileDescriptor fd = *opened;
  struct stat st{};
  if (::fstat(fd.value(), &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
    close_file(fd);
    return write_text(stream, "ERROR not found\n");
  }
  const auto size = static_cast<std::uint64_t>(st.st_size);
  detail::log(LogLevel::Debug, "files: server sending \"{}\" ({} bytes)", full, size);
  if (auto header = write_text(stream, fmt::format("SIZE {}\n", size)); !header) {
    close_file(fd);
    return header;
  }
  std::uint64_t remaining = size;
  while (remaining > 0U) {
    const std::size_t to_read = static_cast<std::size_t>(std::min<std::uint64_t>(k_transfer_chunk, remaining));
    auto chunk = dojio::effio::read(fd, PmrVector<std::byte>(to_read, resource));
    if (!chunk) {
      close_file(fd);
      return tl::unexpected(detail::from_dojio_error(chunk.error(), "cannot read the served file"));
    }
    if (chunk->size == 0U) {
      break;
    }
    const auto bytes = std::span<const std::byte>(chunk->buffer.data(), static_cast<std::size_t>(chunk->size));
    if (auto written = stream.write(bytes); !written) {
      close_file(fd);
      return written;
    }
    remaining -= std::min<std::uint64_t>(remaining, chunk->size);
  }
  close_file(fd);
  return {};
}

Result<void> serve_put(TcpStream& stream, StreamReader& reader, const FileServiceConfig& config,
                       const std::string& path, std::pmr::memory_resource* resource) {
  if (!has_write_access(config.mode)) {
    return write_text(stream, "ERROR write disabled\n");
  }
  std::string full;
  std::int32_t open_flags = O_WRONLY | O_CREAT | O_NOFOLLOW;
  if (config.mode == FileServeMode::WriteOnly || config.mode == FileServeMode::WriteOnlyPlus) {
    // Drop-box hardening (doc/SECURITY.md): in write-only modes, ignore the
    // sender's filename and store every upload under a fresh server-chosen name
    // with O_EXCL so existing files cannot be overwritten or probed.
    const auto root_result = safe_join(config.directory, ".", false);
    if (!root_result) {
      return write_text(stream, "ERROR invalid path\n");
    }
    full = (std::filesystem::path(*root_result) / random_dropbox_name()).string();
    open_flags |= O_EXCL;
  } else {
    const auto full_result = safe_join(config.directory, path, false);
    if (!full_result) {
      return write_text(stream, "ERROR invalid path\n");
    }
    full = *full_result;
    open_flags |= O_TRUNC;
  }
  detail::log(LogLevel::Debug, "files: server receiving \"{}\"", full);
  auto opened = open_file(full, open_flags, 0644U);
  if (!opened) {
    return write_text(stream, "ERROR cannot open target\n");
  }
  const dojio::FileDescriptor fd = *opened;
  const auto cleanup_partial = [&full, fd]() {
    close_file(fd);
    std::error_code ec;
    std::filesystem::remove(full, ec);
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
    if (auto written = detail::file_write_all(fd, bytes); !written) {
      cleanup_partial();
      return tl::unexpected(written.error());
    }
  }
  close_file(fd);
  return write_text(stream, "OK\n");
}

Result<void> serve_request(TcpStream& stream, StreamReader& reader, const FileServiceConfig& config,
                           const std::string& request, std::pmr::memory_resource* resource) {
  if (request.starts_with("LS ")) {
    return serve_ls(stream, config, trim(request.substr(3)));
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

Result<CopyStats> download_file(TcpStream& stream, StreamReader& reader, const CpOptions& options,
                                std::pmr::memory_resource* resource) {
  const std::string& remote_path = options.sources.front();
  if (has_control_newline(remote_path)) {
    return tl::unexpected(make_error(ErrorOpcode::InvalidArgument, "remote path contains invalid newline character"));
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
  auto opened = open_file(options.target, O_WRONLY | O_CREAT | O_TRUNC, 0644U);
  if (!opened) {
    return tl::unexpected(opened.error());
  }
  const dojio::FileDescriptor fd = *opened;
  PmrVector<std::byte> buffer(k_transfer_chunk, resource);
  std::uint64_t received = 0;
  while (received < *size) {
    const std::size_t to_read = static_cast<std::size_t>(std::min<std::uint64_t>(buffer.size(), *size - received));
    auto chunk = reader.read(std::span<std::byte>(buffer.data(), to_read));
    if (!chunk) {
      close_file(fd);
      return tl::unexpected(chunk.error());
    }
    if (*chunk == 0U) {
      close_file(fd);
      return tl::unexpected(make_error(ErrorOpcode::Closed, "connection closed mid-transfer"));
    }
    const auto bytes = std::span<const std::byte>(buffer.data(), static_cast<std::size_t>(*chunk));
    if (auto written = detail::file_write_all(fd, bytes); !written) {
      close_file(fd);
      return tl::unexpected(written.error());
    }
    received += *chunk;
  }
  close_file(fd);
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
  auto opened = open_file(local_path, O_RDONLY, 0U);
  if (!opened) {
    return tl::unexpected(opened.error());
  }
  const dojio::FileDescriptor fd = *opened;
  std::uint64_t bytes_sent = 0;
  for (;;) {
    auto chunk = dojio::effio::read(fd, PmrVector<std::byte>(k_transfer_chunk, resource));
    if (!chunk) {
      close_file(fd);
      return tl::unexpected(detail::from_dojio_error(chunk.error(), "cannot read the local source"));
    }
    if (chunk->size == 0U) {
      break;
    }
    const auto bytes = std::span<const std::byte>(chunk->buffer.data(), static_cast<std::size_t>(chunk->size));
    if (auto written = stream.write(bytes); !written) {
      close_file(fd);
      return tl::unexpected(written.error());
    }
    bytes_sent += chunk->size;
  }
  close_file(fd);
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
  sw.fork([&sw, listener = std::move(*listener), config, resource, active_connections]() mutable {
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
      sw.fork([stream = std::move(*accepted), config, resource, active_connections]() mutable {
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
