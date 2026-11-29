#pragma once

#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

#include <dojio/ring_engine.hpp>
#include <tailpeer/addr.hpp>
#include <tailpeer/client.hpp>
#include <tailpeer/error.hpp>
#include <tailpeer/server.hpp>

namespace tailpeer::services {

inline constexpr std::uint16_t k_default_files_port = 22;

enum class FileServeMode : std::uint8_t {
  ReadOnly = 0,
  ReadWrite = 1,
  WriteOnly = 2,
  WriteOnlyPlus = 3,
};

struct FileServiceConfig {
  std::string directory = ".";
  FileServeMode mode = FileServeMode::ReadOnly;
  std::uint16_t port = k_default_files_port;

  static Result<FileServiceConfig> parse(std::string_view spec);
};

struct RemoteFileEntry {
  std::string name;
  std::uint64_t size = 0;
  std::uint32_t mode = 0;
  std::int64_t mtime_sec = 0;
  bool is_dir = false;
};

struct LsOptions {
  ClientOptions client;
  std::string remote_path = ".";
  std::uint16_t port = k_default_files_port;
};

enum class CopyDirection : std::uint8_t {
  Upload = 0,
  Download = 1,
};

struct CpOptions {
  ClientOptions client;
  CopyDirection direction = CopyDirection::Upload;
  std::vector<std::string> sources;
  std::string target;
  bool recursive = false;
  bool preserve_attrs = false;
  std::uint16_t port = k_default_files_port;
};

struct CopyStats {
  std::uint64_t files_copied = 0;
  std::uint64_t bytes_copied = 0;
};

namespace detail {
void attach_file_service_impl(dojio::RingEngine& ring, Server& server, FileServiceConfig config,
                              std::function<void(dojio::RingEngine&, Result<void>)> callback);
void serve_files_impl(dojio::RingEngine& ring, ServerOptions server_opts, FileServiceConfig config,
                      std::function<void(dojio::RingEngine&, Result<Addr>)> on_listening,
                      std::function<void(dojio::RingEngine&, Result<void>)> callback);
void list_files_impl(dojio::RingEngine& ring, LsOptions options,
                     std::function<void(dojio::RingEngine&, Result<std::vector<RemoteFileEntry>>)> callback);
void copy_files_impl(dojio::RingEngine& ring, CpOptions options,
                     std::function<void(dojio::RingEngine&, Result<CopyStats>)> callback);
} // namespace detail

/// Attaches the SFTP v3 file service to an existing server on config.port.
Result<void> attach_file_service(dojio::RingEngine& ring, Server& server, FileServiceConfig config);

template <typename OnListening, typename Callback>
void serve_files(dojio::RingEngine& ring, ServerOptions server_opts, FileServiceConfig config,
                 OnListening on_listening, Callback callback) {
  detail::serve_files_impl(ring, std::move(server_opts), std::move(config),
                           std::function<void(dojio::RingEngine&, Result<Addr>)>(std::move(on_listening)),
                           std::function<void(dojio::RingEngine&, Result<void>)>(std::move(callback)));
}

template <typename Callback> void list_files(dojio::RingEngine& ring, LsOptions options, Callback callback) {
  detail::list_files_impl(ring, std::move(options),
                          std::function<void(dojio::RingEngine&, Result<std::vector<RemoteFileEntry>>)>(std::move(callback)));
}

template <typename Callback> void copy_files(dojio::RingEngine& ring, CpOptions options, Callback callback) {
  detail::copy_files_impl(ring, std::move(options),
                          std::function<void(dojio::RingEngine&, Result<CopyStats>)>(std::move(callback)));
}

[[nodiscard]] std::string format_ls_entry(const RemoteFileEntry& entry, bool long_format);

[[nodiscard]] bool split_remote_arg(std::string_view arg, std::string& out_host, std::string& out_path);

} // namespace tailpeer::services
