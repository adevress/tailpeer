#pragma once

/// Direct-style file service (LS / GET / PUT over a tunnel TCP stream).

#include <cstdint>
#include <memory_resource>
#include <string>
#include <string_view>

#include <dojio/dojio_memory.hpp>
#include <dojio/fiber.hpp>

#include <tailpeer/client.hpp>
#include <tailpeer/error.hpp>
#include <tailpeer/pmr.hpp>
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
  bool is_dir = false;
};

struct LsOptions {
  std::string remote_path = ".";
  std::uint16_t port = k_default_files_port;
};

enum class CopyDirection : std::uint8_t {
  Upload = 0,
  Download = 1,
};

struct CpOptions {
  CopyDirection direction = CopyDirection::Upload;
  PmrVector<std::string> sources{};
  std::string target;
  std::uint16_t port = k_default_files_port;
};

struct CopyStats {
  std::uint64_t files_copied = 0;
  std::uint64_t bytes_copied = 0;
};

/// Attaches the SFTP v3 file service to server on config.port and forks its
/// accept loop (and one fiber per connection) into sw.
[[nodiscard]] Result<void> attach_file_service(dojio::effio::Switch& sw, Server& server, FileServiceConfig config,
                                               std::pmr::memory_resource* resource = default_resource());

/// Lists a remote directory over an established client.
[[nodiscard]] Result<PmrVector<RemoteFileEntry>> list_files(Client& client, const LsOptions& options = {},
                                                            std::pmr::memory_resource* resource = default_resource());

/// Copies one file to or from the remote server over an established client.
[[nodiscard]] Result<CopyStats> copy_files(Client& client, const CpOptions& options,
                                           std::pmr::memory_resource* resource = default_resource());

[[nodiscard]] std::string format_ls_entry(const RemoteFileEntry& entry, bool long_format);
[[nodiscard]] bool split_remote_arg(std::string_view arg, std::string& out_host, std::string& out_path);

} // namespace tailpeer::services
