#include <doctest/doctest.h>

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <vector>

#include <unistd.h>

#include <dojio/ring_engine.hpp>
#include <tailpeer/client.hpp>
#include <tailpeer/server.hpp>
#include <tailpeer/services/files.hpp>

#include "test_relay_fixture.hpp"

using namespace tailpeer;

namespace {

std::filesystem::path make_temp_dir(const std::string& tag) {
  auto dir = std::filesystem::temp_directory_path() /
             ("tailpeer_files_" + tag + "_" + std::to_string(static_cast<long>(::getpid())));
  std::filesystem::remove_all(dir);
  std::filesystem::create_directories(dir);
  return dir;
}

void write_file(const std::filesystem::path& path, const std::string& contents) {
  std::ofstream stream(path, std::ios::binary | std::ios::trunc);
  stream.write(contents.data(), static_cast<std::streamsize>(contents.size()));
}

std::string read_file(const std::filesystem::path& path) {
  std::ifstream stream(path, std::ios::binary);
  std::string contents;
  stream.seekg(0, std::ios::end);
  contents.resize(static_cast<std::size_t>(stream.tellg()));
  stream.seekg(0, std::ios::beg);
  stream.read(contents.data(), static_cast<std::streamsize>(contents.size()));
  return contents;
}

std::string make_binary(std::size_t size) {
  std::string data;
  data.reserve(size);
  for (std::size_t index = 0; index < size; ++index) {
    data.push_back(static_cast<char>((index * 31U + 7U) % 251U));
  }
  return data;
}

const services::RemoteFileEntry* find_entry(std::span<const services::RemoteFileEntry> entries,
                                            const std::string& name) {
  for (const auto& entry : entries) {
    if (entry.name == name) {
      return &entry;
    }
  }
  return nullptr;
}

struct FilesRun {
  bool done = false;
  bool timed_out = false;
  Result<Addr> server_addr = tl::unexpected(make_error(ErrorOpcode::Timeout, "not started"));
  Result<PmrVector<services::RemoteFileEntry>> entries =
      tl::unexpected(make_error(ErrorOpcode::Timeout, "not started"));
  Result<services::CopyStats> download = tl::unexpected(make_error(ErrorOpcode::Timeout, "not started"));
  Result<services::CopyStats> upload = tl::unexpected(make_error(ErrorOpcode::Timeout, "not started"));

  void finish(dojio::RingEngine& ring) {
    done = true;
    ring.request_stop();
  }
};

void run_engine(dojio::RingEngine& engine, FilesRun* run) {
  engine.submit(dojio::Timer{std::chrono::seconds(20)},
                [run](dojio::RingEngine& ring, dojio::Result<dojio::TimeoutResult>) {
                  if (!run->done) {
                    run->timed_out = true;
                    run->finish(ring);
                  }
                });
  engine.process(dojio::RingEngine::ProcessMode::Forever);
}

} // namespace

TEST_CASE("file service lists and downloads files over the tunnel") {
  auto engine_result = dojio::RingEngine::create();
  REQUIRE(engine_result.has_value());
  auto engine = std::move(*engine_result);

  const auto root = make_temp_dir("ro");
  const auto big_contents = make_binary(200U * 1024U);
  write_file(root / "hello.txt", "hello tailpeer");
  write_file(root / "big.bin", big_contents);

  auto relay = test_support::TestRelay::create(*engine);
  REQUIRE(relay != nullptr);
  ServerOptions server_options;
  server_options.region = relay->region();
  server_options.allow_plaintext_relay = true;
  auto server_result = Server::create(*engine, server_options);
  REQUIRE(server_result.has_value());
  auto server = std::move(*server_result);

  services::FileServiceConfig config;
  config.directory = root.string();
  config.mode = services::FileServeMode::ReadOnly;
  REQUIRE(services::attach_file_service(*engine, *server, config).has_value());

  auto run = std::make_shared<FilesRun>();
  const auto download_path = root / "downloaded.bin";

  server->start([run = run.get(), download_path](dojio::RingEngine& ring, Result<Addr> addr) {
    run->server_addr = addr;
    if (!addr) {
      run->finish(ring);
      return;
    }
    services::LsOptions ls_options;
    ls_options.client.server = *addr;
    ls_options.client.allow_plaintext_relay = true;
    ls_options.remote_path = ".";
    services::list_files(ring, ls_options,
                         [run, addr = *addr, download_path](dojio::RingEngine& list_ring,
                                                            Result<PmrVector<services::RemoteFileEntry>> entries) {
                           run->entries = entries;
                           if (!entries) {
                             run->finish(list_ring);
                             return;
                           }
                           services::CpOptions copy_options;
                           copy_options.client.server = addr;
                           copy_options.client.allow_plaintext_relay = true;
                           copy_options.direction = services::CopyDirection::Download;
                           copy_options.sources.push_back("big.bin");
                           copy_options.target = download_path.string();
                           services::copy_files(list_ring, copy_options,
                                                [run](dojio::RingEngine& copy_ring, Result<services::CopyStats> stats) {
                                                  run->download = stats;
                                                  run->finish(copy_ring);
                                                });
                         });
  });

  run_engine(*engine, run.get());

  CHECK_FALSE(run->timed_out);
  CHECK(run->done);
  REQUIRE(run->server_addr.has_value());
  REQUIRE(run->entries.has_value());
  const auto* hello = find_entry(*run->entries, "hello.txt");
  REQUIRE(hello != nullptr);
  CHECK(hello->size == 14U);
  CHECK_FALSE(hello->is_dir);
  const auto* big = find_entry(*run->entries, "big.bin");
  REQUIRE(big != nullptr);
  CHECK(big->size == big_contents.size());

  REQUIRE(run->download.has_value());
  CHECK(run->download->bytes_copied == big_contents.size());
  CHECK(read_file(download_path) == big_contents);
}

TEST_CASE("file service is read-only by default and rejects uploads") {
  auto engine_result = dojio::RingEngine::create();
  REQUIRE(engine_result.has_value());
  auto engine = std::move(*engine_result);

  const auto root = make_temp_dir("write_rejected");
  write_file(root / "existing.txt", "existing");
  const auto source_dir = make_temp_dir("write_rejected_src");

  auto relay = test_support::TestRelay::create(*engine);
  REQUIRE(relay != nullptr);
  ServerOptions server_options;
  server_options.region = relay->region();
  server_options.allow_plaintext_relay = true;
  auto server_result = Server::create(*engine, server_options);
  REQUIRE(server_result.has_value());
  auto server = std::move(*server_result);

  services::FileServiceConfig config;
  config.directory = root.string();
  config.mode = services::FileServeMode::ReadOnly;
  REQUIRE(services::attach_file_service(*engine, *server, config).has_value());

  auto run = std::make_shared<FilesRun>();
  const auto source_path = source_dir / "source.txt";
  write_file(source_path, "should not be uploaded");

  server->start([run = run.get(), source_path](dojio::RingEngine& ring, Result<Addr> addr) {
    run->server_addr = addr;
    if (!addr) {
      run->finish(ring);
      return;
    }
    services::CpOptions copy_options;
    copy_options.client.server = *addr;
    copy_options.client.allow_plaintext_relay = true;
    copy_options.direction = services::CopyDirection::Upload;
    copy_options.sources.push_back(source_path.string());
    copy_options.target = "uploaded_by_ro.bin";
    services::copy_files(ring, copy_options, [run](dojio::RingEngine& copy_ring, Result<services::CopyStats> stats) {
      run->upload = stats;
      run->finish(copy_ring);
    });
  });

  run_engine(*engine, run.get());

  CHECK_FALSE(run->timed_out);
  CHECK(run->done);
  CHECK_FALSE(run->upload.has_value());
  CHECK_FALSE(std::filesystem::exists(root / "uploaded_by_ro.bin"));
}

TEST_CASE("file service uploads files when served read-write") {
  auto engine_result = dojio::RingEngine::create();
  REQUIRE(engine_result.has_value());
  auto engine = std::move(*engine_result);

  const auto root = make_temp_dir("rw");
  const auto contents = make_binary(180U * 1024U);
  const auto source_path = root / "source.bin";
  write_file(source_path, contents);

  auto relay = test_support::TestRelay::create(*engine);
  REQUIRE(relay != nullptr);
  ServerOptions server_options;
  server_options.region = relay->region();
  server_options.allow_plaintext_relay = true;
  auto server_result = Server::create(*engine, server_options);
  REQUIRE(server_result.has_value());
  auto server = std::move(*server_result);

  services::FileServiceConfig config;
  config.directory = root.string();
  config.mode = services::FileServeMode::ReadWrite;
  REQUIRE(services::attach_file_service(*engine, *server, config).has_value());

  auto run = std::make_shared<FilesRun>();
  server->start([run = run.get(), source_path](dojio::RingEngine& ring, Result<Addr> addr) {
    run->server_addr = addr;
    if (!addr) {
      run->finish(ring);
      return;
    }
    services::CpOptions copy_options;
    copy_options.client.server = *addr;
    copy_options.client.allow_plaintext_relay = true;
    copy_options.direction = services::CopyDirection::Upload;
    copy_options.sources.push_back(source_path.string());
    copy_options.target = "uploaded.bin";
    services::copy_files(ring, copy_options, [run](dojio::RingEngine& copy_ring, Result<services::CopyStats> stats) {
      run->upload = stats;
      run->finish(copy_ring);
    });
  });

  run_engine(*engine, run.get());

  CHECK_FALSE(run->timed_out);
  CHECK(run->done);
  REQUIRE(run->upload.has_value());
  CHECK(run->upload->bytes_copied == contents.size());
  CHECK(read_file(root / "uploaded.bin") == contents);
}
