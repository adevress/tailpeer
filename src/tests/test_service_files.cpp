#include <doctest/doctest.h>

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <vector>

#include <fcntl.h>
#include <unistd.h>

#include <dojio/fiber.hpp>
#include <tailpeer/client.hpp>
#include <tailpeer/server.hpp>
#include <tailpeer/services/files.hpp>
#include <tailpeer/services/send_recv.hpp>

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

} // namespace

TEST_CASE("file service lists and downloads files over the tunnel") {
  const auto root = make_temp_dir("ro");
  const auto big_contents = make_binary(200U * 1024U);
  write_file(root / "hello.txt", "hello tailpeer");
  write_file(root / "big.bin", big_contents);
  const auto download_path = root / "downloaded.bin";
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 2048}}, [&] {
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      auto relay = test_support::TestRelay::create(sw);
      REQUIRE(static_cast<bool>(relay));
      ServerOptions server_options;
      server_options.region = relay->region();
      auto server_result = Server::start(sw, server_options);
      REQUIRE(server_result.has_value());
      Server server = std::move(*server_result);
      services::FileServiceConfig config;
      config.directory = root.string();
      config.mode = services::FileServeMode::ReadOnly;
      REQUIRE(services::attach_file_service(sw, server, config).has_value());

      ClientOptions client_options;
      client_options.server = server.tailcat_addr();
      auto client_result = Client::connect(sw, client_options);
      REQUIRE(client_result.has_value());
      Client client = std::move(*client_result);

      services::LsOptions ls_options;
      ls_options.remote_path = ".";
      auto entries = services::list_files(client, ls_options);
      REQUIRE(entries.has_value());
      const auto* hello = find_entry(*entries, "hello.txt");
      REQUIRE(hello != nullptr);
      CHECK(hello->size == 14U);
      CHECK_FALSE(hello->is_dir);
      const auto* big = find_entry(*entries, "big.bin");
      REQUIRE(big != nullptr);
      CHECK(big->size == big_contents.size());

      services::CpOptions copy_options;
      copy_options.direction = services::CopyDirection::Download;
      copy_options.sources.push_back("big.bin");
      copy_options.target = download_path.string();
      auto stats = services::copy_files(client, copy_options);
      REQUIRE(stats.has_value());
      CHECK(stats->bytes_copied == big_contents.size());
      CHECK(read_file(download_path) == big_contents);
      client.close();
      server.close();
      sw.cancel();
    });
  });
  REQUIRE(run.has_value());
}

TEST_CASE("file service is read-only by default and rejects uploads") {
  const auto root = make_temp_dir("write_rejected");
  write_file(root / "existing.txt", "existing");
  const auto source_dir = make_temp_dir("write_rejected_src");
  const auto source_path = source_dir / "source.txt";
  write_file(source_path, "should not be uploaded");
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 2048}}, [&] {
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      auto relay = test_support::TestRelay::create(sw);
      REQUIRE(static_cast<bool>(relay));
      ServerOptions server_options;
      server_options.region = relay->region();
      auto server_result = Server::start(sw, server_options);
      REQUIRE(server_result.has_value());
      Server server = std::move(*server_result);
      services::FileServiceConfig config;
      config.directory = root.string();
      config.mode = services::FileServeMode::ReadOnly;
      REQUIRE(services::attach_file_service(sw, server, config).has_value());

      ClientOptions client_options;
      client_options.server = server.tailcat_addr();
      auto client_result = Client::connect(sw, client_options);
      REQUIRE(client_result.has_value());
      Client client = std::move(*client_result);

      services::CpOptions copy_options;
      copy_options.direction = services::CopyDirection::Upload;
      copy_options.sources.push_back(source_path.string());
      copy_options.target = "uploaded_by_ro.bin";
      auto stats = services::copy_files(client, copy_options);
      CHECK_FALSE(stats.has_value());
      CHECK_FALSE(std::filesystem::exists(root / "uploaded_by_ro.bin"));
      client.close();
      server.close();
      sw.cancel();
    });
  });
  REQUIRE(run.has_value());
}

TEST_CASE("file service uploads files when served read-write") {
  const auto root = make_temp_dir("rw");
  const auto contents = make_binary(180U * 1024U);
  const auto source_path = root / "source.bin";
  write_file(source_path, contents);
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 2048}}, [&] {
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      auto relay = test_support::TestRelay::create(sw);
      REQUIRE(static_cast<bool>(relay));
      ServerOptions server_options;
      server_options.region = relay->region();
      auto server_result = Server::start(sw, server_options);
      REQUIRE(server_result.has_value());
      Server server = std::move(*server_result);
      services::FileServiceConfig config;
      config.directory = root.string();
      config.mode = services::FileServeMode::ReadWrite;
      REQUIRE(services::attach_file_service(sw, server, config).has_value());

      ClientOptions client_options;
      client_options.server = server.tailcat_addr();
      auto client_result = Client::connect(sw, client_options);
      REQUIRE(client_result.has_value());
      Client client = std::move(*client_result);

      services::CpOptions copy_options;
      copy_options.direction = services::CopyDirection::Upload;
      copy_options.sources.push_back(source_path.string());
      copy_options.target = "uploaded.bin";
      auto stats = services::copy_files(client, copy_options);
      REQUIRE(stats.has_value());
      CHECK(stats->bytes_copied == contents.size());
      CHECK(read_file(root / "uploaded.bin") == contents);
      client.close();
      server.close();
      sw.cancel();
    });
  });
  REQUIRE(run.has_value());
}

TEST_CASE("file service refuses path traversal outside the served root") {
  const auto parent = make_temp_dir("escape_parent");
  const auto root = parent / "root";
  std::filesystem::create_directories(root);
  write_file(root / "inside.txt", "inside");
  write_file(parent / "secret.txt", "top secret");
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 2048}}, [&] {
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      auto relay = test_support::TestRelay::create(sw);
      REQUIRE(static_cast<bool>(relay));
      ServerOptions server_options;
      server_options.region = relay->region();
      auto server_result = Server::start(sw, server_options);
      REQUIRE(server_result.has_value());
      Server server = std::move(*server_result);
      services::FileServiceConfig config;
      config.directory = root.string();
      config.mode = services::FileServeMode::ReadWrite;
      REQUIRE(services::attach_file_service(sw, server, config).has_value());
      ClientOptions client_options;
      client_options.server = server.tailcat_addr();
      auto client_result = Client::connect(sw, client_options);
      REQUIRE(client_result.has_value());
      Client client = std::move(*client_result);

      services::LsOptions ls;
      ls.remote_path = "..";
      auto entries = services::list_files(client, ls);
      REQUIRE(entries.has_value());
      CHECK(find_entry(*entries, "secret.txt") == nullptr);
      CHECK(find_entry(*entries, "inside.txt") != nullptr);

      services::CpOptions download;
      download.direction = services::CopyDirection::Download;
      download.sources.push_back("../secret.txt");
      download.target = (root / "stolen.txt").string();
      CHECK_FALSE(services::copy_files(client, download).has_value());
      CHECK_FALSE(std::filesystem::exists(root / "stolen.txt"));
      CHECK_FALSE(std::filesystem::exists(root / "secret.txt"));

      services::CpOptions upload;
      upload.direction = services::CopyDirection::Upload;
      upload.sources.push_back((root / "inside.txt").string());
      upload.target = "../escape.txt";
      CHECK_FALSE(services::copy_files(client, upload).has_value());
      CHECK_FALSE(std::filesystem::exists(parent / "escape.txt"));

      client.close();
      server.close();
      sw.cancel();
    });
  });
  REQUIRE(run.has_value());
}

TEST_CASE("send_stream and recv_stream pipe bytes over the tunnel") {
  const auto dir = make_temp_dir("send_recv");
  const auto input_path = dir / "input.bin";
  const auto output_path = dir / "output.bin";
  const auto payload = make_binary(96U * 1024U);
  write_file(input_path, payload);
  const std::int32_t in_fd = ::open(input_path.c_str(), O_RDONLY);
  const std::int32_t out_fd = ::open(output_path.c_str(), O_RDWR | O_CREAT | O_TRUNC, 0644);
  REQUIRE(in_fd >= 0);
  REQUIRE(out_fd >= 0);
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 2048}}, [&] {
    dojio::SharedValue<tailpeer::test_support::TestRelay> relay;
    dojio::SharedValue<Server> server;
    dojio::SharedValue<Client> client;
    struct PipeState {
      bool recv_done = false;
      bool send_done = false;
      Result<services::TransferStats> recv_result = tl::unexpected(make_error(ErrorOpcode::Timeout, "not started"));
      Result<services::TransferStats> send_result = tl::unexpected(make_error(ErrorOpcode::Timeout, "not started"));
    };
    auto pipe_state = dojio::SharedValue<PipeState>::make();
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      relay = tailpeer::test_support::TestRelay::create(sw);
      REQUIRE(static_cast<bool>(relay));
      ServerOptions server_options;
      server_options.region = relay->region();
      auto server_started = Server::start(sw, server_options);
      REQUIRE(server_started.has_value());
      server = dojio::SharedValue<Server>::make(std::move(*server_started));
      ClientOptions client_options;
      client_options.server = server->tailcat_addr();
      auto client_started = Client::connect(sw, client_options);
      REQUIRE(client_started.has_value());
      client = dojio::SharedValue<Client>::make(std::move(*client_started));

      sw.fork([server, pipe_state, out_fd] {
        services::RecvOptions options;
        options.output_fd = dojio::FileDescriptor{out_fd};
        pipe_state->recv_result = services::recv_stream(*server, options);
        pipe_state->recv_done = true;
      });
      sw.fork([client, pipe_state, in_fd] {
        static_cast<void>(dojio::effio::sleep(std::chrono::milliseconds{30}));
        services::SendOptions options;
        options.input_fd = dojio::FileDescriptor{in_fd};
        pipe_state->send_result = services::send_stream(*client, options);
        pipe_state->send_done = true;
      });
      const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{10};
      while ((!pipe_state->recv_done || !pipe_state->send_done) && std::chrono::steady_clock::now() < deadline) {
        static_cast<void>(dojio::effio::sleep(std::chrono::milliseconds{5}));
      }
      REQUIRE(pipe_state->recv_done);
      REQUIRE(pipe_state->send_done);
      REQUIRE(pipe_state->recv_result.has_value());
      REQUIRE(pipe_state->send_result.has_value());
      CHECK(pipe_state->send_result->bytes == payload.size());
      CHECK(pipe_state->recv_result->bytes == payload.size());
      client->close();
      server->close();
      sw.cancel();
    });
  });
  ::close(in_fd);
  ::close(out_fd);
  REQUIRE(run.has_value());
  CHECK(read_file(output_path) == payload);
}

TEST_CASE("file service write-only mode prevents overwriting existing files and rejects symlink escapes") {
  const auto parent = make_temp_dir("wo_symlink_parent");
  const auto root = parent / "root";
  std::filesystem::create_directories(root);
  write_file(root / "precious.txt", "do-not-overwrite");
  write_file(parent / "outside.txt", "outside-secret");
  std::filesystem::create_symlink(parent / "outside.txt", root / "escape_link");
  const auto local_upload = parent / "new_upload.txt";
  write_file(local_upload, "attacker-payload");

  // 1. WriteOnly mode must store under a server-chosen filename without overwriting precious.txt.
  auto run_wo = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 2048}}, [&] {
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      auto relay = test_support::TestRelay::create(sw);
      REQUIRE(static_cast<bool>(relay));
      ServerOptions server_options;
      server_options.region = relay->region();
      auto server_result = Server::start(sw, server_options);
      REQUIRE(server_result.has_value());
      Server server = std::move(*server_result);
      services::FileServiceConfig config;
      config.directory = root.string();
      config.mode = services::FileServeMode::WriteOnly;
      REQUIRE(services::attach_file_service(sw, server, config).has_value());

      ClientOptions client_options;
      client_options.server = server.tailcat_addr();
      auto client_result = Client::connect(sw, client_options);
      REQUIRE(client_result.has_value());
      Client client = std::move(*client_result);

      services::CpOptions upload;
      upload.direction = services::CopyDirection::Upload;
      upload.sources.push_back(local_upload.string());
      upload.target = "precious.txt";
      auto stats = services::copy_files(client, upload);
      REQUIRE(stats.has_value());
      CHECK(read_file(root / "precious.txt") == "do-not-overwrite");

      // Newline protocol injection in path must be rejected client-side.
      services::CpOptions injected = upload;
      injected.target = "evil.txt\nGET secret.txt";
      CHECK_FALSE(services::copy_files(client, injected).has_value());

      client.close();
      server.close();
      sw.cancel();
    });
  });
  REQUIRE(run_wo.has_value());

  // 2. ReadWrite mode must reject symlink pointing outside the served root.
  auto run_symlink = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 2048}}, [&] {
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      auto relay = test_support::TestRelay::create(sw);
      REQUIRE(static_cast<bool>(relay));
      ServerOptions server_options;
      server_options.region = relay->region();
      auto server_result = Server::start(sw, server_options);
      REQUIRE(server_result.has_value());
      Server server = std::move(*server_result);
      services::FileServiceConfig config;
      config.directory = root.string();
      config.mode = services::FileServeMode::ReadWrite;
      REQUIRE(services::attach_file_service(sw, server, config).has_value());

      ClientOptions client_options;
      client_options.server = server.tailcat_addr();
      auto client_result = Client::connect(sw, client_options);
      REQUIRE(client_result.has_value());
      Client client = std::move(*client_result);

      services::CpOptions download;
      download.direction = services::CopyDirection::Download;
      download.sources.push_back("escape_link");
      download.target = (parent / "stolen_link.txt").string();
      CHECK_FALSE(services::copy_files(client, download).has_value());
      CHECK_FALSE(std::filesystem::exists(parent / "stolen_link.txt"));

      services::CpOptions upload;
      upload.direction = services::CopyDirection::Upload;
      upload.sources.push_back(local_upload.string());
      upload.target = "escape_link";
      CHECK_FALSE(services::copy_files(client, upload).has_value());
      CHECK(read_file(parent / "outside.txt") == "outside-secret");

      client.close();
      server.close();
      sw.cancel();
    });
  });
  REQUIRE(run_symlink.has_value());
}

TEST_CASE("file service refuses symlinked parent directories and keeps paths descriptor-relative") {
  const auto parent = make_temp_dir("symlink_parent_dir");
  const auto root = parent / "root";
  const auto outside = parent / "outside";
  std::filesystem::create_directories(root);
  std::filesystem::create_directories(outside);
  write_file(outside / "secret.txt", "outside-secret");
  write_file(root / "inside.txt", "inside");
  std::filesystem::create_directory_symlink(outside, root / "linkdir");
  const auto local_upload = parent / "payload.txt";
  write_file(local_upload, "should-not-escape");

  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 2048}}, [&] {
    dojio::effio::Switch::run([&](dojio::effio::Switch& sw) {
      auto relay = test_support::TestRelay::create(sw);
      REQUIRE(static_cast<bool>(relay));
      ServerOptions server_options;
      server_options.region = relay->region();
      auto server_result = Server::start(sw, server_options);
      REQUIRE(server_result.has_value());
      Server server = std::move(*server_result);
      services::FileServiceConfig config;
      config.directory = root.string();
      config.mode = services::FileServeMode::ReadWrite;
      REQUIRE(services::attach_file_service(sw, server, config).has_value());
      ClientOptions client_options;
      client_options.server = server.tailcat_addr();
      auto client_result = Client::connect(sw, client_options);
      REQUIRE(client_result.has_value());
      Client client = std::move(*client_result);

      services::LsOptions ls;
      ls.remote_path = "linkdir";
      auto entries = services::list_files(client, ls);
      CHECK_FALSE(entries.has_value());

      services::CpOptions download;
      download.direction = services::CopyDirection::Download;
      download.sources.push_back("linkdir/secret.txt");
      download.target = (parent / "stolen.txt").string();
      CHECK_FALSE(services::copy_files(client, download).has_value());
      CHECK_FALSE(std::filesystem::exists(parent / "stolen.txt"));

      services::CpOptions upload;
      upload.direction = services::CopyDirection::Upload;
      upload.sources.push_back(local_upload.string());
      upload.target = "linkdir/escape.txt";
      CHECK_FALSE(services::copy_files(client, upload).has_value());
      CHECK_FALSE(std::filesystem::exists(outside / "escape.txt"));

      // A normal nested directory still resolves component by component.
      std::filesystem::create_directories(root / "sub");
      write_file(root / "sub" / "nested.txt", "nested");
      services::LsOptions nested_ls;
      nested_ls.remote_path = "sub";
      auto nested_entries = services::list_files(client, nested_ls);
      REQUIRE(nested_entries.has_value());
      REQUIRE(find_entry(*nested_entries, "nested.txt") != nullptr);

      // Downloads land via a temporary sibling and replace a symlink instead of
      // writing through it.
      const auto outside_target = parent / "outside_target.txt";
      write_file(outside_target, "keep-outside");
      const auto symlink_target = root / "download-link";
      std::filesystem::create_symlink(outside_target, symlink_target);
      services::CpOptions download_through_link;
      download_through_link.direction = services::CopyDirection::Download;
      download_through_link.sources.push_back("inside.txt");
      download_through_link.target = symlink_target.string();
      auto stats = services::copy_files(client, download_through_link);
      REQUIRE(stats.has_value());
      CHECK(read_file(outside_target) == "keep-outside");
      CHECK(read_file(symlink_target) == "inside");

      client.close();
      server.close();
      sw.cancel();
    });
  });
  REQUIRE(run.has_value());
}
