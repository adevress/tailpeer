#include <doctest/doctest.h>

#include <algorithm>
#include <cstdlib>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include <stdlib.h>
#include <unistd.h>

#include <dojio/fiber.hpp>

#include "tls_ca.hpp"

namespace {

/// Saves one environment variable and restores it (or unsets it) on destruction,
/// so no probe test leaks SSL_CERT_FILE / SSL_CERT_DIR into the other cases.
class EnvGuard {
public:
  explicit EnvGuard(std::string_view name) : name_(name) {
    const char* value = ::getenv(name_.c_str()); // C API boundary
    if (value != nullptr) {
      original_ = std::string{value};
    }
  }

  ~EnvGuard() {
    if (original_) {
      ::setenv(name_.c_str(), original_->c_str(), 1); // C API boundary
    } else {
      ::unsetenv(name_.c_str()); // C API boundary
    }
  }

  EnvGuard(const EnvGuard&) = delete;
  EnvGuard& operator=(const EnvGuard&) = delete;
  EnvGuard(EnvGuard&&) = delete;
  EnvGuard& operator=(EnvGuard&&) = delete;

  void set(std::string_view value) {
    const std::string text{value};
    ::setenv(name_.c_str(), text.c_str(), 1); // C API boundary
  }
  void unset() { ::unsetenv(name_.c_str()); } // C API boundary

private:
  std::string name_;
  std::optional<std::string> original_;
};

/// Creates an empty readable file under /tmp and returns its path.
std::string make_temp_file() {
  std::string path = "/tmp/tailpeer-ca-bundle-XXXXXX";
  const int fd = ::mkstemp(path.data()); // C API boundary
  REQUIRE(fd >= 0);
  ::close(fd); // C API boundary
  return path;
}

/// The probe suspends the calling fiber on dojio's effio file operations, so the
/// tests run it inside a scheduler instead of on the bare test thread.
std::optional<std::string> locate_in_effio(std::string_view explicit_bundle = {}) {
  auto run = dojio::effio::run(dojio::effio::SchedulerOptions{.ring = {.entries = 64}},
                               [explicit_bundle] { return tailpeer::detail::locate_ca_bundle(explicit_bundle); });
  if (!run) {
    return std::nullopt;
  }
  return std::move(*run);
}

} // namespace

TEST_CASE("CA bundle probe covers the main Linux layouts") {
  const auto candidates = tailpeer::detail::ca_bundle_candidates();
  REQUIRE(!candidates.empty());
  const auto contains = [&candidates](std::string_view path) {
    return std::any_of(candidates.begin(), candidates.end(),
                       [path](const tailpeer::detail::CaBundleCandidate& candidate) { return candidate.path == path; });
  };
  // The Red Hat family layout is what an OpenSSL built on Debian or in a Nix
  // environment misses, and the reason `tailpeer` used to fail with EIO there.
  CHECK(contains("/etc/pki/tls/certs/ca-bundle.crt"));
  CHECK(contains("/etc/ssl/certs/ca-certificates.crt"));
  CHECK(contains("/etc/ssl/cert.pem"));
  CHECK(candidates.front().path == "/etc/pki/tls/certs/ca-bundle.crt");
  for (const auto& candidate : candidates) {
    CHECK(!candidate.path.empty());
    CHECK(candidate.path.front() == '/');
    CHECK(!candidate.shipped_by.empty());
  }
}

TEST_CASE("an explicit CA bundle is never second-guessed") {
  EnvGuard cert_file{"SSL_CERT_FILE"};
  EnvGuard cert_dir{"SSL_CERT_DIR"};
  cert_file.unset();
  cert_dir.unset();
  // A configured path must be handed to OpenSSL as is: an unusable explicit
  // setting has to fail at load time, not silently select another trust store.
  const auto resolved = locate_in_effio("/nonexistent/explicit-bundle.pem");
  REQUIRE(resolved.has_value());
  CHECK(*resolved == "/nonexistent/explicit-bundle.pem");
}

TEST_CASE("SSL_CERT_FILE overrides the probed locations") {
  EnvGuard cert_file{"SSL_CERT_FILE"};
  EnvGuard cert_dir{"SSL_CERT_DIR"};
  cert_dir.unset();
  const std::string bundle = make_temp_file();
  cert_file.set(bundle);
  const auto resolved = locate_in_effio();
  REQUIRE(resolved.has_value());
  CHECK(*resolved == bundle);
  ::unlink(bundle.c_str()); // C API boundary
}

TEST_CASE("SSL_CERT_DIR leaves the trust store resolution to OpenSSL") {
  EnvGuard cert_file{"SSL_CERT_FILE"};
  EnvGuard cert_dir{"SSL_CERT_DIR"};
  cert_file.set("/nonexistent/ca.pem");
  cert_dir.set("/etc/ssl/certs");
  const auto resolved = locate_in_effio();
  REQUIRE(resolved.has_value());
  CHECK(resolved->empty());
}

TEST_CASE("a missing SSL_CERT_FILE falls back to the probe") {
  EnvGuard cert_file{"SSL_CERT_FILE"};
  EnvGuard cert_dir{"SSL_CERT_DIR"};
  cert_dir.unset();
  cert_file.set("/nonexistent/ca.pem");
  const auto resolved = locate_in_effio();
  REQUIRE(resolved.has_value());
  if (resolved->empty()) {
    // No ca-certificates package on this host: OpenSSL keeps its own defaults.
    return;
  }
  // Whatever is returned must be a usable file from the probe list.
  const auto candidates = tailpeer::detail::ca_bundle_candidates();
  CHECK(std::any_of(
      candidates.begin(), candidates.end(),
      [&resolved](const tailpeer::detail::CaBundleCandidate& candidate) { return candidate.path == *resolved; }));
}
