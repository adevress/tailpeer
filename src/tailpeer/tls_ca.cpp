#include "tls_ca.hpp"

#include <array>
#include <cstdlib>
#include <optional>

#include <fcntl.h>
#include <sys/stat.h>

#include <dojio/fiber.hpp>

namespace tailpeer::detail {
namespace {

/// Probe order: the bundle locations shipped by the distributions we expect to
/// run on, most common first. A missing or unreadable path is skipped, so the
/// order only decides between several layouts present on the same machine (for
/// instance a Red Hat host that also has /etc/ssl compatibility symlinks).
constexpr std::array<CaBundleCandidate, 6> k_ca_bundle_candidates{{
    {"/etc/pki/tls/certs/ca-bundle.crt", "Red Hat family (RHEL, Fedora, CentOS, Rocky, Alma, Amazon Linux)"},
    {"/etc/ssl/certs/ca-certificates.crt", "Debian family (Debian, Ubuntu, Mint), Arch, Gentoo, Void, Alpine"},
    {"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", "Red Hat family (p11-kit extracted bundle)"},
    {"/etc/ssl/cert.pem", "Alpine, RHEL compatibility symlink"},
    {"/etc/ssl/ca-bundle.pem", "SUSE / openSUSE"},
    {"/etc/ssl/certs/ca-bundle.crt", "NixOS and older distributions"},
}};

/// Reads an environment variable, treating an empty value as unset. getenv(3)
/// is a cheap process-local lookup and does not touch the filesystem.
std::optional<std::string_view> env_value(std::string_view name) {
  const std::string key{name};               // getenv(3) needs a NUL-terminated name
  const char* value = ::getenv(key.c_str()); // C API boundary
  if (value == nullptr || value[0] == '\0') {
    return std::nullopt;
  }
  return std::string_view{value};
}

/// True when path names a readable regular file: a directory or an unreadable
/// file cannot be used as a PEM bundle.
///
/// The check runs through dojio's effio API, so the calling fiber is suspended
/// while the io_uring worker opens and stats the candidate instead of blocking
/// the scheduler thread. O_NONBLOCK also keeps a pathological FIFO from parking
/// the worker. Must be called from an effio fiber.
bool is_readable_file(std::string_view path) {
  const auto opened = dojio::effio::open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
  if (!opened) {
    return false;
  }
  const dojio::FileDescriptor fd = opened->fd;
  const auto info = dojio::effio::fstat(fd);
  const bool regular = info && S_ISREG(info->st_mode);
  static_cast<void>(dojio::effio::close(fd));
  return regular;
}

} // namespace

std::span<const CaBundleCandidate> ca_bundle_candidates() noexcept { return k_ca_bundle_candidates; }

std::string locate_ca_bundle(std::string_view explicit_bundle) {
  if (!explicit_bundle.empty()) {
    // An explicit setting is authoritative: an unusable path must fail loudly
    // when the bundle is loaded instead of silently falling back to another
    // trust store than the requested one.
    return std::string{explicit_bundle};
  }
  // $SSL_CERT_FILE is the documented OpenSSL override and the usual workaround
  // for this bug, so it wins over the probed locations while it stays usable.
  const auto from_env = env_value("SSL_CERT_FILE");
  if (from_env && is_readable_file(*from_env)) {
    return std::string{*from_env};
  }
  // $SSL_CERT_DIR selects a hashed trust store directory: the operator manages
  // the trust store, so let OpenSSL resolve it instead of forcing a bundle.
  if (env_value("SSL_CERT_DIR")) {
    return {};
  }
  for (const auto& candidate : k_ca_bundle_candidates) {
    if (is_readable_file(candidate.path)) {
      return std::string{candidate.path};
    }
  }
  return {};
}

} // namespace tailpeer::detail
