#pragma once

/// Runtime discovery of the PEM CA bundle used to verify TLS peers.
///
/// OpenSSL resolves its trust store from the OPENSSLDIR baked in at build time
/// (see X509_get_default_cert_file()), which describes the machine the library
/// was built on, not the machine the binary runs on: a binary built on Debian
/// (or in a Nix / container build environment) looks for
/// /etc/ssl/certs/ca-certificates.crt and finds nothing on a Red Hat host that
/// only ships /etc/pki/tls/certs/ca-bundle.crt.
///
/// That mismatch is silent: SSL_CTX_set_default_verify_paths() still reports
/// success with an empty trust store, so the problem only surfaces later as a
/// certificate verification failure during the handshake (the HTTP client then
/// reports a plain EIO). This helper probes the well-known bundle locations at
/// runtime instead of trusting the build-time path, so a binary built on one
/// distribution verifies peers correctly on any other one.
///
/// The probe opens and stats candidate paths through dojio's effio API, so
/// locate_ca_bundle() must be called from a dojio::effio fiber: the calling
/// fiber suspends while the ring worker performs the filesystem operations
/// instead of blocking the scheduler thread.

#include <span>
#include <string>
#include <string_view>

namespace tailpeer::detail {

/// One well-known CA bundle location, with the layouts that ship it.
struct CaBundleCandidate {
  std::string_view path;
  std::string_view shipped_by;
};

/// The probe list, ordered from the most to the least common location.
[[nodiscard]] std::span<const CaBundleCandidate> ca_bundle_candidates() noexcept;

/// Returns the PEM CA bundle to trust, in this order:
///  1. explicit_bundle when not empty (never second-guessed),
///  2. $SSL_CERT_FILE when it names a readable file,
///  3. the first readable file of ca_bundle_candidates(),
///  4. an empty string, leaving OpenSSL in charge of its own defaults (also the
///     case when $SSL_CERT_DIR is set: the operator then manages a hashed
///     trust store directory and must not be overridden by a distro bundle).
///
/// Must be called from a dojio::effio fiber (see the file comment).
[[nodiscard]] std::string locate_ca_bundle(std::string_view explicit_bundle = {});

} // namespace tailpeer::detail
