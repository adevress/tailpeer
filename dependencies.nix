# Dependency listing for tailpeer (see misc/PACKAGING_GUIDELINES.md).
#
# External dependencies used by the library (dojio, kiwaii, fmt, tl-expected,
# libsodium, OpenSSL, zlib) are resolved from the nixpkgs collection. dojio and
# kiwaii are not part of nixpkgs: each is built by its own repository's Nix
# recipe and only the resulting package is consumed here, so tailpeer never
# fetches nor compiles them from source.
#
# Dependencies are provided here ONLY when the selected nixpkgs does not already
# contain them (currently dojio and kiwaii). The pinned nixpkgs revision below is
# the default for non-flake consumers (`nix-build ./default.nix`); a `nixpkgs`
# passed in the lambda (flake input or path) takes precedence, and an already
# imported `pkgs` set is used as-is so the caller's overlays and configuration
# are preserved.
{
  # nixpkgs source; ignored when `pkgs` is provided
  nixpkgs ? builtins.fetchTarball {
    # nixpkgs-unstable, the revision locked by flake.nix
    url = "https://github.com/NixOS/nixpkgs/archive/d9479961b0aad699cf4ab2f6b5b4d8751dabeaea.tar.gz";
    sha256 = "sha256-HunDlGCH5bjca3BHwRWYAEysLtHazGhqteeKXWH04Pk=";
  },
  system ? builtins.currentSystem,
  # already imported package set (overlays, config, cross compilation)
  pkgs ? import nixpkgs {
    inherit system;
    # nixpkgs classifies the Boost Software License 1.1 (used by dojio) as
    # unfree; allow it for dojio only so `nix-build` works without any global
    # nix configuration
    config.allowUnfreePredicate = pkg: (pkg.pname or "") == "dojio";
  },
  # pre-built derivations, passed by flake.nix or by the caller
  dojio ? null,
  kiwaii ? null,
}:
let
  inherit (pkgs) lib;

  # dojio v0.8.0: the effect-handler (effio) / fiber API tailpeer is built on.
  # Its own repository ships the Nix recipe imported below.
  dojio_src = builtins.fetchTarball {
    url = "https://github.com/radiostreams/dojio/archive/a2173c3026fe954fe6697f016355d509eee308ef.tar.gz";
    sha256 = "sha256-05ZiC2ooPqcKRNzI/5fx4jgukfCoCQG3jfF7UG3UZcw=";
  };

  # kiwaii kiwaii-effect-api branch (latest): the direct-style effio HTTP/DNS/TLS
  # library used for the DERP map fetch and the DERP-over-HTTP upgrade. Its own
  # repository ships the Nix recipe imported below; dojio is passed in so the
  # same build is reused.
  kiwaii_src = builtins.fetchTarball {
    url = "https://github.com/adevress/kiwaii/archive/d14130f85243759b1072c76df1b7752ce1d90168.tar.gz";
    sha256 = "sha256-LlqRZBpsz2Erg191ibsAdVw8G1cQ7nK5K3kJqxXTGoM=";
  };

  resolved_dojio =
    if dojio != null then
      dojio
    else if pkgs ? dojio then
      pkgs.dojio
    else
      (import dojio_src { inherit system pkgs; }).dojio;

  resolved_kiwaii =
    if kiwaii != null then
      kiwaii
    else if pkgs ? kiwaii then
      pkgs.kiwaii
    else
      let
        kiwaii_deps = import "${kiwaii_src}/dependencies.nix" {
          inherit system pkgs;
          dojio = resolved_dojio;
        };
      in
      pkgs.callPackage "${kiwaii_src}/package.nix" (builtins.removeAttrs kiwaii_deps [ "pkgs" ]);
in
{
  inherit pkgs;

  # Extra dependencies passed to `pkgs.callPackage ./package.nix`: ONLY include
  # attributes that are not already provided by `pkgs` (or were explicitly
  # overridden by the caller, e.g. from flake inputs).
  extra_deps =
    lib.optionalAttrs (dojio != null || !(pkgs ? dojio)) {
      dojio = resolved_dojio;
    }
    // lib.optionalAttrs (kiwaii != null || !(pkgs ? kiwaii)) {
      kiwaii = resolved_kiwaii;
    };
}
