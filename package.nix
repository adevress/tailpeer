# ---------------------------------------------------------------------------
# tailpeer — local Nix recipe
#
# `libtailpeer` is a C++20 async reimplementation of the Tailcat peer-to-peer
# tunnel built on top of dojio (io_uring).  This single file holds all of the
# build logic; `flake.nix` and `default.nix` are thin wrappers around it.
#
# Usable without flakes:
#   nix-build ./default.nix                 # library + `tailpeer` CLI
#   nix-build ./package.nix -A tests        # build & run the ctest suite (e2e)
#   nix-build ./package.nix -A format       # formatted copy of the sources
#   nix-build ./package.nix -A formatCheck  # fail if sources need formatting
#
# There is intentionally no `default` attribute in any recipe: tailpeer is
# only built when it is named explicitly (e.g. `-A tailpeer`).
#
# `nixpkgs` is an explicit argument so callers can override the package set.
# ---------------------------------------------------------------------------
{
  # Explicit argument (overridable) so callers can swap the upstream package set.
  nixpkgs ? <nixpkgs>,
  system ? builtins.currentSystem,
  # Optional override for the dojio checkout (path or derivation).  Defaults to
  # the in-tree `base/dojio` checkout, then to the upstream revision pinned
  # below.
  dojioSrc ? null,
  # Optional override for the kiwaii checkout (path or derivation).  Defaults to
  # a sibling `kiwaii` checkout, then to the pinned upstream revision below.
  kiwaiiSrc ? null,
  # Source tree to build; defaults to the directory containing this file.
  src ? ./.,
  # Escape hatch, e.g. [ "-DTAILPEER_SANITIZER_ADDRESS=ON" ].
  extraCmakeFlags ? [ ],
}:

let
  pkgs = import nixpkgs { inherit system; };
  lib = pkgs.lib;

  # Only ship what the CMake build actually needs.  This keeps the `build/` and
  # vendored `base/` trees (if present in the working copy) out of the store.
  tailpeerSrc = lib.fileset.toSource {
    root = src;
    fileset = lib.fileset.unions [
      (src + "/CMakeLists.txt")
      (src + "/tailpeer.pc.in")
      (src + "/.clang-format")
      (src + "/external")
      (src + "/include")
      (src + "/src")
    ];
  };

  # Version lives once, in tailpeer.pc.in, and is reused everywhere.
  version =
    let
      line = lib.findFirst (l: lib.hasPrefix "Version:" l) "" (
        lib.splitString "\n" (builtins.readFile (tailpeerSrc + "/tailpeer.pc.in"))
      );
      parsed = builtins.match "Version:[ \t]*([0-9]+\\.[0-9]+\\.[0-9]+)" line;
    in
    if parsed == null then "0.0.0" else builtins.head parsed;

  # dojio is developed in lock-step with tailpeer and currently carries socket
  # extensions that are not upstream yet (unconnected UDP `send_to`/`recv_from`,
  # `IpEndpoint`, dual-stack `connect`).  Mirror `external/CMakeLists.txt` and
  # prefer the in-tree checkout under `base/dojio`; the upstream fetch is only a
  # last-resort placeholder for a tree that lacks `base/dojio`.
  inTreeDojio = ./base/dojio;
  dojio =
    if dojioSrc != null then
      dojioSrc
    else if builtins.pathExists (inTreeDojio + "/CMakeLists.txt") then
      inTreeDojio
    else
      pkgs.fetchFromGitHub {
        owner = "radiostreams";
        repo = "dojio";
        rev = "a8e4a1d9dce97bf32fbdabbf5c6312b41f41bdd5";
        hash = "sha256-7sI+8//frJrIkwMTuiYSJJN7vHK7YgoWdWX5Q/nAkDM=";
      };

  # kiwaii is the asynchronous HTTP/DNS library used for the DERP map fetch and
  # DERP-over-HTTP upgrade.  A sibling checkout is preferred (offline builds);
  # the fallback is pinned so a plain `nix-build` still works from a clean tree.
  inTreeKiwaii = ./kiwaii;
  kiwaii =
    if kiwaiiSrc != null then
      kiwaiiSrc
    else if builtins.pathExists (inTreeKiwaii + "/CMakeLists.txt") then
      inTreeKiwaii
    else
      pkgs.fetchFromGitHub {
        owner = "adevress";
        repo = "kiwaii";
        rev = "f7fb3f9aa36a648bb3d40506ff6c2230db19a3d2";
        hash = "sha256-nE/6H6AUr7WvvTPTbWNZqe+lRVWoYVzk81OKdXI9Guw=";
      };

  bool = b: if b then "ON" else "OFF";

  # The external/CMakeLists.txt of both projects use FetchContent.  Point every
  # dependency at the nixpkgs-provided sources so the build stays hermetic and
  # never touches the network.
  cmakeFlagsFor =
    {
      tests,
      benches,
      demos,
    }:
    [
      "-DCMAKE_BUILD_TYPE=RelWithDebInfo"
      "-DTAILPEER_BUILD_TESTS=${bool tests}"
      "-DTAILPEER_BUILD_BENCHES=${bool benches}"
      "-DTAILPEER_BUILD_DEMOS=${bool demos}"
      "-DTAILPEER_LTO=ON"
      # dojio/tailpeer add -flto to their compile flags but not to the link
      # flags; enabling CMake IPO makes sure -flto reaches the link step too,
      # otherwise GCC 15 leaves the LTO archive symbols unresolved.
      "-DCMAKE_INTERPROCEDURAL_OPTIMIZATION=ON"
      "-DTAILPEER_DOJIO_SOURCE_DIR=${dojio}"
      "-DTAILPEER_KIWAII_SOURCE_DIR=${kiwaii}"
      "-DFETCHCONTENT_SOURCE_DIR_DOCTEST=${pkgs.doctest.src}"
      "-DFETCHCONTENT_SOURCE_DIR_NANOBENCH=${pkgs.nanobench.src}"
      "-DFETCHCONTENT_SOURCE_DIR_TL_EXPECTED=${pkgs.tl-expected.src}"
      "-DFETCHCONTENT_SOURCE_DIR_FMT=${pkgs.fmt.src}"
      # dojio's demos parse their CLI with cxxopts; point FetchContent at the
      # nixpkgs source so the build never needs the network.
      "-DFETCHCONTENT_SOURCE_DIR_CXXOPTS=${pkgs.cxxopts.src}"
    ]
    ++ extraCmakeFlags;

  nativeBuildInputs = with pkgs; [
    cmake
    ninja
    pkg-config
  ];

  buildInputs = with pkgs; [
    libsodium
    openssl
    zlib
  ];

  meta = {
    description = "Async peer-to-peer WireGuard and DERP tunnel library on dojio";
    homepage = "https://github.com/adevress/tailpeer";
    license = lib.licenses.mit;
    platforms = lib.platforms.linux;
    mainProgram = "tailpeer";
  };

  # -------------------------------------------------------------------------
  # Default target: libtailpeer (static), public headers, pkg-config metadata
  # and the `tailpeer` CLI.
  # -------------------------------------------------------------------------
  tailpeer = pkgs.stdenv.mkDerivation {
    pname = "tailpeer";
    inherit version meta;

    src = tailpeerSrc;

    inherit nativeBuildInputs buildInputs;

    cmakeFlags = cmakeFlagsFor {
      tests = false;
      benches = false;
      demos = true;
    };

    # Upstream only installs the library; the CLI target has no install rule.
    postInstall = ''
      runHook prePostInstall
      install -Dm755 src/tailpeer "$out/bin/tailpeer"

      # The nix cmake hook passes an absolute CMAKE_INSTALL_LIBDIR/INCLUDEDIR,
      # which the upstream .pc.in templates join onto ''${prefix} as
      # "''${prefix}//nix/store/.../lib".  nixpkgs' cmakePcfileCheckPhase rejects
      # that, so collapse the duplicated prefix.
      substituteInPlace "$out"/lib/pkgconfig/*.pc \
        --replace-fail "/$out/lib" "/lib" \
        --replace-fail "/$out/include" "/include"
      runHook postPostInstall
    '';

    passthru = {
      inherit format formatCheck tests;
      e2e = tests;
    };
  };

  # -------------------------------------------------------------------------
  # Special target: source formatting.
  # Rewrites include/ and src/ with clang-format and exposes the result under
  # $out/share/tailpeer so it can be inspected or diffed against the checkout.
  # -------------------------------------------------------------------------
  format = pkgs.stdenv.mkDerivation {
    pname = "tailpeer-format";
    inherit version;

    dontUnpack = true;
    nativeBuildInputs = [ pkgs.clang-tools ];

    installPhase = ''
      runHook preInstall
      mkdir -p "$out/share/tailpeer"
      cp -r --no-preserve=mode ${tailpeerSrc}/include ${tailpeerSrc}/src "$out/share/tailpeer/"
      cp --no-preserve=mode ${tailpeerSrc}/.clang-format "$out/share/tailpeer/"
      chmod -R u+w "$out/share/tailpeer"
      cd "$out/share/tailpeer"
      clang-format -i $(find include src -type f \( -name '*.hpp' -o -name '*.cpp' \))
      runHook postInstall
    '';

    meta = meta // {
      description = "tailpeer sources rewritten with clang-format";
    };
  };

  # -------------------------------------------------------------------------
  # Special target: source formatting check (fails when sources are dirty).
  # -------------------------------------------------------------------------
  formatCheck = pkgs.stdenv.mkDerivation {
    pname = "tailpeer-format-check";
    inherit version;

    dontUnpack = true;
    nativeBuildInputs = [ pkgs.clang-tools ];

    buildPhase = ''
      runHook preBuild
      # tailpeerSrc carries .clang-format at its root, so clang-format picks the
      # project style up automatically for the files below it.
      clang-format --dry-run --Werror \
        $(find ${tailpeerSrc}/include ${tailpeerSrc}/src -type f \( -name '*.hpp' -o -name '*.cpp' \))
      runHook postBuild
    '';

    installPhase = ''
      runHook preInstall
      mkdir -p "$out"
      touch "$out/format-ok"
      runHook postInstall
    '';

    meta = meta // {
      description = "tailpeer formatting check";
    };
  };

  # -------------------------------------------------------------------------
  # Special target: end-to-end test execution.
  # Builds the whole project (library, tests, demos) and runs the ctest suite,
  # including the hermetic loopback DERP/tunnel test.
  # -------------------------------------------------------------------------
  tests = pkgs.stdenv.mkDerivation {
    pname = "tailpeer-tests";
    inherit version;

    src = tailpeerSrc;

    inherit nativeBuildInputs buildInputs;

    cmakeFlags = cmakeFlagsFor {
      tests = true;
      benches = false;
      demos = true;
    };

    # Make the cmake hook keep BUILD_TESTING=ON (enable_testing()) and run
    # checkPhase after the build.
    doCheck = true;

    checkPhase = ''
      runHook preCheck
      ctest --output-on-failure -R '^tailpeer'
      runHook postCheck
    '';

    # The derivation output is a small marker describing what was executed.
    installPhase = ''
      runHook preInstall
      mkdir -p "$out"
      ctest -N -R '^tailpeer' > "$out/tests-run.txt"
      echo "tailpeer ${version}: end-to-end ctest suite passed" >> "$out/tests-run.txt"
      runHook postInstall
    '';

    meta = meta // {
      description = "tailpeer end-to-end test run";
    };
  };
in
{
  inherit tailpeer format formatCheck tests;
  e2e = tests;
}
