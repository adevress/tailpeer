# Build recipe for tailpeer (see misc/PACKAGING_GUIDELINES.md).
#
# Every dependency is a lambda parameter and no dependency version or repository
# address appears here: external dependencies (dojio, kiwaii, fmt, tl-expected,
# libsodium, OpenSSL, zlib, simdjson) are resolved by dependencies.nix (or by the
# flake, which then calls nixpkgs' callPackage on this file) and embedded CMake
# FetchContent dependencies (doctest, nanobench) arrive as packages whose `.src`
# trees are handed to FetchContent offline.
#
# The `tailpeer` library, the end-to-end test run, and the formatting targets
# are all exposed from here; `flake.nix` / `default.nix` project them into the
# package set.
{
  lib,
  stdenv,
  cmake,
  ninja,
  pkg-config,
  clang-tools,
  # external dependencies, built by their own repository's Nix recipe
  dojio,
  kiwaii,
  fmt,
  tl-expected,
  openssl,
  zlib,
  libsodium,
  simdjson,
  # embedded test/benchmark dependencies whose source trees are handed to CMake
  # FetchContent so the sandboxed build never hits the network
  doctest,
  nanobench,
  # CMake options (CMakeLists.txt) exposed as build knobs
  tailpeer_lto ? true,
  tailpeer_sanitizer_address ? false,
  tailpeer_sanitizer_undefined ? false,
}:

let
  # The version is declared once, in tailpeer.pc.in, and reused everywhere.
  version =
    let
      line = lib.findFirst (l: lib.hasPrefix "Version:" l) "" (
        lib.splitString "\n" (builtins.readFile ./tailpeer.pc.in)
      );
      parsed = builtins.match "Version:[ \t]*([0-9]+\\.[0-9]+\\.[0-9]+)" line;
    in
    if parsed == null then "0.0.0" else builtins.head parsed;

  # Only ship what the CMake build actually needs. This keeps the `build/` and
  # vendored `base/` trees (if present in the working copy) out of the store.
  tailpeerSrc = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [
      (./. + "/CMakeLists.txt")
      (./. + "/tailpeer.pc.in")
      (./. + "/.clang-format")
      (./. + "/external")
      (./. + "/include")
      (./. + "/src")
    ];
  };

  # point a FetchContent dependency at the source tree resolved by nixpkgs
  fetch_content_source =
    name: source: lib.cmakeFeature "FETCHCONTENT_SOURCE_DIR_${name}" (toString source);

  # the objects of an LTO static library need an LTO-aware ar/ranlib, otherwise
  # the archive index is unusable; only GCC ships those wrappers in its output.
  # With any other toolchain (clang, ...) CMake keeps the compiler defaults.
  lto_tools = lib.optionals (tailpeer_lto && stdenv.cc.isGNU) [
    (lib.cmakeFeature "CMAKE_AR" "${stdenv.cc.cc}/bin/gcc-ar")
    (lib.cmakeFeature "CMAKE_RANLIB" "${stdenv.cc.cc}/bin/gcc-ranlib")
  ];

  commonInputs = {
    nativeBuildInputs = [
      cmake
      ninja
      pkg-config
    ];

    buildInputs = [
      dojio
      kiwaii
      fmt
      tl-expected
      openssl
      zlib
      libsodium
      simdjson
    ];
  };

  meta = {
    description = "Async peer-to-peer WireGuard and DERP tunnel library on dojio";
    homepage = "https://github.com/adevress/tailpeer";
    license = lib.licenses.mit;
    platforms = lib.platforms.linux;
  };

  # CMake flags shared by the library and the test builds.
  cmakeFlagsFor =
    {
      tests,
      benches,
      demos,
    }:
    [
      "-DCMAKE_BUILD_TYPE=RelWithDebInfo"
      (lib.cmakeBool "TAILPEER_BUILD_TESTS" tests)
      (lib.cmakeBool "TAILPEER_BUILD_BENCHES" benches)
      (lib.cmakeBool "TAILPEER_BUILD_DEMOS" demos)
      (lib.cmakeBool "TAILPEER_LTO" tailpeer_lto)
      (lib.cmakeBool "TAILPEER_SANITIZER_ADDRESS" tailpeer_sanitizer_address)
      (lib.cmakeBool "TAILPEER_SANITIZER_UNDEFINED" tailpeer_sanitizer_undefined)
      # dojio/tailpeer add -flto to their compile flags but not to the link
      # flags; enabling CMake IPO makes sure -flto reaches the link step too,
      # otherwise GCC leaves the LTO archive symbols unresolved.
      (lib.cmakeBool "CMAKE_INTERPROCEDURAL_OPTIMIZATION" tailpeer_lto)
      # the nixpkgs cmake hook passes absolute install dirs, which the
      # relocatable tailpeer.pc cannot express; keep the defaults
      "-DCMAKE_INSTALL_LIBDIR=lib"
      "-DCMAKE_INSTALL_INCLUDEDIR=include"
      (fetch_content_source "DOCTEST" doctest.src)
      (fetch_content_source "NANOBENCH" nanobench.src)
      # every embedded dependency is provided above: the build must not download
      (lib.cmakeBool "FETCHCONTENT_FULLY_DISCONNECTED" true)
    ]
    ++ lto_tools;

  # -------------------------------------------------------------------------
  # Default target: libtailpeer (static), public headers, pkg-config metadata
  # and the `tailpeer` CLI.
  # -------------------------------------------------------------------------
  tailpeer = stdenv.mkDerivation {
    pname = "tailpeer";
    inherit version;

    src = tailpeerSrc;

    inherit (commonInputs) nativeBuildInputs buildInputs;

    cmakeFlags = cmakeFlagsFor {
      tests = false;
      benches = false;
      demos = true;
    };

    # Upstream only installs the library; the CLI target has no install rule.
    postInstall = ''
      runHook prePostInstall
      install -Dm755 src/tailpeer "$out/bin/tailpeer"
      runHook postPostInstall
    '';

    # With LTO the objects of libtailpeer.a are LTO bytecode: stripping the
    # archive rebuilds its symbol index without the LTO plugin and the library
    # then fails to link in consumers. Keep the index written by gcc-ar.
    dontStrip = tailpeer_lto;

    meta = meta // {
      mainProgram = "tailpeer";
    };
  };

  # -------------------------------------------------------------------------
  # Special target: end-to-end test execution.
  # Builds the whole project (library, tests, demos) and runs the ctest suite,
  # including the hermetic loopback DERP/tunnel test.
  # -------------------------------------------------------------------------
  tests = stdenv.mkDerivation {
    pname = "tailpeer-tests";
    inherit version;

    src = tailpeerSrc;

    inherit (commonInputs) nativeBuildInputs buildInputs;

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

    installPhase = ''
      runHook preInstall
      mkdir -p "$out"
      ctest -N -R '^tailpeer' > "$out/tests-run.txt"
      echo "tailpeer ${version}: end-to-end ctest suite passed" >> "$out/tests-run.txt"
      runHook postInstall
    '';

    dontStrip = tailpeer_lto;

    meta = meta // {
      description = "tailpeer end-to-end test run";
    };
  };

  # -------------------------------------------------------------------------
  # Special target: source formatting.
  # Rewrites include/ and src/ with clang-format and exposes the result under
  # $out/share/tailpeer so it can be inspected or diffed against the checkout.
  # -------------------------------------------------------------------------
  format = stdenv.mkDerivation {
    pname = "tailpeer-format";
    inherit version;

    dontUnpack = true;
    nativeBuildInputs = [ clang-tools ];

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
  formatCheck = stdenv.mkDerivation {
    pname = "tailpeer-format-check";
    inherit version;

    dontUnpack = true;
    nativeBuildInputs = [ clang-tools ];

    buildPhase = ''
      runHook preBuild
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
in
{
  inherit tailpeer format formatCheck tests;
  e2e = tests;
}
