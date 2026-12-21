# Non-flake entry point for tailpeer (see misc/PACKAGING_GUIDELINES.md).
#
#   nix-build ./default.nix                 # library + `tailpeer` CLI
#   nix-build ./package.nix -A tests        # build & run the ctest suite (e2e)
#   nix-build ./package.nix -A format       # formatted copy of the sources
#   nix-build ./package.nix -A formatCheck  # fail if sources need formatting
#   nix-shell ./default.nix                 # development shell
#
# It returns the union of the nixpkgs package collection resolved by
# `dependencies.nix` with the locally defined tailpeer targets added on top
# (inheritance), so every nixpkgs package stays reachable from the same entry
# point and tailpeer is only built when named explicitly.
#
# `nixpkgs` is optional: dependencies.nix falls back to its pinned nixpkgs when
# it is omitted. Pass `pkgs` (an already imported package set) to keep the
# caller's overlays and configuration.
{
  nixpkgs ? null,
  system ? builtins.currentSystem,
  pkgs ? null,
  # pre-built dojio/kiwaii derivations produced by their own repository's Nix
  # recipe (flake.nix passes them); when omitted they are resolved by
  # dependencies.nix
  dojio ? null,
  kiwaii ? null,
}:
let
  args = {
    inherit system;
  }
  // (if nixpkgs == null then { } else { inherit nixpkgs; })
  // (if pkgs == null then { } else { inherit pkgs; })
  // (if dojio == null then { } else { inherit dojio; })
  // (if kiwaii == null then { } else { inherit kiwaii; });

  dependencies = import ./dependencies.nix args;
  deps_pkgs = dependencies.pkgs;

  targets = deps_pkgs.callPackage ./package.nix dependencies.extra_deps;

  # Development shell: external dependencies (dojio, kiwaii, fmt, ...) come from
  # `inputsFrom`, so pkg-config and CMake find them through PKG_CONFIG_PATH /
  # CMAKE_PREFIX_PATH, and the embedded FetchContent dependencies (doctest,
  # nanobench) are pointed at their nixpkgs source trees so a plain
  # `cmake -G Ninja -B build-agent .` configures completely offline.
  devShell = deps_pkgs.mkShell {
    name = "tailpeer";

    inputsFrom = [ targets.tailpeer ];

    packages = with deps_pkgs; [
      git
    ];

    env = {
      FETCHCONTENT_SOURCE_DIR_DOCTEST = toString deps_pkgs.doctest.src;
      FETCHCONTENT_SOURCE_DIR_NANOBENCH = toString deps_pkgs.nanobench.src;
    };

    shellHook = ''
      echo "tailpeer dev shell: cmake -G Ninja -B build-agent . && ninja -C build-agent"
    '';
  };
in
deps_pkgs
// targets
// {
  inherit devShell;
  shell = devShell;
}
