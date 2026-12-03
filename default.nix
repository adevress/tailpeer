# Non-flake entry point for tailpeer.
#
#   nix-build ./default.nix
#
# builds libtailpeer (static library, headers, pkg-config metadata) and the
# `tailpeer` CLI.  This file names the `tailpeer` attribute explicitly; the
# other targets live in package.nix and are reached the same way, e.g.:
#
#   nix-build ./package.nix -A tailpeer
#   nix-build ./package.nix -A tests
#   nix-build ./package.nix -A format
#   nix-build ./package.nix -A formatCheck
{
  # Override the upstream package set: nix-build ./default.nix --arg nixpkgs ...
  nixpkgs ? <nixpkgs>,
  system ? builtins.currentSystem,
  dojioSrc ? null,
  src ? ./.,
  extraCmakeFlags ? [ ],
}:
(import ./package.nix {
  inherit
    nixpkgs
    system
    dojioSrc
    src
    extraCmakeFlags
    ;
}).tailpeer
