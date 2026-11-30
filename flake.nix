{
  description = "tailpeer — async peer-to-peer WireGuard and DERP tunnel library on dojio";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";

  outputs =
    { nixpkgs, ... }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];

      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f system);

      # All build logic lives in package.nix; this file only projects it into
      # the flake output schema.
      packagesFor = system: import ./package.nix { inherit nixpkgs system; };
    in
    {
      packages = forAllSystems (
        system:
        let
          p = packagesFor system;
        in
        {
          default = p.default;
          inherit (p) tailpeer format formatCheck tests e2e;
        }
      );

      checks = forAllSystems (system: {
        inherit (packagesFor system) tests;
      });
    };
}
