{
  description = "tailpeer — async peer-to-peer WireGuard and DERP tunnel library on dojio";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";

    # dojio main with the UDP send_to/recv_from extensions tailpeer relies on
    # (merged via PR #19). Its own repository ships the Nix recipe used to build
    # the binary dependency.
    dojio = {
      url = "github:radiostreams/dojio/cbf4af2a45a36a8b5e6c9bef021bc1eaf8c171e6";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    # kiwaii "packaging" branch: the asynchronous HTTP/DNS library used for the
    # DERP map fetch and the DERP-over-HTTP upgrade. Its own repository ships the
    # Nix recipe used to build the binary dependency; it reuses the dojio input
    # above.
    kiwaii = {
      url = "github:adevress/kiwaii/packaging";
      inputs.nixpkgs.follows = "nixpkgs";
      inputs.dojio.follows = "dojio";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      dojio,
      kiwaii,
    }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];

      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f system);

      # All build logic lives in package.nix / default.nix; the dojio and kiwaii
      # binary dependencies come from their own flake outputs.
      packagesFor =
        system:
        import ./default.nix {
          inherit nixpkgs system;
          dojio = dojio.packages.${system}.dojio;
          kiwaii = kiwaii.packages.${system}.kiwaii;
        };

      # The same dependency resolution as default.nix, exposed so the flake can
      # re-call package.nix with extra build knobs (toolchain, sanitizers, ...).
      dependenciesFor =
        system:
        import ./dependencies.nix {
          inherit nixpkgs system;
          dojio = dojio.packages.${system}.dojio;
          kiwaii = kiwaii.packages.${system}.kiwaii;
        };

      # Re-call package.nix with knobs overriding its lambda defaults.
      targetsFor =
        system: extra:
        let
          dependencies = dependenciesFor system;
        in
        dependencies.pkgs.callPackage ./package.nix (dependencies.extra_deps // extra);
    in
    {
      # NOTE: there is deliberately no `default` package.  `nix build .`
      # must not build anything; the build is only triggered when `tailpeer`
      # (or another target) is named explicitly, e.g. `nix build .#tailpeer`.
      packages = forAllSystems (
        system:
        let
          p = packagesFor system;
          clang = (dependenciesFor system).pkgs.llvmPackages.stdenv;
          # The sanitizer variants build the test suite (its check phase runs
          # ctest) under the sanitizer runtime. The runtimes need clang, as in
          # the dojio flake; LTO is off.
          sanitizerTests =
            knob:
            (targetsFor system {
              stdenv = clang;
              tailpeer_lto = false;
              ${knob} = true;
            }).tests;
        in
        {
          inherit (p) tailpeer format formatCheck tests e2e;

          tailpeer-address-sanitizer = sanitizerTests "tailpeer_sanitizer_address";
          tailpeer-undefined-sanitizer = sanitizerTests "tailpeer_sanitizer_undefined";
        }
      );

      checks = forAllSystems (system: {
        inherit (packagesFor system) tests;
      });

      devShells = forAllSystems (system: {
        default = (packagesFor system).devShell;
      });
    };
}
