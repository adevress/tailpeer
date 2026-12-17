{
  description = "tailpeer — async peer-to-peer WireGuard and DERP tunnel library on dojio";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";

    # dojio main with the UDP send_to/recv_from extensions tailpeer relies on
    # (merged via PR #19). Its own repository ships the Nix recipe used to build
    # the binary dependency.
    dojio = {
      url = "github:radiostreams/dojio/cf5ba61a2c195e016fb6d1fd002783a3a1f53cd8";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    # kiwaii "packaging" branch: the asynchronous HTTP/DNS library used for the
    # DERP map fetch and the DERP-over-HTTP upgrade. Its own repository ships the
    # Nix recipe used to build the binary dependency; it reuses the dojio input
    # above.
    kiwaii = {
      # Local 0.7.2-compatible kiwaii working tree (commit b7b6759 is not yet
      # pushed to adevress/kiwaii). Must be replaced by the pushed rev before
      # this can be committed / built on CI.
      url = "path:/home/devresse/workspace/kiwaii";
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

      # Dependency resolution mirroring default.nix, exposed so the flake can
      # re-call package.nix with extra build knobs (toolchain, sanitizers, ...).
      #
      # The sanitizer builds use clang, and clang's linker cannot read the LTO
      # objects of dojio's default package (GCC + LTO): it fails with "plugin
      # needed to handle lto object" and every dojio symbol ends up undefined.
      # Disable LTO on dojio while keeping its GCC toolchain (the clang dojio
      # variants would also rebuild fmt with clang, whose C++20 module scan
      # clang-scan-deps cannot resolve inside the sandbox). kiwaii already
      # builds without LTO, so the default package is used as-is.
      sanitizerDependenciesFor =
        system:
        import ./dependencies.nix {
          inherit nixpkgs system;
          dojio = dojio.packages.${system}.dojio.override { dojio_lto = false; };
          kiwaii = kiwaii.packages.${system}.kiwaii;
        };

      # Re-call package.nix with knobs overriding its lambda defaults.
      targetsWith =
        dependencies: extra:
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
          # LTO-free dojio/kiwaii for the sanitizer builds
          dependencies = sanitizerDependenciesFor system;
          # The sanitizer variants build the test suite (its check phase runs
          # ctest) under the sanitizer runtime. The runtimes need clang, as in
          # the dojio flake; LTO is off for tailpeer and for its dependencies
          # (dojio's default package is GCC + LTO, which clang cannot link).
          sanitizerTests =
            knob:
            (targetsWith dependencies {
              stdenv = dependencies.pkgs.llvmPackages.stdenv;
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
