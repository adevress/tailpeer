{
  description = "tailpeer — async peer-to-peer WireGuard and DERP tunnel library on dojio";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";

    # dojio v0.8.0: the effect-handler (effio) / fiber runtime tailpeer is built
    # on. Its own repository ships the Nix recipe used to build the binary
    # dependency.
    dojio = {
      url = "github:radiostreams/dojio/a2173c3026fe954fe6697f016355d509eee308ef";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    # kiwaii "kiwaii-effect-api" branch (latest): the direct-style effio
    # HTTP/DNS/TLS library used for the DERP map fetch and the DERP-over-HTTP
    # upgrade. Its own repository ships the Nix recipe used to build the binary
    # dependency; it reuses the dojio input above.
    kiwaii = {
      url = "github:adevress/kiwaii/d14130f85243759b1072c76df1b7752ce1d90168";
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
      # The sanitizer builds keep the default GCC toolchain of the binary
      # dependencies: dojio's effect type ids are header-inline statics, so a
      # binary mixing clang and GCC compilands can resolve them to different
      # addresses and dispatch effects to the wrong handler. LTO is disabled
      # for the sanitizer runs below.
      sanitizerDependenciesFor =
        system:
        import ./dependencies.nix {
          inherit nixpkgs system;
          dojio = dojio.packages.${system}.dojio;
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
          dependencies = sanitizerDependenciesFor system;
          # The sanitizer variants build the test suite (its check phase runs
          # ctest) under the sanitizer runtime with the same GCC toolchain as
          # the binary dependencies.
          sanitizerTests =
            knob:
            (targetsWith dependencies {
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
