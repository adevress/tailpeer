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

    # kiwaii "kiwaii-effect-api" branch: the direct-style effio HTTP/DNS/TLS
    # library used for the DERP map fetch and the DERP-over-HTTP upgrade. Its
    # own repository ships the Nix recipe used to build the binary dependency;
    # it reuses the dojio input above.
    kiwaii = {
      url = "github:adevress/kiwaii/67ed87ecb1b2dc5641d40a05182e018c7b00eee4";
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
