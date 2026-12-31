# SPDX-License-Identifier: Apache-2.0

{
  description = "Launch Linux services under a JSON sandbox policy";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    flake-parts.url = "github:hercules-ci/flake-parts";
    crane.url = "github:ipetkov/crane";
    rust-overlay.url = "github:oxalica/rust-overlay";

    flake-parts.inputs.nixpkgs-lib.follows = "nixpkgs";
    rust-overlay.inputs.nixpkgs.follows = "nixpkgs";
  };

  outputs =
    inputs:
    inputs.flake-parts.lib.mkFlake { inherit inputs; } {
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];

      flake = {
        overlays.default =
          final: prev:
          let
            rust = prev.pkgsBuildHost.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml;

            rustPlatform = prev.makeRustPlatform {
              rustc = rust;
              cargo = rust;
            };

            craneLib = (inputs.crane.mkLib final).overrideToolchain (
              pkgs: pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml
            );
            binary = inputs.self.lib.packageFor final { inherit rustPlatform craneLib; };
          in
          {
            billet-rust = rust;
            billet-rustPlatform = rustPlatform;

            billet =
              if final.stdenv.hostPlatform.isStatic then
                final.callPackage ./nix/release.nix { inherit binary craneLib; }
              else
                binary;
          };

        lib.packageFor =
          pkgs:
          {
            rustPlatform ? pkgs.rustPlatform,
            craneLib ? null,
          }:
          let
            manifest = builtins.fromTOML (builtins.readFile ./Cargo.toml);
            requiredRust = manifest.package.rust-version;
            actualRust =
              rustPlatform.rust.rustc.version or rustPlatform.rustc.version or pkgs.rustc.version or "unknown";
          in
          assert pkgs.lib.assertMsg
            (actualRust == "unknown" || pkgs.lib.versionAtLeast actualRust requiredRust)
            "billet requires rustc >= ${requiredRust}, but selected rustPlatform provides rustc ${actualRust}";
          pkgs.callPackage ./nix/package.nix { inherit rustPlatform craneLib; };
      };

      perSystem =
        { system, ... }:
        let
          pkgs = import inputs.nixpkgs {
            inherit system;
            overlays = [
              inputs.rust-overlay.overlays.default
              inputs.self.overlays.default
            ];
          };

          package = pkgs.billet;
          staticPackage = pkgs.pkgsStatic.billet;
          name = "billet-${system}";
          archive = pkgs.runCommand "${name}.tar.gz" { } ''
            test -x ${staticPackage}/bin/billet
            test -s ${staticPackage}/share/doc/billet/THIRD_PARTY_NOTICES/index.txt
            tar --sort=name --mtime=@0 --owner=0 --group=0 --mode=u+rwX,go+rX,go-w \
              -C ${staticPackage} --transform='s,^,${name}/,' -cf - bin share | gzip -n > "$out"

            # Check what users extract against the tested output.
            tar -xzf "$out"
            test -x ${name}/bin/billet
            diff -r ${staticPackage}/bin ${name}/bin
            diff -r ${staticPackage}/share ${name}/share
          '';
        in
        {
          packages.default = package;
          packages.billet = package;
          packages.static = staticPackage;

          # The rust CI job builds and tests the glibc build; check only what releases ship.
          packages.archive = archive;
          checks.archive = archive;

          devShells.default = pkgs.mkShell {
            packages = with pkgs; [
              billet-rust
              cargo-audit
              cargo-machete
              nixfmt
              podman
              shellcheck
            ];
          };
        };
    };
}
