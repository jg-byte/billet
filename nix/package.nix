# SPDX-License-Identifier: Apache-2.0

{
  buildPackages,
  craneLib ? null,
  lib,
  rustPlatform,
  stdenv,
}:

let
  # Keep directories and Rust sources; silently skips symlinks (e.g. src/target)
  rustSource = lib.fileset.fileFilter (file: file.type == "directory" || file.hasExt "rs");
  common = {
    pname = "billet";
    version = (builtins.fromTOML (builtins.readFile ../Cargo.toml)).package.version;

    src = lib.fileset.toSource {
      root = ../.;
      fileset = lib.fileset.unions [
        ../Cargo.toml
        ../Cargo.lock
        ../scripts/kernel-vm-init.rs
        (rustSource ../src)
        (rustSource ../tests)
        # Tests read the example configurations. Prose edits need no rebuild.
        (lib.fileset.fileFilter (file: file.hasExt "json") ../examples)
        ../LICENSE
      ];
    };

    # Run the unit tests on the build that ships. The integration tests need
    # privileges that a Nix build lacks.
    doCheck = stdenv.buildPlatform.canExecute stdenv.hostPlatform;

    hardeningEnable = [
      "relro"
      "bindnow"
    ];

    env.RUSTFLAGS = toString [
      "-C relocation-model=pie"
      "-C link-arg=-Wl,-z,relro,-z,now,-z,noexecstack"
    ];

    # Cargo fingerprints RUSTFLAGS. Pass the per-build path directly to
    # rustc so Crane can reuse dependencies compiled in a different directory.
    env.RUSTC_WRAPPER = buildPackages.writeShellScript "billet-rustc" ''
      exec "$@" "--remap-path-prefix=$NIX_BUILD_TOP=/build"
    '';

    meta = {
      description = "Launch Linux services under a JSON sandbox policy";
      homepage = "https://github.com/jg-byte/billet";
      license = lib.licenses.asl20;
      mainProgram = "billet";
      platforms = lib.platforms.linux;
    };
  };

  # rustc drops relocation-model=pie without a warning where it is unsupported.
  hardeningCheck.postFixup = ''
    for bin in "$out"/bin/*; do
      $READELF -hW "$bin" | grep -E 'Type: +DYN' > /dev/null ||
        { echo "$bin is not position-independent"; exit 1; }
      $READELF -lW "$bin" | grep GNU_RELRO > /dev/null && $READELF -dW "$bin" | grep -w NOW > /dev/null ||
        { echo "$bin lacks full RELRO"; exit 1; }
      $READELF -lW "$bin" | grep -E 'GNU_STACK.* RW ' > /dev/null ||
        { echo "$bin has an executable stack"; exit 1; }
    done
  '';
in
if craneLib == null then
  rustPlatform.buildRustPackage (
    common
    // hardeningCheck
    // {
      cargoLock.lockFile = ../Cargo.lock;
      cargoTestFlags = [ "--lib" ];
    }
  )
else
  craneLib.buildPackage (
    common
    // hardeningCheck
    // {
      cargoArtifacts = craneLib.buildDepsOnly (
        common
        // {
          buildPhaseCargoCommand = "cargoWithProfile build --locked";
        }
      );
      cargoTestExtraArgs = "--lib";
    }
  )
