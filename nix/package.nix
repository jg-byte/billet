# SPDX-License-Identifier: Apache-2.0

{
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
        (rustSource ../src)
        (rustSource ../tests)
        # Tests read the example configurations. Prose edits need no rebuild.
        (lib.fileset.fileFilter (file: file.hasExt "json") ../examples)
        ../LICENSE
      ];
    };

    # Privileged namespace/cgroup integration tests require CAP_SYS_ADMIN and are
    # skipped during sandboxed Nix builds. Run ordinary library tests in native
    # package builds.
    doCheck = stdenv.buildPlatform == stdenv.hostPlatform;

    hardeningEnable = [
      "relro"
      "bindnow"
    ];

    env.RUSTFLAGS = toString [
      "-C relocation-model=pie"
      "-C link-arg=-Wl,-z,relro,-z,now,-z,noexecstack"
    ];

    # Each build runs in a differently named directory. Keep it out of the binary.
    preConfigure = ''
      export RUSTFLAGS="$RUSTFLAGS --remap-path-prefix=$NIX_BUILD_TOP=/build"
    '';

    meta = {
      description = "Launch Linux services under a JSON sandbox policy";
      homepage = "https://github.com/jg-byte/billet";
      license = lib.licenses.asl20;
      mainProgram = "billet";
      platforms = lib.platforms.linux;
    };
  };
in
rustPlatform.buildRustPackage (
  common
  // {
    cargoLock.lockFile = ../Cargo.lock;
    cargoTestFlags = [ "--lib" ];
  }
)
