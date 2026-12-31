# SPDX-License-Identifier: Apache-2.0

{
  binary,
  buildPackages,
  craneLib,
  stdenv,
}:

let
  musl = stdenv.cc.libc;
  target = stdenv.hostPlatform.rust.rustcTarget;
in
# This derivation reads Cargo metadata only. Changing the notice policy
# leaves the compiled dependencies and the checked binary in the Nix store.
craneLib.mkCargoDerivation {
  inherit (binary)
    pname
    version
    src
    meta
    cargoVendorDir
    ;
  pnameSuffix = "-release";
  nativeBuildInputs = [
    buildPackages.cargo-about
    buildPackages.python3
  ];
  cargoArtifacts = null;
  doInstallCargoArtifacts = false;
  buildPhaseCargoCommand = ''
    cp ${../about.toml} about.toml
    tar -xOf ${musl.src} musl-${musl.version}/COPYRIGHT > musl.COPYRIGHT
    for arch in x86_64 aarch64; do
      triple="$arch-unknown-linux-musl"
      python3 ${../scripts/notices.py} "$triple" musl.COPYRIGHT "$triple"
    done
  '';
  # Preserve the exact executable that passed the package hardening checks.
  dontFixup = true;
  installPhaseCommand = ''
    mkdir -p "$out/bin" "$out/share/doc/billet"
    cp ${binary}/bin/billet "$out/bin/"
    cp -r ${target} "$out/share/doc/billet/THIRD_PARTY_NOTICES"
  '';
}
