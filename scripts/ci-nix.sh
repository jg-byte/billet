#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

# Run Nix from its official image as the runner user. The store lives under
# RUNNER_TEMP so a release can copy its outputs without a system installation.
set -euo pipefail
image=docker.io/nixos/nix@sha256:c6d705b3a31501522d4492c4c136d785618a593ea0f30a6be1cbf3e5d8e0fc90 # 2.36.1
store=${RUNNER_TEMP:?}/nix
home=$RUNNER_TEMP/nix-home
root=$RUNNER_TEMP/nix-root
profile=/nix/var/nix/profiles/default

if [[ ! -d "$store" ]]; then
  # Copy the image's initial store without starting its default process.
  mkdir "$store"
  container=$(podman create "$image")
  trap 'podman rm "$container" >/dev/null' EXIT
  podman cp --archive=false "$container:/nix/." "$store/"
fi

# Nix needs only its store. Running the image as another user would make Podman
# copy all of it first, so start from an empty root directory.
mkdir -p "$home" "$root"/{bin,etc,home/nix,nix,src,tmp,usr/bin}
chmod 1777 "$root/tmp"
ln -sfn "$profile/bin/sh" "$root/bin/sh"
ln -sfn "$profile/bin/env" "$root/usr/bin/env"

podman run --rm --userns=keep-id --user "$(id -u):$(id -g)" \
  --cap-drop=all --security-opt=no-new-privileges \
  -v "$store:/nix" -v "$home:/home/nix" -v "$PWD:/src:ro" -w /src \
  -e HOME=/home/nix -e USER="$(id -un)" -e PATH="$profile/bin" \
  -e NIX_SSL_CERT_FILE="$profile/etc/ssl/certs/ca-bundle.crt" \
  -e NIX_CONFIG=$'experimental-features = nix-command flakes\nbuild-users-group =\nsandbox = false' \
  --rootfs "$root:O" nix "$@"
