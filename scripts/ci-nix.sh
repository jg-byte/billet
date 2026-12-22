#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

# Run the official Nix image as the runner user. The store lives under
# RUNNER_TEMP so a release can copy its outputs without a system installation.
set -euo pipefail
image=docker.io/nixos/nix@sha256:c6d705b3a31501522d4492c4c136d785618a593ea0f30a6be1cbf3e5d8e0fc90 # 2.36.1
store=${RUNNER_TEMP:?}/nix
home=$RUNNER_TEMP/nix-home
# Podman 4 can honor the image USER even with keep-id. Pick the store owner explicitly.
identity=(--userns=keep-id --user "$(id -u):$(id -g)")

mkdir -p "$home"
if [[ ! -d "$store" ]]; then
  # Copy the image's initial store without starting its default process.
  mkdir "$store"
  container=$(podman create "${identity[@]}" "$image")
  trap 'podman rm "$container" >/dev/null' EXIT
  podman cp --archive=false "$container:/nix/." "$store/"
fi

podman run --rm "${identity[@]}" --cap-drop=all --security-opt=no-new-privileges \
  -v "$store:/nix" -v "$home:/home/nix" -v "$PWD:/src:ro" -w /src \
  -e HOME=/home/nix -e USER="$(id -un)" \
  -e NIX_CONFIG=$'experimental-features = nix-command flakes\nbuild-users-group =' \
  "$image" nix "$@"
