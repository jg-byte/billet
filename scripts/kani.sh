#!/usr/bin/env bash

# SPDX-License-Identifier: Apache-2.0

set -euo pipefail
pkg=billet
here=$(cd "$(dirname "$0")" && pwd)
crate_root=$(cd "$here/.." && pwd)
engine=${CONTAINER_ENGINE:-podman}
kani_rev=$(sed -n 's/^ARG KANI_REV=//p' "$here/Containerfile.kani")
[ -n "$kani_rev" ] || { echo "FAILED: missing ARG KANI_REV in Containerfile.kani" >&2; exit 1; }
image=${KANI_IMAGE:-localhost/kani:${kani_rev}}
registry=${KANI_REGISTRY:-${pkg}-cargo-registry}
# CI supplies the pinned image from the rootless Podman job.
if [[ -z ${KANI_IMAGE:-} ]]; then
  "$engine" build -t "$image" -f "$here/Containerfile.kani" "$here"
fi

cache=(-v "$registry:/usr/local/cargo/registry" -e CARGO_TARGET_DIR=/tmp/target)
if [ -n "${CARGO_CACHE_VOLUME:-}" ]; then
  cache=(-v "$CARGO_CACHE_VOLUME:/cargo" -e CARGO_HOME=/cargo -e "CARGO_TARGET_DIR=/cargo/target/kani/$pkg")
fi

run() {
  if [ -n "${proof_memory_limit:-}" ]; then
    set -- --memory="$proof_memory_limit" --memory-swap="$proof_memory_limit" "$@"
  fi
  "$engine" run --rm --cap-drop=all --security-opt=no-new-privileges --security-opt label=disable \
    "${cache[@]}" \
    -v "$crate_root:/src:ro" \
    -w /src \
    "$@"
}

proof_memory_limit=
run "$image" cargo fetch --locked --quiet

jobs=${KANI_JOBS:-1}
proof_memory_limit=${KANI_MEMORY_LIMIT:-}
# shellcheck disable=SC2016
kani_cmd='
  export CARGO_BUILD_TARGET="$(uname -m)-unknown-linux-gnu"
  cargo kani --output-format terse -j "$KANI_JOBS" -Z export-json --export-json /tmp/results.json "$@"
  python3 scripts/kani-results.py /tmp/results.json
'
run --network=none -e CARGO_NET_OFFLINE=true -e KANI_JOBS="$jobs" "$image" sh -ec "$kani_cmd" sh "$@"
