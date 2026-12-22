#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

# Cargo runner: run a test binary as root, with every privileged test required,
# in a network namespace with only loopback. For disposable machines.
set -euo pipefail
exec sudo --preserve-env unshare --net -- sh -c 'ip link set lo up && exec "$@"' sh \
  env BILLET_REQUIRE_PRIVILEGED_TESTS=1 RUST_TEST_THREADS=1 "$@"
