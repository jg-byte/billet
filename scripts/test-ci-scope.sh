#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail
script=$(cd "$(dirname "$0")" && pwd)/ci-scope.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
git init -q
git config user.name CI
git config user.email ci@example.invalid
git config commit.gpgsign false

commit_paths() {
  local file
  for file in "$@"; do
    mkdir -p "$(dirname "$file")"
    echo test >> "$file"
  done
  git add -A
  git commit --quiet --no-verify -m fixture
}

expect() {
  local actual
  actual=$(bash "$script" HEAD^ | paste -sd, -)
  if [[ $actual != "$1" ]]; then
    echo "Expected [$1], got [$actual]" >&2
    exit 1
  fi
}

commit_paths Cargo.toml src/lib.rs
commit_paths README.md docs/guide.md src/README.md
expect ''
commit_paths nix/package.nix flake.lock
expect ''
commit_paths scripts/ci-nix.sh scripts/kani.sh .github/workflows/full.yml
expect tooling
commit_paths .github/actions/rootless/action.yml
expect tooling
commit_paths tests/example.rs examples/example.json
expect rust
commit_paths docs/guide.md src/nested/module.rs
expect rust
git mv src/lib.rs docs/moved.md
commit_paths
expect rust
commit_paths Cargo.toml
expect rust
commit_paths src/feature/proofs.rs src/feature/tests.rs
expect rust
commit_paths .github/workflows/ci.yml
expect rust,tooling
printf 'description = "one"\n' > Cargo.toml
git commit --quiet --no-verify -am fixture
printf 'description = "two"\n' > Cargo.toml
git commit --quiet --no-verify -am fixture
expect ''
