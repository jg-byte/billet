# Contributing to Billet

Thank you for your interest in contributing to `billet`.

## License

All contributions are licensed under the [Apache-2.0](../LICENSE) license.

## Commits

Sign your commits. `main` accepts only signed commits.

## Local Checks

Run the following from the repository root on Linux before opening a pull
request:

```sh
cargo fmt --all -- --check
make check
make test
make check-examples
```

`make test` lists what it skipped, shows each failure with the command to run it
again, and ends with a table. To run one test, use `cargo test NAME`. A test that
lacks privileges prints `ok` there: add `-- --show-output` to see why it was
skipped.

Run `make miri` with nightly Rust and the Miri component for the library's
memory and policy checks. Keep validation independent of Linux syscalls
where practical. Test kernel operations such as credential changes,
mounts and socket handoff on Linux.

When modifying the seccomp planner (`src/seccomp/filter.rs`), also run:

```sh
make kani
```

`make kani` needs Podman and runs one solver at a time to limit memory use. Set
`CONTAINER_ENGINE=docker` to use Docker, `KANI_JOBS` to run more solvers and
`KANI_MEMORY_LIMIT` to cap the container's memory. To run one proof, use
`./scripts/kani.sh --harness NAME`. The comment on each proof states its limits.

### Privileged tests

`make test` skips tests that need root. CI runs them on every Rust change. To
run them yourself, use a disposable Linux machine: `make test-root` runs every
test with `sudo`, without external networking.

The [QEMU runner](../scripts/kernel-vm.py) boots a disposable ARM64 guest
without external networking or host mounts. Install `qemu-system-aarch64`
and the `aarch64-unknown-linux-musl` Rust target. Supply an uncompressed
ARM64 Linux `Image` with the CPU, memory and PIDs controllers for cgroup v2.
By default the runner requires Landlock ABI 10 or newer. It builds offline,
so fetch dependencies before starting it.

```sh
cargo fetch --locked --target aarch64-unknown-linux-musl
python3 scripts/kernel-vm.py --kernel /path/to/Image
```

A successful guest prints `BILLET_VM_PASSED`.

## Code Conventions

- **`unsafe` isolation**: `unsafe_code = "deny"` is enforced crate-wide except
  in `src/sys.rs`. Keep all new code outside `src/sys.rs` free of `unsafe`, and
  document safety invariants for any change to `src/sys.rs`.
- **SPDX headers**: Include an `SPDX-License-Identifier: Apache-2.0` header
  on new Rust, Nix, and shell files.
- **Verification**: Bug fixes should include a regression test. Prefer unit
  tests, exhaustive where the inputs fall into a few classes; add a Kani
  harness only for a property no test can cover.

## Continuous integration

Every pull request runs the [CI checks](workflows/ci.yml): formatting, Clippy,
documentation, tests, tests as root, example policies, and the scripts and
workflows themselves. So does every push to `main` that changes more than
documentation. The run's summary page lists failed and skipped tests, and failures
are marked on the changed files. Compiled dependencies are reused between runs.

Pull requests that change the flake, `nix/`, the Rust version or the dependencies
also run the [Nix build](workflows/nix.yml). Check it before merging: it is not
part of the required status.

[Full checks](workflows/full.yml) run every Monday, on manual runs and before
releases. They add Nix and Kani. Pull requests that change the
Kani container or scripts run Kani too. Container jobs require rootless Podman.
Only `main` saves the Nix store and verifier image; the Nix build of a pull
request starts from the store that `main` saved.

[Dependency checks](workflows/deny.yml) run daily and on dependency changes.
In public repositories, [CodeQL](workflows/codeql.yml) scans Rust and GitHub
Actions weekly and on relevant changes.

## Releases

Run `nix build .#static` to build static musl binaries in `result/bin/`.
For releases with binaries, verify each download before installing it.
For example, to verify `billet` on x86-64, run

```sh
gh attestation verify billet-x86_64-linux --repo jg-byte/billet
```

To cut a release, increase the package version in `Cargo.toml` using
`MAJOR.MINOR.PATCH`, update `Cargo.lock` with `cargo check`, and include both
files in a pull request. Leave the version unchanged for ordinary changes.

After the merge, a maintainer runs the Release workflow on `main` from
the Actions menu or with `gh workflow run release.yml --ref main`. The workflow
runs the full CI suite on that commit before tagging it as `vX.Y.Z`. It can
reuse a matching tag and never moves an existing tag.

Public releases require the static Linux binaries and provenance bundles for
both x86-64 and ARM64. Private releases include source and generated notes only.
