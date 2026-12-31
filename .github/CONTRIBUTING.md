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

`make test` uses Cargo's native output. Run `cargo test NAME -- --show-output`
to see why a test skipped a privileged operation. CI reports skipped tests
separately and includes rerun commands for failures.

Run `make miri` with nightly Rust and the Miri component for the library's
memory and policy checks. Keep validation independent of Linux syscalls
where practical. Test kernel operations such as credential changes,
mounts and socket handoff on Linux.

When modifying the seccomp planner (`src/seccomp/filter.rs`), also run:

```sh
make kani
```

`make kani` requires Git, Python 3.11 or later and Podman. The first run
caches the [Kani runner](https://github.com/jg-byte/actions/tree/main/kani)
pinned in [full.yml](workflows/full.yml). Run one proof with
`./scripts/kani.sh --harness NAME`. Set `CONTAINER_ENGINE=docker` to use
Docker, `KANI_JOBS` to run more than one solver or `KANI_MEMORY_LIMIT` to
cap container memory.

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

[Path filters](../scripts/pr_checks.py) select additional checks for each
pull request. Changes to Nix, the toolchain, dependencies, license inputs or
release packaging require the [Nix build](workflows/nix.yml) to pass. A new
push or a closed pull request cancels outstanding checks for that pull request.

[Full checks](workflows/full.yml) run every Monday, on manual runs and before
releases. They add Nix and Kani.
Pull requests run Kani for changes to the launcher, proof harness or full
workflow.
Container jobs require rootless Podman. Pull requests can restore the Nix
store and verifier image from `main`. Only `main` writes these caches.

[Dependency checks](workflows/deny.yml) run daily and on dependency changes.
In public repositories, [CodeQL](workflows/codeql.yml) scans Rust and GitHub
Actions weekly and on relevant changes.

## Releases

Run `nix build .#static` for the tested musl binary in `result/bin/` and
notices in `result/share/doc/billet/THIRD_PARTY_NOTICES/`. Crane caches the
dependencies separately from the binary. The packaging step runs
[cargo-about](https://github.com/EmbarkStudios/cargo-about) offline against
the vendored sources. It checks both release targets against `cargo tree`
and includes musl and Rust standard library notices. Review new license
terms before changing [about.toml](../about.toml) or [deny.toml](../deny.toml).

Run `nix build .#archive` to build the native release archive. The build
compares the extracted files with the static package. Verify a published
archive before extracting it.

```sh
gh attestation verify billet-x86_64-linux.tar.gz --repo jg-byte/billet
```

To cut a release, increase the package version in `Cargo.toml` using
`MAJOR.MINOR.PATCH`, update `Cargo.lock` with `cargo check`, and include both
files in a pull request. Leave the version unchanged for ordinary changes.

After the merge, a maintainer runs the Release workflow on `main` from
the Actions menu or with `gh workflow run release.yml --ref main`. The workflow
runs the full CI suite on that commit before tagging it as `vX.Y.Z`. It can
reuse a matching tag and never moves an existing tag.

Public releases require the verified Linux archives and provenance bundles for
both x86-64 and ARM64. Private releases include source and generated notes only.
