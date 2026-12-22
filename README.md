# billet

[![CI on main](https://github.com/jg-byte/billet/actions/workflows/ci.yml/badge.svg?branch=main&event=push)](https://github.com/jg-byte/billet/actions/workflows/ci.yml?query=branch%3Amain+event%3Apush)
[![Weekly full checks](https://img.shields.io/github/actions/workflow/status/jg-byte/billet/ci.yml?branch=main&event=schedule&label=full%20checks)](https://github.com/jg-byte/billet/actions/workflows/ci.yml?query=event%3Aschedule)
[![Dependencies](https://github.com/jg-byte/billet/actions/workflows/deny.yml/badge.svg?branch=main)](https://github.com/jg-byte/billet/actions/workflows/deny.yml?query=branch%3Amain)
[![CodeQL](https://github.com/jg-byte/billet/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/jg-byte/billet/actions/workflows/codeql.yml?query=branch%3Amain)
[![Latest release](https://img.shields.io/github/v/release/jg-byte/billet)](https://github.com/jg-byte/billet/releases/latest)

Launches a Linux service under a JSON sandbox policy. If a restriction cannot be
applied, the service does not start.

> [!IMPORTANT]
> **Use at your own risk.** Billet is pre-1.0 and has not been audited. No claims are
> made about its security, correctness or completeness. It does not make
> untrusted code safe to run. Expect breaking changes
> before 1.0.

## Need to sandbox a service without systemd or a container?

Billet is for Linux hosts that start services from runit, s6, OpenRC, dinit or a
script. One JSON policy limits an installed program's user, files, network,
system calls and resources. It needs no image or container runtime, and leaves
restarts and logging to your service manager.

| If you | Consider |
| --- | --- |
| Already run the service under systemd | [systemd's own sandboxing](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#Sandboxing) |
| Deploy container images | [Podman](https://podman.io/) or another container runtime |
| Sandbox desktop apps as an ordinary user | [bubblewrap](https://github.com/containers/bubblewrap) |

More detail: [launcher comparison](docs/COMPARISONS.md).

## Commands

| Command | Function |
| --- | --- |
| `billet --spec FILE -- CMD` | Runs a service under a policy |
| `billet --check-spec FILE` | Validates a policy and lists the system calls it permits |
| `billet ns -- CMD` | Runs a command in its own namespaces, without a policy |
| `billet import UNIT` | Converts a systemd service unit into a policy |
| `billet explain` | Reads kernel logs and names what a policy blocked |

Billet resets [signals](docs/SPEC.md#signals), so `nohup` does not keep a service
running after its terminal closes. Use `setsid billet ...` or a service manager.

All options: [command reference](docs/SPEC.md#command-line). The crate also provides
a [Rust library](src/lib.rs).

## Policy

| Section | Controls |
| --- | --- |
| [`sockets`](docs/SPEC.md#sockets) | Sockets opened by Billet and passed to the service |
| [`creds`](docs/SPEC.md#creds) | User, groups and capabilities |
| [`namespaces`](docs/SPEC.md#namespaces) | Process, mount and network isolation; private `/tmp` |
| [`chroot`](docs/SPEC.md#chroot) | Root directory and the paths mounted in it |
| [`landlock`](docs/SPEC.md#landlock) | File access; TCP and UDP ports |
| [`seccompPresets`](docs/SPEC.md#seccomppresets) | System calls, from named sets |
| [`seccomp`](docs/SPEC.md#seccomp) | System calls, from an OCI profile |
| [`cgroup`](docs/SPEC.md#cgroup) | Memory, CPU and task limits for the service |
| [`rlimits`](docs/SPEC.md#rlimits) | Limits for each process, such as open files |

All fields: [policy reference](docs/SPEC.md#top-level-fields).
Example: [node_exporter](examples/README.md).

## Privileges

Billet needs the privileges for the setup the policy requests.

| Case | Behavior |
| --- | --- |
| Started as root | Requires `creds.uid` and `creds.gid`, or `allowRoot` |
| Policy with `namespaces` or `cgroup` | Billet stays running as supervisor, with [its original credentials](docs/SPEC.md#process-lifetime-and-trust-assumptions) |
| Any other policy | The service replaces Billet and keeps its PID |

## Build

- Linux 6.12 or later, with seccomp and Landlock
- 64-bit only: x86-64 or ARM64
- [Rust 1.100.1 or later](Cargo.toml)

```sh
cargo build --release --locked
```

## Documentation

- [Policy reference](docs/SPEC.md) and [JSON Schema](docs/spec.schema.json)
- [Example](examples/README.md)
- [Launcher comparison](docs/COMPARISONS.md) and [roadmap](docs/COMPARISONS.md#roadmap)
- Contributions are welcome: see [Contributing](.github/CONTRIBUTING.md)
- [Report a vulnerability](.github/SECURITY.md) · [Apache-2.0](LICENSE)
