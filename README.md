# billet

[![CI on main](https://github.com/jg-byte/billet/actions/workflows/ci.yml/badge.svg?branch=main&event=push)](https://github.com/jg-byte/billet/actions/workflows/ci.yml?query=branch%3Amain+event%3Apush)
[![Dependency security (cargo-deny)](https://github.com/jg-byte/billet/actions/workflows/deny.yml/badge.svg?branch=main)](https://github.com/jg-byte/billet/actions/workflows/deny.yml?query=branch%3Amain)
[![CodeQL](https://github.com/jg-byte/billet/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/jg-byte/billet/actions/workflows/codeql.yml?query=branch%3Amain)
[![Latest release](https://img.shields.io/github/v/release/jg-byte/billet)](https://github.com/jg-byte/billet/releases/latest)

Sandboxing launcher for Linux services, written in Rust.

> [!IMPORTANT]
> **Billet is pre-1.0 and has not had a security audit.** It may have bugs or missing
> features, and breaking changes are expected before 1.0. It does not make untrusted
> code safe to run. Use it at your own risk.

## Sandboxing services on minimal Linux systems

Billet is designed to restrict each service to the permissions defined in a JSON
policy: its credentials, resource limits, and access to files, ports and system
calls. Billet attempts to prevent the service from starting if the restrictions
cannot be applied. It is intended for systems without systemd or a container
runtime, such as routers and appliances.

Other tools fit these cases better:

| Case | Alternative |
| --- | --- |
| Services managed by systemd | [systemd sandboxing options](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#Sandboxing) |
| Container images | [Podman](https://podman.io/) |
| Desktop applications | [bubblewrap](https://github.com/containers/bubblewrap) |

See the [launcher comparison](docs/COMPARISONS.md) for details.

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
Examples: [node_exporter](examples/README.md) and [hostapd](examples/hostapd.json).

## Privileges

Billet needs the privileges for the setup the policy requests.

| Case | Behavior |
| --- | --- |
| Started as root | Requires `creds.uid` and `creds.gid`, or `allowRoot` |
| Policy with `namespaces` or `cgroup` | Billet stays running as supervisor, with [its original credentials](docs/SPEC.md#process-lifetime-and-trust-assumptions) |
| Any other policy | The service replaces Billet and keeps its PID |

## Install

- Linux 6.12 or later, with seccomp and Landlock
- 64-bit only: x86-64 or ARM64

Download the archive for your architecture from the [releases page](https://github.com/jg-byte/billet/releases).
Each `billet-<arch>-linux.tar.gz` includes `bin/billet` and the license notices
under `share/doc/billet/THIRD_PARTY_NOTICES/`. On x86-64, run

```sh
tar -xzf billet-x86_64-linux.tar.gz
billet-x86_64-linux/bin/billet --help
```

For v0.2.0 and earlier, download the standalone binary. To install from
source with [Rust 1.100.1 or later](Cargo.toml), run

```sh
cargo install --locked --git https://github.com/jg-byte/billet
```

## Documentation

- [Policy reference](docs/SPEC.md) and [JSON Schema](docs/spec.schema.json)
- [Examples](examples/README.md)
- [Launcher comparison](docs/COMPARISONS.md) and [roadmap](docs/COMPARISONS.md#roadmap)
- Contributions are welcome: see [Contributing](.github/CONTRIBUTING.md)
- [Report a vulnerability](.github/SECURITY.md) · [Apache-2.0](LICENSE)
