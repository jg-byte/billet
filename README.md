# billet

[![CI on main](https://github.com/jg-byte/billet/actions/workflows/ci.yml/badge.svg?branch=main&event=push)](https://github.com/jg-byte/billet/actions/workflows/ci.yml?query=branch%3Amain+event%3Apush)
[![Weekly full checks](https://img.shields.io/github/actions/workflow/status/jg-byte/billet/full.yml?branch=main&event=schedule&label=full%20checks)](https://github.com/jg-byte/billet/actions/workflows/full.yml?query=event%3Aschedule)
[![Dependencies](https://github.com/jg-byte/billet/actions/workflows/deny.yml/badge.svg?branch=main)](https://github.com/jg-byte/billet/actions/workflows/deny.yml?query=branch%3Amain)
[![CodeQL](https://github.com/jg-byte/billet/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/jg-byte/billet/actions/workflows/codeql.yml?query=branch%3Amain)
[![Latest release](https://img.shields.io/github/v/release/jg-byte/billet)](https://github.com/jg-byte/billet/releases/latest)

Launches a Linux service under a JSON sandbox policy. If a restriction cannot be
applied, the service does not start.

> [!IMPORTANT]
> **Billet is pre-1.0 and has not had a security audit.** It may have bugs or missing
> features, and breaking changes are expected before 1.0. It does not make untrusted
> code safe to run. Use it at your own risk.

## Running services without systemd?

systemd can sandbox the services it starts. Billet does this for services started
by runit, s6, OpenRC, dinit or a script, using one JSON policy per service. It
runs programs installed on the host, and the service manager still handles
restarts and logging.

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

Download `billet` for your architecture from the
[latest release](https://github.com/jg-byte/billet/releases/latest), then verify
and install it. On x86-64:

```sh
gh attestation verify billet-x86_64-linux --repo jg-byte/billet
sudo install -m 755 billet-x86_64-linux /usr/local/bin/billet
```

Or build from source with [Rust 1.100.1 or later](Cargo.toml):

```sh
cargo build --release --locked
```

## Documentation

- [Policy reference](docs/SPEC.md) and [JSON Schema](docs/spec.schema.json)
- [Examples](examples/README.md)
- [Launcher comparison](docs/COMPARISONS.md) and [roadmap](docs/COMPARISONS.md#roadmap)
- Contributions are welcome: see [Contributing](.github/CONTRIBUTING.md)
- [Report a vulnerability](.github/SECURITY.md) · [Apache-2.0](LICENSE)
