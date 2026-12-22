# Security Policy

## Supported Versions

Security fixes land on `main`. Include the release tag or commit you tested.

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Use [GitHub Private Vulnerability Reporting](https://github.com/jg-byte/billet/security/advisories/new)
to submit a report directly to the maintainer.

Please include:

- The affected version or commit hash.
- Target architecture (`x86_64` or `aarch64`) and Linux kernel version.
- A minimal confinement spec and reproduction steps demonstrating the bypass or
  failure to fail closed.

## Scope

Security-relevant areas include:

- Namespace isolation, private `/proc` mounting, and signal relay (`namespaces` / `billet ns`).
- Cgroup v2 naming validation and resource limit enforcement.
- Rootfs setup, ownership checks, bind-mount W^X / `nosuid` / `nodev` flags,
  and `pivot_root`/`chroot` isolation.
- Credential, capability, securebit, and `no_new_privs` enforcement.
- Socket activation, descriptor ownership and locked packet filters.
- Landlock rule generation (ABI v4–v12) and fail-closed kernel enforcement.
- OCI seccomp profile validation, forbidden-syscall rejection, and BPF filter
  compilation.
