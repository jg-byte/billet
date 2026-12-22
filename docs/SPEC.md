# Confinement Spec Reference

A `billet` spec is a JSON object passed to `billet --spec <FILE> -- <CMD> [ARGS...]`.
Every field is validated and seccomp BPF is compiled before any process state is
mutated. Unknown fields are rejected (`deny_unknown_fields`).

A machine-readable JSON Schema (Draft 2020-12) is shipped at
[spec.schema.json](spec.schema.json). Because `billet` rejects unknown keys at
runtime, associate the schema in your editor settings rather than adding a
`"$schema"` key to the spec file.

## Execution Order

When `billet --spec <FILE> -- <CMD>` runs, layers are applied irreversibly in
this fixed order:

0. `sockets` (bound in Billet's first process, before namespaces, while it still
   has the supervisor's privileges and network namespace)
1. `namespaces` / `cgroup` (when present, spawns a built-in PID 1 reaper and
   enters PID, IPC, mount, UTS, and optionally network namespaces + cgroup v2)
2. `keepFds` (marks all inherited descriptors ≥ 3 `CLOEXEC`, then verifies and
   clears `CLOEXEC` on allowlisted pipes/sockets; declared `sockets` are
   rechecked and kept), then `oomScoreAdj`
3. `chroot`
4. `creds`
5. Process hardening (`PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`, `RLIMIT_RTPRIO=0`
   unless set, `rlimits`, `umask`, `cwd`, `mdwe`), then every signal is reset
   to its default and unblocked
6. `landlock`
7. `seccomp` / `seccompPresets`
8. `clearEnv` / `envFiles` / `env` (then `LISTEN_*` when `sockets` are declared) and `execve`; `envFiles` are read before step 3

A spec must declare at least one confinement layer (`namespaces`, `cgroup`,
`chroot`, `creds`, `landlock`, `seccomp`, or `seccompPresets`).

## Process lifetime and trust assumptions

Start Billet as a fresh process with trusted arguments, environment, standard
streams and explicitly passed descriptors. Keep the spec, manifests, executable
and their parent directories under administrative control. Publish configuration
updates by atomic replacement. A pinned file descriptor preserves object
identity, but another writer can still change the contents of an ordinary file.

| Launch mode | Processes that remain after startup |
| --- | --- |
| Spec without `namespaces` or `cgroup` | The daemon replaces Billet and keeps its PID. |
| Spec with either section, or `billet ns` | The outer Billet process waits for namespace PID 1. PID 1 reaps orphans and waits for the main daemon, initially PID 2. |

Run the main daemon in the foreground. The outer process and PID 1 relay
`TERM`, `INT`, `HUP`, `QUIT`, `USR1` and `USR2` to the main process. The
daemon coordinates graceful shutdown of its workers. When it exits, PID 1
exits and Linux terminates remaining processes in that PID namespace.
The service manager owns restarts. The internal readiness byte tells the
outer process when it can forward signals. It says nothing about application
health or whether the daemon is accepting requests.

For a supervised spec, both stages compile the same JSON. The outer stage
passes a [sealed memory file](https://man7.org/linux/man-pages/man2/memfd_create.2.html)
across exec. This also works when `privateTmp` covers the original file.
Manifests and environment files are separate inputs read during setup.

The single-thread requirement ends at daemon exec. The `threads` preset
permits workers, `spawn` permits child processes, and `service` includes
both. `pidsMax` counts PID 1 and every task in the service, including
threads. `cpus` selects eligible CPUs. `cpuQuotaPercent` limits aggregate CPU
time, so 200 gives the entire group up to two CPUs' worth of time.

Both `RLIMIT_CORE` limits remain zero across exec. A normal
[`execve`](https://man7.org/linux/man-pages/man2/execve.2.html) resets
dumpability, and Linux ignores the size limit for
[piped core dumps](https://man7.org/linux/man-pages/man5/core.5.html).
Check the host's core collector policy before running a service with secrets.

## Top-Level Fields

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `namespaces` | object | omitted | Fresh PID, IPC, mount, and UTS namespaces with built-in PID 1 signal relay. |
| `cgroup` | object | omitted | Cgroup v2 membership and limits, removed on exit. |
| `chroot` | object | omitted | Existing rootfs or read-only `tmpfs` root with bind mounts. |
| `creds` | object | omitted | UID/GID/group drop, capability bounds, `securebits`, `no_new_privs`. |
| `allowRoot` | boolean | `false` | Run the daemon with a root launcher's own UIDs and GIDs. A launch holding UID 0 needs this or both [`creds` IDs](#creds). |
| `landlock` | object | omitted | Fail-closed Landlock filesystem, network, IPC scope, and permission rules. |
| `seccomp` | object | omitted | OCI `linux.seccomp` profile (mutually exclusive with `seccompPresets`). |
| `seccompPresets` | object | omitted | Named syscall sets expanded into a default-deny OCI profile. |
| `clearEnv` | boolean | `false` | Clear all inherited environment variables before applying `env`. |
| `mdwe` | boolean | `true` | Lock memory W^X via `PR_SET_MDWE` (`PR_MDWE_REFUSE_EXEC_GAIN`). |
| `env` | map<string, string> | `{}` | Environment variables set before `execve` (keys non-empty, no `=` or NUL; values NUL-free). They override `envFiles`. |
| `envFiles` | string[] | `[]` | Environment files read when Billet starts (see below). |
| `keepFds` | integer[] | `[]` | Inherited pipe or socket fds (`3..=2147483647`, no duplicates) preserved across `execve`. |
| `sockets` | object[] | `[]` | Sockets Billet binds and passes at descriptors 3, 4, ... with `LISTEN_PID`, `LISTEN_FDS` and `LISTEN_FDNAMES`. |
| `cwd` | string | omitted | Absolute path to `chdir` into after `chroot` and `creds` (before `landlock`/`seccomp`). |
| `umask` | integer | omitted | File mode creation mask (`0..=511`, i.e. `0o000..=0o777`; JSON uses decimal, e.g. `63` for `0o077`). |
| `rlimits` | object | omitted | POSIX resource limits (`nofile`, `nproc`, `fsize`, `memlock`, `cpu`, `as`, `stack`, `rtprio`, `msgqueue`). `RLIMIT_CORE` is always forced to `0`, and `RLIMIT_RTPRIO` to `0` unless set. |
| `oomScoreAdj` | integer | omitted | The service's `oom_score_adj` (`-1000..=1000`), set before `chroot` and `creds`. Values below the inherited one need `CAP_SYS_RESOURCE` at that point. |
| `comment` | string[] | `[]` | Notes for people reading the spec, such as what `billet import` could not carry over. Billet ignores them. |

### `envFiles`

Each entry is an absolute path, or `-` and a path for a file that may be
missing. Billet reads the files when it starts, as root and before `chroot`,
so a file of secrets readable only by root works. Later files override earlier
ones, and `env` overrides them all, so a value in the spec is fixed. This is the
opposite of systemd, where a file overrides `Environment=`. With `clearEnv`, the
files replace the inherited environment.

The format is systemd's `EnvironmentFile=`: one `NAME=value` per line, with
blank lines and lines starting with `#` or `;` skipped. Names are letters,
digits and `_`, not starting with a digit. A value may be quoted: `'...'` is
literal, and `"..."` takes the escapes `\"`, `\\`, `` \` `` and `\$`. A
backslash at the end of a line continues the value. Anything else, such as
`export NAME=value`, is an error.

Because a file sets the daemon's environment, Billet refuses one that is not a
regular file, is a symlink, does not belong to root, or can be written by its
group or others. A file may not set `LISTEN_*` when the spec has `sockets`.

## `namespaces`

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `mountProc` | boolean | `false` | Mount a private `proc` filesystem at `/proc` for the new PID namespace. |
| `privateTmp` | boolean | `false` | Mount an empty private `tmpfs` (mode `1777`, `nosuid`, `nodev`) at `/tmp`, and at `/var/tmp` if it is a directory (a symlink there is left alone). Nothing outside sees it, and it is gone when the command exits. |
| `netNone` | boolean | `false` | Create an empty private network namespace with loopback down (mutually exclusive with `netLoopback`/`netPath`). |
| `netLoopback` | boolean | `false` | Create a private network namespace with loopback (`127.0.0.1` / `::1`) up (mutually exclusive with `netNone`/`netPath`). |
| `netPath` | string | omitted | Absolute path to an existing Linux network namespace (`nsfs` file, e.g. `/run/netns/<name>`) to join via `setns(CLONE_NEWNET)`. |

An empty object (`"namespaces": {}`) isolates PID, IPC, mount, and UTS while
sharing the host network namespace.

After mounting private filesystems, Billet reopens the working directory
in the new mount tree. If the mount hid the inherited directory, Billet
changes to `/`. An explicit `cwd` still applies later.

## `cgroup`

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | string | required | Service name matching `[a-z0-9][a-z0-9-]*` (max 64 chars). |
| `root` | string | `"/sys/fs/cgroup"` | Absolute path to the cgroup v2 mount root. |
| `memoryMax` | integer | omitted | Physical memory limit in bytes (`memory.max`, ≥ 1; also sets `memory.swap.max = 0`). |
| `pidsMax` | integer | omitted | Maximum processes and threads (`pids.max`, ≥ 1). |
| `cpuQuotaPercent` | integer | omitted | CPU bandwidth quota as a percentage of one core (`cpu.max`, ≥ 1). |
| `cpuWeight` | integer | omitted | CPU share against sibling cgroups (`cpu.weight`, `1..=10000`; the kernel default is 100). |
| `cpus` | string | omitted | The only CPUs the service may run on (`cpuset.cpus`), in the kernel's list format, e.g. `"0-1,3"`. |
| `memoryHigh` | integer | omitted | Bytes above which the group is throttled and reclaimed (`memory.high`, ≥ 1, at most `memoryMax`). |
| `oomGroup` | boolean | `false` | Have the OOM killer kill the whole group together (`memory.oom.group`). |

`root` must be a cgroup v2 mount. Reserve each service name for Billet.
The parent lock serializes creation and removal. A second lock protects the
service directory even before the first process joins. These locks are
[advisory](https://man7.org/linux/man-pages/man2/flock.2.html). Other managers
and the daemon must have no authority to change those entries. PID 1 joins
by writing to `cgroup.procs` opened under the same directory descriptor that
received the limits. Cleanup on exit is best effort. A hard kill of the
outer process can leave an empty cgroup for the next launch to reclaim.

Billet checks the cgroup filesystem type and does not mount it
(mount it at boot, as init systems do for `/proc` and `/sys`). Before creating
the service's cgroup, Billet enables in `root`'s `cgroup.subtree_control` the
controllers its limits use (`memory`, `pids`, `cpu`, `cpuset`) and leaves the
others as they are. It fails if the kernel does not offer one of them there.

### CPU pinning

`cpus` writes `cpuset.cpus`, then reads `cpuset.cpus.effective` back and
refuses to start unless the two are the same set. The kernel grants only the
requested CPUs that are online and allowed to the parent; if it can grant none
of them, it gives the group every CPU of the parent instead, without an error.
Either way the service would run outside the CPUs the spec names.

The service cannot leave the set: `sched_setaffinity` is limited to the
cgroup's CPUs, and moving to another cgroup needs write access to the cgroup
tree, which a confined service does not have. A CPU taken offline after start
is the exception: the kernel then moves the group's tasks to the parent's CPUs.

Pinning keeps the service on its CPUs; it does not keep anything else off them.
To reserve CPUs, make a cpuset partition (`cpuset.cpus.exclusive` and
`cpuset.cpus.partition`) outside Billet and leave those CPUs out of every
service's `cpus`. Interrupts and per-CPU kernel threads are not controlled by
cgroups: steer them with `/proc/irq/*/smp_affinity` and RPS.

## `chroot`

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `root` | string | required | Non-root absolute path (`/run/billet/<svc>`). |
| `mounts` | array | `[]` | Bind mounts `{ "path": "/...", "access": "rx" \| "ro" \| "rw" }`. |
| `manifests` | array | `[]` | Files listing one absolute path per line `{ "path": "/...", "access": "rx" \| "ro" \| "rw" }`. |
| `tmpfsSize` | integer | `1048576` | `tmpfs` size in bytes (≥ 4096). Valid only when `mounts` or `manifests` is non-empty. |

When `mounts` and `manifests` are both empty, `billet` enters `root` directly
as an existing directory. Otherwise it creates a private mount namespace,
mounts a `tmpfs` at `root`, bind-mounts
each entry (`nosuid`, plus `nodev` outside `/dev`, `noexec` unless `"rx"`,
`ro` unless `"rw"`), and makes the `tmpfs` root read-only.

Neither `root` nor any entry may contain a symlink in any component: Billet
refuses the spec before exec. Name the real path: on a distribution with a
merged `/usr`, grant `/usr/lib` rather than its symlink `/lib`. Each entry is opened once, and its mount point is
looked up one directory at a time beneath the new root. Billet then clones
the entry without its submounts (`open_tree`), sets the clone's flags while
it is detached (`mount_setattr`), and attaches it (`move_mount`). A mount
therefore never appears with weaker flags, and renaming or replacing a path
during setup cannot change what is mounted or where. Billet enters the
`tmpfs` through the same descriptor, without looking `root` up again.

## `creds`

**A root launch must choose the daemon's identity.** When Billet's real,
effective or saved UID is 0, it refuses a spec that sets neither both `uid`
and `gid` nor the top-level `allowRoot`, before opening sockets or creating
a cgroup or namespaces. Set both IDs to a dedicated service account's.
`allowRoot` keeps Billet's own identity on purpose. It needs no credential
change, so it also suits a root caller without `CAP_SETPCAP`, which cannot
apply `creds` at all. With `allowRoot`, `creds` may still drop capabilities
and set the other fields.

A launch without UID 0 may omit the section or an ID. Each omitted ID stays
unchanged, and without the section Billet makes no credential change. The
outer launcher keeps its own credentials, and namespace PID 1
[keeps only `CAP_KILL`](COMPARISONS.md#which-processes-retain-privileges)
once the daemon has started.

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `uid` | integer | omitted | Target UID (`0..=4294967294`). |
| `gid` | integer | omitted | Target GID (`0..=4294967294`). |
| `clearGroups` | boolean | `true` | Drop supplementary groups via `setgroups(0, NULL)`. |
| `caps` | string[] | `[]` | Capabilities kept in bounding, permitted, effective, inheritable, and ambient sets. |
| `securebits` | string[] | `[]` | `PR_SET_SECUREBITS` flags to OR into the current mask. |
| `noNewPrivs` | boolean | `true` | Set `PR_SET_NO_NEW_PRIVS`. |

### Capability Names

Case-insensitive, with an optional `cap_` prefix (all 41 standard Linux
capabilities):

`chown`, `dac_override`, `dac_read_search`, `fowner`, `fsetid`, `kill`,
`setgid`, `setuid`, `setpcap`, `linux_immutable`, `net_bind_service`,
`net_broadcast`, `net_admin`, `net_raw`, `ipc_lock`, `ipc_owner`,
`sys_module`, `sys_rawio`, `sys_chroot`, `sys_ptrace`, `sys_pacct`,
`sys_admin`, `sys_boot`, `sys_nice`, `sys_resource`, `sys_time`,
`sys_tty_config`, `mknod`, `lease`, `audit_write`, `audit_control`, `setfcap`,
`mac_override`, `mac_admin`, `syslog`, `wake_alarm`, `block_suspend`,
`audit_read`, `perfmon`, `bpf`, `checkpoint_restore`.

### Securebit Names

Case-insensitive, with an optional `secbit_` prefix:

`noroot` (`no_root`), `noroot_locked` (`no_root_locked`), `no_setuid_fixup`,
`no_setuid_fixup_locked`, `keep_caps`, `keep_caps_locked`,
`no_cap_ambient_raise`, `no_cap_ambient_raise_locked`.

## `landlock`

At startup, Billet opens each grant and `resolveUnix` target with
[`openat2(RESOLVE_NO_SYMLINKS)`](https://man7.org/linux/man-pages/man2/openat2.2.html).
Use the real path for every component. The descriptor used to inspect
the object is also used to install its rule.

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `grants` | array | `[]` | Path grants `{ "path": "/...", "access": "rx" \| "ro" \| "rw", "ioctl": false }`. |
| `allowAbi4` | boolean | `false` | Permit Landlock ABI 4 instead of requiring ABI ≥ 6 (abstract Unix + signal scope). |
| `bindTcp` | integer[] | `[]` | Allowed TCP bind ports (`1..=65535`). Empty denies all TCP binds. |
| `connectTcp` | integer[] | `[]` | Allowed TCP connect ports (`1..=65535`). Empty denies all TCP connects. |
| `resolveUnix` | string[] | omitted | ABI ≥ 9. Allowed pathname Unix socket paths. Omit to skip; `[]` denies all. |
| `bindUdp` | integer[] | omitted | ABI ≥ 10. Allowed local UDP bind ports (`0..=65535`; `0` permits ephemeral). Omit to skip; `[]` denies all. |
| `connectSendUdp` | integer[] | omitted | ABI ≥ 10. Allowed remote UDP destination ports (`1..=65535`). Omit to skip; `[]` denies all. |
| `allowedCapabilities` | string[] | omitted | ABI ≥ 12. Allowed capabilities under Landlock. Omit to skip; `[]` denies all. |
| `allowedNamespaces` | string[] | omitted | ABI ≥ 12. Allowed namespace types (`mount`, `ipc`, `uts`, `pid`, `user`, `net`, `cgroup`, `time`). Omit to skip; `[]` denies all. |

Optional ABI ≥ 9/10/12 lists distinguish **omitted** (control not enforced)
from **`[]`** (enforced and denies everything). `null` is rejected. Requesting
a control that the running kernel's Landlock ABI does not support fails closed
before `execve`.

## `seccomp`

Standard OCI runtime-spec `linux.seccomp` object (mutually exclusive with
`seccompPresets`):

| Field | Type | Description |
| --- | --- | --- |
| `defaultAction` | string | Required. Must deny syscalls: `SCMP_ACT_KILL`, `SCMP_ACT_KILL_PROCESS`, `SCMP_ACT_KILL_THREAD`, `SCMP_ACT_TRAP`, or `SCMP_ACT_ERRNO`. |
| `defaultErrnoRet` | integer | Optional errno (`0..=4095`) when `defaultAction` is `SCMP_ACT_ERRNO`. |
| `architectures` | string[] | Optional OCI architecture list (must include the target ABI if specified). |
| `syscalls` | array | Rules `{ "names": [...], "action": "SCMP_ACT_*", "errnoRet": ..., "args": [...] }`. |

Policy invariants enforced at compile time:

- **Default-deny only:** `defaultAction` rejects `SCMP_ACT_ALLOW`,
  `SCMP_ACT_LOG`, `SCMP_ACT_TRACE`, and `SCMP_ACT_NOTIFY`. Because
  `SCMP_ACT_LOG` permits the syscall to execute, `billet` does not allow it as
  a default action. Explicit per-syscall rules may use `SCMP_ACT_LOG` or
  `SCMP_ACT_TRACE` for non-forbidden syscalls when you want to audit specific
  calls explicitly.
- **Forbidden syscalls:** No rule may permit (`ALLOW`, `LOG`, or `TRACE`) any
  syscall in [`seccomp::NEVER`](../src/seccomp.rs) (`ptrace`, `bpf`, `mount`,
  `pivot_root`, `init_module`, `kexec_load`, `userfaultfd`, `io_uring_setup`,
  etc.).
- **Cross-architecture safety:** Syscall names unknown on all supported
  architectures (`x86_64`, `aarch64`) are rejected; architecture-specific names
  present on the other architecture are skipped cleanly.

## `seccompPresets`

Shorthand that expands named sets into a default-deny (`SCMP_ACT_KILL_PROCESS`)
OCI profile (mutually exclusive with `seccomp`):

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `sets` | string[] | required | Named syscall sets: `service`, or some of `core`, `net`, `fsWrite`, `threads`, `timers`, `spawn`, `clock`. |
| `socketFamilies` | string[] | `["unix", "inet", "inet6"]` with `service`, else `[]` | Allowed `socket(2)` families: `unix`, `inet`, `inet6`, `netlink`, `packet` (others return `EAFNOSUPPORT`; legacy `SOCK_PACKET` over `AF_INET` is blocked unless `packet` is listed). |
| `allow` | string[] | `[]` | Extra syscall names to allow (cannot include `socket` or forbidden syscalls). |

Most daemons need only `service`:

```json
{"seccompPresets": {"sets": ["service"]}}
```

`service` is every set but `clock`, plus the calls ordinary daemons make that
the smaller sets leave out: `inotify_*`, `signalfd`, `sendfile`/`splice`,
`statfs`, `sysinfo`, POSIX timers, extended-attribute reads, `flock`,
`memfd_create`, `pidfd_open`, `ioctl` and the like. Every call it allows is also
in systemd's `@system-service` group, but it leaves out what that group allows
and Billet forbids (see `seccomp` above). It allows none of the calls in
systemd's `@aio`, `@chown`, `@clock`, `@cpu-emulation`, `@debug`, `@keyring`,
`@memlock`, `@module`, `@mount`, `@obsolete`, `@pkey`, `@privileged`,
`@raw-io`, `@reboot`, `@resources`, `@setuid` or `@swap`. `ioctl` is allowed
for any request; with `landlock`, a device's ioctls also need `"ioctl": true`
in its grant.

When a daemon is killed for a call its spec does not allow, `billet explain`
(below) names the call and the set that allows it.

The `netlink` family allows `AF_NETLINK` sockets of any protocol. Seccomp cannot
read message contents, so it cannot limit the commands a daemon sends on them.

Built-in safety rules in presets:

- `core` restricts `prlimit64` to `pid == 0` (self only).
- `core` lets a daemon restrict itself further: it allows `seccomp`, the
  Landlock syscalls, and `prctl` with `PR_SET_NO_NEW_PRIVS` /
  `PR_GET_NO_NEW_PRIVS`. A filter the daemon installs applies alongside
  Billet's, which still decides every syscall it denies; a Landlock ruleset
  can only remove access.
- `threads` allows `clone` only with `CLONE_THREAD` set and all `CLONE_NEW*`
  namespace flags clear, returns `ENOSYS` for `clone3`, and allows `prctl`
  with `PR_SET_NAME` / `PR_GET_NAME`.
- No preset allows any other `prctl` option.
- `spawn` allows process spawning (`fork`, `vfork`, `wait4`, `waitid`, `kill`,
  `chdir`, `fchdir`, `setsid`, `setpgid`, `getpgid`) and `clone` only with all
  `CLONE_NEW*` namespace flags clear, and returns `ENOSYS` for `clone3`.
- `timers` adds `alarm`, `getitimer`, `setitimer`, and `timerfd_*`.
- `clock` adds `adjtimex`, `clock_adjtime`, `clock_settime`, and `settimeofday`.
- `service` keeps the rules of `core`, `threads` and `spawn`: `clone` without
  namespace flags, `prctl` limited to the options above.

## `rlimits`

Each field accepts either a non-negative integer (sets both soft and hard
limits) or `{ "soft": N, "hard": M }` with `soft <= hard`:

| Field | Kernel Resource |
| --- | --- |
| `nofile` | `RLIMIT_NOFILE` |
| `nproc` | `RLIMIT_NPROC` |
| `fsize` | `RLIMIT_FSIZE` |
| `memlock` | `RLIMIT_MEMLOCK` |
| `cpu` | `RLIMIT_CPU` |
| `as` | `RLIMIT_AS` |
| `stack` | `RLIMIT_STACK` |
| `rtprio` | `RLIMIT_RTPRIO` |
| `msgqueue` | `RLIMIT_MSGQUEUE` |

`RLIMIT_CORE` is always set to `0` and cannot be overridden. `RLIMIT_RTPRIO`
is set to `0` unless `rtprio` is given: `cpu.max` does not limit real-time
threads, so one running away at real-time priority would take over its CPU. Because `rlimits`
runs after `creds`, raising a hard limit above the inherited hard limit requires
`CAP_SYS_RESOURCE`.

## `sockets`

Billet binds each socket, in order, at descriptor 3, 4, ... and passes them to
the command with `LISTEN_PID`, `LISTEN_FDS` and `LISTEN_FDNAMES` (systemd's
socket-activation convention). The daemon can serve a privileged port or a
device-bound socket without `CAP_NET_BIND_SERVICE` or `CAP_NET_RAW`, a Unix
socket without write access to its directory, and receive link-layer packets
without `CAP_NET_RAW`.

When `creds.uid` is set, the launcher creates IP and packet sockets with
that effective UID. Linux records the credentials at socket creation,
so nftables `meta skuid` can identify the daemon's traffic. The launcher
restores its own credentials before device setup and privileged binds.
A failure to switch or restore credentials stops startup. Unix socket
ownership is configured separately with `owner` and `group`.

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | string | required | Its `LISTEN_FDNAMES` entry: 1–255 printable ASCII bytes, no `:`. Several sockets may share a name. |
| `protocol` | `"udp"` \| `"tcp"` \| `"unix"` \| `"unixgram"` \| `"seqpacket"` \| `"packet"` \| `"rawpacket"` | required | A UDP socket, a TCP socket already listening (`SOMAXCONN`), a Unix stream socket already listening, a Unix datagram socket, a Unix message socket (`SOCK_SEQPACKET`) already listening, or an `AF_PACKET` socket receiving packets without (`packet`, `SOCK_DGRAM`) or with (`rawpacket`, `SOCK_RAW`) their link-layer header. |
| `address` | string | required | For `udp` and `tcp`, IPv4 `a.b.c.d:port` or IPv6 `[addr]:port`; port 0 is refused. For `unix`, `unixgram` and `seqpacket`, an absolute path of at most 107 bytes. For `packet` and `rawpacket`, the ethertype received: `ipv4`, `arp`, `ipv6`, or `0x` and four hex digits. |
| `device` | string | omitted | Network device (the kernel's interface-name rule, at most 15 bytes). For an IP socket, set with `SO_BINDTODEVICE`. Required for a packet socket, which is bound to the device's index. |
| `filter` | array | omitted | Packet sockets only: a classic BPF receive filter, as `[code, jt, jf, k]` instructions in the order `tcpdump -dd` prints them (1 to 4096). It is attached before the socket can receive anything, then locked (`SO_LOCK_FILTER`): the daemon can neither remove nor replace it. |
| `broadcast` | boolean | `false` | Set `SO_BROADCAST` (UDP only). |
| `reuseAddr` | boolean | `false` | Set `SO_REUSEADDR` before binding (IP only). |
| `v6Only` | boolean | `false` | Accept IPv6 alone, not IPv4 as well (`IPV6_V6ONLY`; IPv6 only). Billet always sets the option, so `net.ipv6.bindv6only` does not decide whether `[::]` also takes IPv4. |
| `owner`, `group` | integer | Billet's | The Unix socket file's UID and GID. |
| `mode` | integer | `438` (`0o666`) | The Unix socket file's permissions (`0..=511`; JSON uses decimal, e.g. `432` for `0o660`). |

At most 64 sockets. Two IP sockets may not share protocol, address and device,
and two Unix sockets may not share a path. Packet sockets may repeat: each
receives its own copy of what it matches. `keepFds` may not name a descriptor
the sockets occupy, and `env` may not set `LISTEN_*` when `sockets` is
non-empty.

A Unix socket's directory must belong to root (or to Billet's own user) and be
writable by no one else, so no other user can change what is at the path while
Billet binds it. A socket already at the path, such as one left by an earlier
run, is replaced; anything else there (a file, a symlink) stops Billet. The
socket is created with its `mode` (Billet sets the umask while binding) and then
given its `owner` and `group`, and is left in place when the command exits.

Billet closes whatever it inherited at the socket descriptors, then creates each
socket and checks that it took the expected descriptor (it fails if stdin,
stdout or stderr is closed). Any failure to create, configure or bind stops
Billet before the command runs. With `namespaces`, the sockets belong to the
outer network namespace (`netNone` does not affect them). The stage that execs
the command checks each one again: family, type, local address or path,
device, `SO_BROADCAST`, `SO_REUSEADDR`, `IPV6_V6ONLY`, a packet socket's
ethertype, interface, filter and lock, and listening (stream and `seqpacket`
sockets) or unconnected (datagram sockets).

A packet socket is created with no protocol, so it receives nothing before its
filter is attached and locked, and is then bound to its ethertype and device.
The filter limits what the daemon receives, even if it rebinds the socket to
another device or ethertype.

Neither a filter nor `device` limits what the daemon sends. On Linux 7.2, a
holder without capabilities can:

- rebind a packet socket to another device or ethertype;
- send any frame through any interface, with a packet socket's `sendto` naming
  that interface;
- send through another interface from a UDP socket with `device`, using
  `sendmsg` with `IP_PKTINFO`;
- set options such as `PACKET_QDISC_BYPASS`, and copy the descriptors.

Billet's seccomp profile applies from `execve`, so it has to allow whatever the
daemon needs to start, often `bind`, `setsockopt` and `sendmsg`. Nor can it
single out an inherited descriptor while the daemon can copy it, with `dup` or
over a Unix socket. A daemon that must stay on its device has to lock itself
once started, with a seccomp filter that refuses:

- `bind`, `setsockopt`, `ioctl`, `sendmsg` and `sendmmsg` on the inherited
  descriptors;
- `sendto` on a packet socket unless it names no destination, which only a
  `rawpacket` socket can do, as it writes its own link-layer header;
- every way to copy a descriptor: `dup`, `dup2`, `dup3`,
  `fcntl(F_DUPFD*)`, `socketpair`, new Unix sockets, `pidfd_getfd`.

A daemon can apply these restrictions to itself after startup. For packet
sockets, take the receive filter from the daemon version you deploy.
The daemon can check the exact instructions and refuse a mismatched filter.

### Passing two listeners to one service

This minimal spec gives a local DNS service UDP on descriptor 3 and TCP on
descriptor 4. The service must support socket activation. Replace the example
UID and GID with its dedicated account. The spec drops privileges and binds
both listeners to loopback. Add filesystem and syscall rules for the daemon
you run.

```json
{
  "creds": { "uid": 1001, "gid": 1001 },
  "sockets": [
    { "name": "dns-udp", "protocol": "udp", "address": "127.0.0.1:53" },
    { "name": "dns-tcp", "protocol": "tcp", "address": "127.0.0.1:53" }
  ]
}
```

## Command line

```sh
# Validate spec and list all permitted syscalls for a target architecture
billet --check-spec /path/to/spec.json --arch aarch64
billet --check-spec /path/to/spec.json --arch x86_64

# Run a command and report a seccomp kill on standard error
billet --debug --spec /path/to/spec.json -- CMD [ARGS...]

# Standalone namespace/cgroup wrapper without a spec file
billet ns [--allow-root] [--debug] [--mount-proc] [--private-tmp] [--net-none | --net-loopback | --net-path PATH] [--keep-fd FD]... \
  [--cgroup NAME [--cgroup-root PATH] [--memory-max BYTES] [--memory-high BYTES] [--oom-group] \
    [--pids-max N] [--cpu-quota-percent PCT] [--cpu-weight N] [--cpus LIST]] \
  -- CMD [ARGS...]

# Name the calls and paths that were refused, from kernel or audit logs
dmesg | billet explain
billet explain /var/log/audit/audit.log

# Convert a systemd service unit (and its .socket) into a spec
billet import [--socket UNIT] [--bind-tcp PORTS|none] [--connect-tcp PORTS|none] \
  [--ignore SETTING]... UNIT > spec.json
```

### `--debug`

With `namespaces` or `cgroup`, Billet's PID 1 sees the command exit. With
`--debug`, when the command was killed by its seccomp filter (status 159), it
says so on standard error and points to `billet explain`. Without `--debug`
Billet adds nothing to the command's output, so production logs do not describe
the confinement. Without a PID 1 Billet has executed the command and cannot
report anything; the kernel log still has each kill.

### `--allow-root`

`billet ns` has no `creds`: the command runs with Billet's own UIDs, GIDs and
capabilities. When Billet's real, effective or saved UID is 0, `billet ns`
refuses to start without `--allow-root`, so that a root command is a stated
choice, as `allowRoot` makes it in a spec. To run the command under another account, use a spec with
`namespaces` and `creds` instead.

### `billet explain`

Reads kernel log lines (`dmesg`, `journalctl -k`) or audit records
(`/var/log/audit/audit.log`, `ausearch` output) and, for each distinct refusal,
prints what was refused and the spec change that would allow it:

```text
seccomp: node_exporter (pid 4711) killed for calling statfs on x86_64
  To allow it, add "service" to seccompPresets.sets, or "statfs" to seccompPresets.allow.
```

- Seccomp kills (`type=1326`) name the call from its number and architecture,
  and the preset set that allows it; calls Billet forbids (`ptrace`, `mount`,
  and the rest of the list under `seccomp`) are reported as such. Seccomp
  writes kills to the kernel log unless `kernel.seccomp.actions_logged` leaves
  them out.
- Landlock denials (`type=1423`, Linux 6.15+, with auditing enabled) name the
  path or port, and the grant or field that would allow it.

Lines it cannot read are skipped; if it finds no refusal, it says so and exits
`1`.

### `billet import`

Converts a systemd service unit into a spec, printed on standard output, with
notes and the command line to use on standard error. A socket unit, given with
`--socket` or found beside the service as `NAME.socket`, becomes `sockets`.
Each setting of the unit is translated, already enforced by Billet (for example
`LockPersonality=`, `RestrictSUIDSGID=`, `NoNewPrivileges=yes`), irrelevant to
confinement (`Restart=`, `StandardOutput=`), or refused. The spec always has
`namespaces` and the `service` preset, and the converted spec is checked as
`--check-spec` checks it, for every architecture, before it is printed.

| systemd | spec |
| --- | --- |
| `User=`, `Group=` | `creds.uid`, `creds.gid` (names from this host's `/etc/passwd` and `/etc/group`; a root unit gets `allowRoot`) |
| `AmbientCapabilities=` ∩ `CapabilityBoundingSet=` | `creds.caps` (a root daemon keeps its bounding set) |
| `SecureBits=` | `creds.securebits` |
| `Environment=` | `env`, with `clearEnv` and systemd's `PATH` unless set |
| `EnvironmentFile=` | `envFiles` |
| `WorkingDirectory=`, `UMask=`, `OOMScoreAdjust=`, `Limit*=` | `cwd`, `umask`, `oomScoreAdj`, `rlimits` |
| `MemoryMax=`, `MemoryHigh=`, `TasksMax=`, `CPUQuota=`, `CPUWeight=`, `AllowedCPUs=` | `cgroup`, named after the unit |
| `PrivateNetwork=yes`, `PrivateTmp=`, `ProtectProc=` | `namespaces.netLoopback`, `namespaces.privateTmp`, `namespaces.mountProc` |
| `SystemCallFilter=` | `seccompPresets` (`@system-service` and its parts are `service`, `@clock` is `clock`, names go to `allow`) |
| `RestrictAddressFamilies=` | `seccompPresets.socketFamilies` |
| `ProtectSystem=`, `ProtectHome=`, `PrivateDevices=`, `ProtectKernelTunables=`, `ProtectKernelLogs=`, `ProtectControlGroups=`, `ReadWritePaths=`, `ReadOnlyPaths=`, `InaccessiblePaths=`, `StateDirectory=` and the other `*Directory=` | `landlock.grants` |
| `SocketBindDeny=any` with `SocketBindAllow=` | `landlock.bindTcp` |

Landlock only grants, so a path that must get less than its parent (such as
`/home` under `ProtectHome=yes`) is reached by granting its siblings one by one;
the grants depend on this host's directories. Directories whose entries come
and go (`/dev`, `/proc`, `/run`, `/sys`, `/tmp`, `/var/tmp`) are never split:
one stays readable as a whole and becomes read-only if anything beneath it must
not be written, and a note says so. When the spec has `landlock` and allows TCP
sockets, `--bind-tcp` and `--connect-tcp` must give the ports, unless
`SocketBindAllow=` lists them.

Settings Billet cannot enforce stop the conversion: `PrivateUsers=`,
`DynamicUser=`, `SupplementaryGroups=`, `BindPaths=`, `IPAddressDeny=`,
`DeviceAllow=`, `RootDirectory=`, credentials, security labels, unknown settings
and any value with a `%` specifier. So do `ExecStart=` commands prefixed with
`+`, `!`, `@` or `|`, more than one `ExecStart=`, template units, `Accept=yes`
and non-IP sockets. `--ignore SETTING` leaves a setting out, with a note.

Two converted settings stop the conversion when the spec could not match the unit:

- `EnvironmentFile=` together with `Environment=`, because the
  [order of precedence](#envfiles) differs, or with a wildcard. Keep each
  variable in only one of them.
- `PrivateTmp=` where `/var/tmp` is a symlink to anywhere but `/tmp`, because
  Billet would leave its target shared.

`MemoryDenyWriteExecute=` is always on (`mdwe`), and `Exec*=` commands other
than `ExecStart=` are not run.

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | `--check-spec` succeeded, or the confined command exited `0`. |
| `1` | Spec validation or a confinement layer failed (command was not executed). |
| `2` | Invalid command-line arguments. |
| `126` | Command found but `execve` failed (e.g. permission denied). |
| `127` | Command not found (`ENOENT`). |
| `128 + N` | Under `namespaces` or `cgroup`, the command was terminated by signal `N`. |
