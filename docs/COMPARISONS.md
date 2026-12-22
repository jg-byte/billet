# Choosing a Linux service sandbox

Billet starts an installed executable under a declarative policy. It fits
hosts where the service manager can run a foreground command and the operator
controls the kernel, service accounts and cgroup hierarchy. The same spec
can run under s6, runit, dinit, OpenRC or another launcher. The service
manager handles restarts, logging and application readiness.

## Which tool fits?

| Workload or deployment | Start with | Why |
| --- | --- | --- |
| Native daemon with a dedicated account and per-service limits | [Billet](../README.md) | One spec covers pre-bound sockets, credentials, mounts, Landlock, seccomp and cgroup v2 limits. Static builds need no container runtime. |
| Application sandbox assembled by an unprivileged caller | [bubblewrap][bw] | The caller describes the filesystem and namespaces and can supply a [compiled seccomp filter][bw-options]. The surrounding application owns the security policy. |
| Isolated commands, custom virtual networking or a process per TCP connection | [nsjail][nj] | Includes standalone and listener modes, Kafel seccomp policies, cgroups and network interface configuration. |
| Sandbox embedded in a C program or an existing ChromeOS or Android deployment | [Minijail][mj] | Offers a [C library][mj-lib] and a [command-line launcher][mj-cli] with UID/GID mapping and seccomp support. |
| Native service already managed by systemd | [systemd service hardening][sd] | Combine execution restrictions with [socket units][sd-socket] and [resource controls][sd-resources] in the existing manager. |
| Podman containers managed by systemd | [Quadlet][quadlet] | Podman generates systemd units for containers, pods, networks and volumes. This requires a systemd manager. |

All of these configurations share the host kernel. If the threat model
requires a separate kernel, use a virtual machine. Billet has not been
audited. Review the [trust assumptions](SPEC.md#process-lifetime-and-trust-assumptions)
and [Kani scope](KANI.md) before adopting it.

## At a glance

The tables compare the interfaces documented upstream on 2026-12-16 with
this checkout of Billet. Column headings link to the controls. An em dash
means the cited interface documents no equivalent setting. An external
launcher or a different version may provide one. A listed control says
nothing about whether a deployment enables it.

### Isolation and identity

| Control | [Billet](SPEC.md) | [nsjail][nj-config] | [Minijail][mj-cli] | [bubblewrap][bw-options] | [systemd system service][sd] | [Podman Quadlet][quadlet] |
| --- | --- | --- | --- | --- | --- | --- |
| Daemon identity | `creds.uid` and `creds.gid`, or `allowRoot`, required for a root launch | [`--user`, `--group`][nj-cli] | `-u`, `-g` | `--uid`, `--gid` inside a new user namespace | `User=`, `Group=`, `DynamicUser=` | Container `User=`, `Group=` |
| User namespace | Inherit caller's | `clone_newuser` on by default | `-U`, maps via `-m`, `-M` | Required for non-root launch | `PrivateUsers=` | `UserNS=`, UID/GID maps |
| PID isolation | Built-in PID 1 reaps children | `clone_newpid` | `-p`, optional `-I` | `--unshare-pid` with reaper by default | `PrivatePIDs=` makes command PID 1 | Container PID namespace, optional `RunInit=` |
| Mount, IPC and UTS isolation | Together with PID isolation | Individual `clone_new*` settings | `-v`, `-l`, `--uts` | Private mount tree, `--unshare-ipc`, `--unshare-uts` | `PrivateMounts=`, `PrivateIPC=`, `ProtectHostname=` | Podman container namespaces |
| Network | Shared by default, empty, loopback or join by path | Private by default, [interfaces and MACVLAN][nj] | `-e` or `-e<file>` | `--unshare-net`, `--share-net` | `PrivateNetwork=`, `NetworkNamespacePath=` | `Network=` |
| Filesystem view | Existing root or private tmpfs with bind mounts | chroot, pivot root, mounts | `-C`, `-P`, bind mounts | Build a mount tree with binds and tmpfs | `RootDirectory=`, `RootImage=`, path restrictions | `Image=` or `Rootfs=`, `Mount=` |

### Policy and enforcement

| Control | [Billet](SPEC.md) | [nsjail][nj-config] | [Minijail][mj-cli] | [bubblewrap][bw-options] | [systemd system service][sd] | [Podman Quadlet][quadlet] |
| --- | --- | --- | --- | --- | --- | --- |
| Seccomp | Presets or OCI rules with argument filters | [Kafel][kafel] | Policy file or compiled BPF | Caller supplies compiled BPF | `SystemCallFilter=` and related controls | `SeccompProfile=` |
| Landlock | Paths, TCP, scope and [ABI-dependent controls](SPEC.md#landlock) | — | `--fs-path-*`, `--landlock-abi` | — | — | — |
| Capability controls | `caps`, `securebits` | `keep_caps`, `cap` | `-c` | `--cap-add`, `--cap-drop` | `CapabilityBoundingSet=`, `AmbientCapabilities=`, `SecureBits=` | `AddCapability=`, `DropCapability=` |
| Prevent privilege gain on exec | `noNewPrivs` defaults on within `creds` | On unless disabled | `-n` | [Set at startup][bw-code] | `NoNewPrivileges=` | `NoNewPrivileges=` |
| Deny writable executable mappings | `mdwe` on by default in specs | [`memory_deny_write_execute`][nj-contain] opt-in | — | — | `MemoryDenyWriteExecute=` | — |
| Offline checks | `--check-spec --arch` validates JSON and compiles seccomp | [Kafel][kafel] policy compilation | Precompiled filters accepted | Precompiled filters accepted | [`systemd-analyze verify`][sd-analyze] | Generator `--dryrun`, then verify generated units |

### Resources and service integration

| Control | [Billet](SPEC.md) | [nsjail][nj-config] | [Minijail][mj-cli] | [bubblewrap][bw-options] | [systemd system service][sd-resources] | [Podman Quadlet][quadlet] |
| --- | --- | --- | --- | --- | --- | --- |
| Service resource limits | cgroup v2 memory, tasks and CPU | cgroup v1 or v2 memory, tasks and CPU | [Join via an existing tasks file][mj-lib] | External manager | Unit and slice controllers | `Memory=`, `PidsLimit=` and systemd unit controls |
| CPU placement | [`cpuset.cpus` with effective-set check](SPEC.md#cpu-pinning) | [`max_cpus` sets affinity][nj-cpu] | — | — | `AllowedCPUs=` | [Podman `--cpuset-cpus`][podman-run] via `PodmanArgs=` |
| Per-process limits | [`rlimits`](SPEC.md#rlimits) | `rlimit_*` | `-R` | External launcher | [`Limit*`][sd] | `Ulimit=` |
| Descriptor handoff | `keepFds` and declared sockets | `pass_fd`, [close-on-exec sweep][nj-contain] | `--preserve-fd` | Caller manages inheritance | [Socket units][sd-socket] | Container runtime and systemd integration |
| Network service model | Pass bound sockets on each launch | [Process per TCP connection or standalone][nj] | Caller provides sockets | Caller provides sockets | [Socket units][sd-socket] can outlive services | `PublishPort=` exposes container ports |

These controls have different scopes. A cgroup namespace changes the
process's view of a hierarchy. It does not create a resource budget.
Publishing a port does not hand a listening descriptor to a daemon.
Quadlet generates units for Podman, so distinguish settings for the
generated service from those applied inside the container.

## User namespaces

A [user namespace][userns] defines how user and group IDs map to those
outside it and where capabilities have effect. A PID namespace changes
process visibility and numbering. Creating one does not change who the
process runs as.

Two host configurations are often described as “user namespaces disabled”.

| Host configuration | Effect on Billet |
| --- | --- |
| Kernel built with `CONFIG_USER_NS=n` | Linux cannot create a new user namespace. Billet never requests `CLONE_NEWUSER`. The other namespace types still need kernel support. |
| Kernel supports user namespaces but policy restricts their creation | Billet needs no exemption from a restriction specific to user namespaces. A broader ban on `unshare` or missing `CAP_SYS_ADMIN` can still prevent setup. |

Linux also has [separate limits for each namespace type][ns-limits].
Disabling user namespaces is a host policy decision. Billet neither changes
those settings nor requires you to disable them. The [roadmap](#roadmap)
tracks testing on a kernel built without user namespaces.

### What Billet does at launch

1. With `namespaces`, `cgroup` or `billet ns`, the [launcher](../src/namespaces.rs)
   uses [`unshare`][unshare] with `CLONE_NEWPID`. Its next child becomes PID 1
   in the new PID namespace. This requires `CAP_SYS_ADMIN` in the caller's
   current user namespace.
2. PID 1 [creates IPC, mount and UTS namespaces](../src/sys.rs) and makes
   mount propagation private. Networking stays shared by default.
   [Network options](SPEC.md#namespaces) create an empty namespace, bring up
   its loopback interface or join an existing network namespace.
3. In spec mode, the daemon process applies the requested [credentials](SPEC.md#creds)
   and other restrictions before exec. Neither the outer process nor PID 1
   takes on the daemon's credentials. Both remain part of the trusted launcher.
   If required namespace setup fails, the daemon never starts.

Before step 1, a launch holding UID 0 must choose the daemon's identity: a
spec sets both `creds.uid` and `creds.gid` or `allowRoot`, and `billet ns`
takes `--allow-root`.

### Which processes retain privileges?

For a root launch with `namespaces` or `cgroup`, three processes matter.
The [execution pipeline](../src/lib.rs) applies [`creds`](../src/creds.rs)
only to the process that will execute the daemon.

| Process | Work after startup | Credentials after startup |
| --- | --- | --- |
| Outer Billet process | Forward signals, wait for PID 1 and attempt cgroup cleanup | Keeps the launcher's credentials |
| Namespace PID 1 | Forward signals to the daemon, reap orphans and report exit status | Keeps the launcher's UIDs and GIDs. [Once the daemon has started](../src/creds.rs), keeps only `CAP_KILL` and no supplementary groups. |
| Daemon, initially PID 2 | Run the service | Uses the requested IDs and capabilities. A root launch must set both IDs or `allowRoot`. |

Linux requires authority to create namespaces. It does not require a
daemon to keep UID 0 once setup finishes. Billet leaves service account
selection to the operator because only the deployment knows which account
owns the service's files and sockets. Using one shared fallback UID would
also give unrelated daemons the same owner identity.

Billet therefore refuses a root launch that leaves the daemon's identity
unset. A spec that sets neither both `creds.uid` and `creds.gid` nor
`allowRoot` stops before any setup, and so does `billet ns` without
`--allow-root`. Keeping the daemon root is still possible, but only as a
stated choice. `allowRoot` needs no credential change, so a root caller
without `CAP_SETPCAP`, as in many containers, can still use it.
[`no_new_privs`][nnp] limits gains on exec and does not revoke existing
privileges.

The two long-lived helpers are part of the trusted code. Namespace PID 1
only relays signals and reaps once the daemon has started, so it then drops
every capability except `CAP_KILL`, which [signalling across UIDs][kill]
requires. It keeps its UIDs and GIDs on purpose. PID 1 uses
[`PR_SET_PDEATHSIG`][pdeath] so Linux kills it if the outer process dies.
Changing its effective or filesystem UID or GID would clear that setting,
and so would adding a permitted capability. Removing capabilities does not,
which preserves [the forced-stop guarantee](../tests/ns.rs). The outer
process still keeps the launcher's credentials. It relays signals and
removes the cgroup, and reducing its privileges is on the
[roadmap](#roadmap).

For deployment, assign each service a dedicated nonzero UID and GID,
start with an empty capability list and review any exceptions. Check
`Uid`, `Gid`, `Groups`, `CapEff`, `CapBnd`, `CapAmb` and `NoNewPrivs`
in [`/proc/<pid>/status`][proc-status] for each process on the target.
An offline policy check cannot tell you the caller's actual privileges.

### What the daemon can do later

The launcher's choice of namespaces does not itself prevent the daemon from
creating more. The [`service` seccomp preset](SPEC.md#seccomppresets) allows
threads and workers, rejects namespace flags on `clone`, returns `ENOSYS`
for `clone3` and denies `unshare` and `setns`. Review `clone` and `clone3`
explicitly in custom profiles. `billet ns` installs no seccomp policy.

### How other launchers compare

- [Bubblewrap][bw-options] requires a user namespace for its unprivileged
  mode. A suitably privileged root caller can run without creating one.
- [nsjail][nj-config] enables `clone_newuser` by default. Its
  [`--disable_clone_newuser` option][nj-cli] requires effective UID 0.
- [Minijail][mj-cli] separates PID isolation (`-p`), user namespace
  creation (`-U`) and account selection (`-u`, `-g`).
- [Systemd][sd] defaults system services to root. `User=` or
  `DynamicUser=` selects a service identity independently of `PrivateUsers=`.

Consequently, a kernel without user namespaces leaves several privileged
launchers to choose from. Compare the policy and operating model you need.

## Comparing Billet and nsjail for a native daemon

Use nsjail's standalone mode for a long-running daemon. Its TCP listener
mode starts a process per connection, which changes the service model.
Compare the same daemon, account, mount visibility, resource limits and
allowed network operations. Check the effective CPU set, task budget and
cleanup after a forced stop on the same kernel.

The [node_exporter spec](../examples/node-exporter.json) asks
Billet to open one TCP listener before confinement. The daemon accepts
requests on that descriptor while Landlock denies new TCP binds and connects.
The [s6 example](../examples/README.md#under-s6) shows one way to provide the
cgroup parent and run the service. Test the actual daemon on the target
kernel. Offline validation cannot establish that the service works or that
the host has the necessary controllers, privileges and Landlock ABI.

## Different services need different policies

Use a separate spec, account and cgroup name for each daemon. Keep the
specs and their inputs under administrative control. Test normal operation,
reload, shutdown and denial of access outside the service's role.

- **[hostapd][hostapd]** with the `nl80211` driver needs to communicate
  with the wireless interface. Choose a network namespace that contains
  the intended interface. An empty or loopback-only namespace cannot
  provide it. Review the actual driver, socket families, control socket
  directory and network capabilities. Granting [`CAP_NET_ADMIN`][capabilities] on a shared
  network namespace gives the daemon authority beyond a single radio.
- **[Hickory DNS][hickory]** needs the configured listeners and access to
  configuration, zone files and any keys. A [forwarder or recursor][dns-store]
  also needs outbound queries. Test UDP and TCP, including replies, and
  check the particular binary's support for inherited listeners before
  using `sockets`. Billet binds those sockets in the launcher's network
  namespace before switching namespaces.

These are deployment considerations. The [hostapd example](../examples/hostapd.json)
is untested, and there is no Hickory DNS example yet.

## Roadmap

These items have no scheduled release.

- Reduce the outer launcher's privileges after startup.
- Test on a kernel built with `CONFIG_USER_NS=n` and exercise socket handoff,
  shutdown and restarts under s6.
- Test hostapd and Hickory DNS policies and publish a reproducible
  comparison with nsjail.
- Arrange an independent security review.

[bw]: https://github.com/containers/bubblewrap
[bw-options]: https://github.com/containers/bubblewrap/blob/main/bwrap.xml
[bw-code]: https://github.com/containers/bubblewrap/blob/main/bubblewrap.c
[nj]: https://github.com/google/nsjail#features
[nj-config]: https://github.com/google/nsjail/blob/master/config.proto
[nj-cli]: https://github.com/google/nsjail/blob/master/cmdline.cc
[nj-cpu]: https://github.com/google/nsjail/blob/master/cpu.cc
[nj-contain]: https://github.com/google/nsjail/blob/master/contain.cc
[kafel]: https://github.com/google/kafel
[mj]: https://github.com/google/minijail
[mj-cli]: https://github.com/google/minijail/blob/main/minijail0_cli.c
[mj-lib]: https://github.com/google/minijail/blob/main/libminijail.h
[sd]: https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html
[sd-analyze]: https://www.freedesktop.org/software/systemd/man/latest/systemd-analyze.html
[sd-socket]: https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html
[sd-resources]: https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html
[quadlet]: https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html
[podman-run]: https://docs.podman.io/en/latest/markdown/podman-run.1.html
[kill]: https://man7.org/linux/man-pages/man2/kill.2.html
[pdeath]: https://man7.org/linux/man-pages/man2/PR_SET_PDEATHSIG.2const.html
[nnp]: https://www.kernel.org/doc/html/latest/userspace-api/no_new_privs.html
[proc-status]: https://man7.org/linux/man-pages/man5/proc_pid_status.5.html
[userns]: https://man7.org/linux/man-pages/man7/user_namespaces.7.html
[ns-limits]: https://docs.kernel.org/admin-guide/sysctl/user.html
[unshare]: https://man7.org/linux/man-pages/man2/unshare.2.html
[hostapd]: https://wireless.docs.kernel.org/en/latest/en/users/documentation/hostapd.html
[capabilities]: https://man7.org/linux/man-pages/man7/capabilities.7.html
[hickory]: https://github.com/hickory-dns/hickory-dns/blob/main/bin/src/hickory-dns.rs
[dns-store]: https://docs.rs/hickory-server/latest/hickory_server/store/index.html
