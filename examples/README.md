# Run node_exporter under Billet

See also the [hostapd policy](hostapd.json), an untested starting point with
setup notes in its `comment` field.

The [example policy](node-exporter.json) runs
[Prometheus node_exporter](https://github.com/prometheus/node_exporter)
with a listener on `127.0.0.1:9100`. It assumes the Debian or Ubuntu
`prometheus-node-exporter` package layout and a scraper on the same host.

From the repository root, [build Billet](../README.md#build) and
check the policy. The check works even if the exporter isn't installed.

```sh
target/release/billet --check-spec examples/node-exporter.json
```

## `node-exporter.json`

| Setting | Effect on the exporter |
| --- | --- |
| [`sockets`](../docs/SPEC.md#sockets) | Billet opens the listener. The exporter's `--web.systemd-socket` flag tells it to accept that socket, including under s6. |
| [`namespaces`](../docs/SPEC.md#namespaces) | A private `/proc` hides host processes. CPU, memory, disk and network statistics remain visible. |
| [`cgroup`](../docs/SPEC.md#cgroup) | Limits the service to 128 MiB, 64 tasks and half a CPU. |
| [`creds`](../docs/SPEC.md#creds) | Drops all capabilities and sets `no_new_privs`. Replace the example UID and GID of 65534 with a dedicated service account's IDs. |
| [`landlock`](../docs/SPEC.md#landlock) | Allows execution from `/usr` and reads from `/usr`, `/proc`, `/sys` and the textfile directory. Blocks new TCP binds and outbound TCP connections. |
| [`seccompPresets`](../docs/SPEC.md#seccomppresets) | Extends the `service` preset with netlink sockets and `adjtimex`. The exporter can read clock data but lacks `CAP_SYS_TIME` to change the clock. |
| `clearEnv` and `rlimits` | The exporter starts with a clean environment and a limit of 1,024 open file descriptors. |

**Check the paths on your host.** Each Landlock grant must exist, including
`/var/lib/prometheus/node-exporter`. Use the actual textfile directory
on your host or remove that grant if you don't use the collector.

The example omits `/run/udev/data` so it also works on hosts without udev.
Without access to that directory the exporter logs a warning and disk
metrics lose their udev labels. If the directory exists and you need those
labels, add `{ "path": "/run/udev/data", "access": "ro" }` to `grants`.

### Under s6

Use one [s6 service directory](https://skarnet.org/software/s6/servicedir.html)
per daemon. s6 starts and restarts the foreground command. Billet applies
the spec, and Linux enforces the limits for the daemon and its descendants.

**At boot**, mount cgroup v2 and reserve an empty parent for Billet.
On a dedicated s6 host where you own the cgroup hierarchy, this can be a
boot script or an s6-rc oneshot that runs before the service.

```sh
#!/bin/sh
set -eu
cd /sys/fs/cgroup
printf '%s\n' '+cpu +memory +pids' > cgroup.subtree_control
mkdir -p billet
cat billet/cgroup.controllers
```

Check that the last line reports `cpu`, `memory` and `pids`. Keep s6 and its
loggers outside `/sys/fs/cgroup/billet`. The [kernel's cgroup v2 rules](https://docs.kernel.org/admin-guide/cgroup-v2.html#no-internal-process-constraint)
require an empty non-root parent for domain controllers. Under a delegated
hierarchy, have the host manager enable the controllers and provide that
parent instead.

**At deployment**, install `target/release/billet` as
`/usr/local/bin/billet`. Copy [node-exporter.json](node-exporter.json) to
`/etc/billet/node-exporter.json` and use the following `cgroup` value.
Keep the file and its parent directory root-owned and writable only by
the administrator. Set the dedicated UID and GID in `creds`. For remote
scraping, bind the socket to a management address and restrict access to
the scraper in the host firewall.

```json
{
  "root": "/sys/fs/cgroup/billet",
  "name": "node-exporter",
  "memoryMax": 134217728,
  "pidsMax": 64,
  "cpuQuotaPercent": 50
}
```

Run `/usr/local/bin/billet --check-spec /etc/billet/node-exporter.json`
before enabling the service. Make the service's `run` file executable.

```sh
#!/bin/sh
exec 2>&1
exec /usr/local/bin/billet --spec /etc/billet/node-exporter.json -- \
  /usr/bin/prometheus-node-exporter --web.systemd-socket --no-collector.systemd
```

Run this script with the privileges needed for namespace and cgroup setup.
Billet drops privileges according to `creds`. The `--no-collector.systemd`
flag disables the collector that queries systemd over D-Bus.

Use an s6 `log` service for output. A `timeout-kill` file containing
`15000` gives this service 15 seconds to stop on a down request. If you
need [readiness notification](https://skarnet.org/software/s6/notifywhenup.html),
check the metrics endpoint, for example with `s6-notifyoncheck`. Billet's
internal startup handshake only confirms that signal forwarding can begin.

**Verify on the target** while the daemon runs. These commands show the
service's tasks and the limits the kernel actually applied.

```sh
cd /sys/fs/cgroup/billet/node-exporter
cat cgroup.procs
cat memory.max pids.max cpu.max
```

Expect `134217728`, `64`, and `50000 100000` for those three limits.
The task budget includes namespace PID 1. Check a normal stop with
`s6-svc -d`, confirm the service cgroup disappears, then start it with
`s6-svc -u`. Both commands take the service directory as their argument.

### If it stops

An exit status of `159` can indicate a seccomp denial. Add `--debug`
before `--spec` to have Billet report a seccomp kill on standard error.
If you have permission to read the kernel log, use Billet to identify
the denied call.

```sh
dmesg | /usr/local/bin/billet explain
```
