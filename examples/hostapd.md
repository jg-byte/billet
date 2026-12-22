# hostapd

> [!WARNING]
> **Untested.** Billet accepts this policy, but hostapd has not been run under it.
> Try it on a spare access point first.

The [policy](hostapd.json) is a starting point for
[hostapd](https://w1.fi/hostapd/) with the `nl80211` driver, sharing the host's
network:

```sh
billet --spec hostapd.json -- /usr/sbin/hostapd /etc/hostapd/hostapd.conf
```

| Setting | Effect on hostapd |
| --- | --- |
| [`namespaces`](../docs/SPEC.md#namespaces) | Separates processes, mounts, IPC and host name. The network stays the host's. |
| [`cgroup`](../docs/SPEC.md#cgroup) | Limits hostapd to 64 MiB and 16 tasks. |
| [`creds`](../docs/SPEC.md#creds) | Runs hostapd as an ordinary user with `CAP_NET_ADMIN` and `CAP_NET_RAW`. |
| [`landlock`](../docs/SPEC.md#landlock) | Allows writes only in `/run/hostapd`, and no TCP. UDP, which RADIUS normally uses, is not limited. |
| [`seccompPresets`](../docs/SPEC.md#seccomppresets) | Adds netlink and packet sockets to the `service` preset. |

`CAP_NET_ADMIN` on the host's network lets hostapd change every interface, route
and firewall rule, not only the Wi-Fi.

## Before starting

- Create a dedicated user and group, and set their IDs in `creds`.
- Make `/etc/hostapd/hostapd.conf` readable only by that user (mode `0400`),
  because it can hold the Wi-Fi password. Do not give the group access: members
  can include `hostapd_cli` users.
- Create `/run/hostapd` at boot, owned by that user and group.
- Set `ctrl_interface=/run/hostapd` in `hostapd.conf`.
- Remove `ctrl_interface_group` from `hostapd.conf`.

## Control socket group

`ctrl_interface_group` makes hostapd change the group of its control socket with
`lchown`. The `service` preset does not allow that call, so hostapd would be
killed.

The setting is not needed here. New control sockets belong to the group in
`creds.gid`, and hostapd gives that group access. Users who run `hostapd_cli` need
to be members of it. Members can control the access point.

## Settings that may need more access

- Bridges, VLANs and some drivers may use files that the policy does not grant.
- OpenSSL may read `/etc/ssl`. Add `{ "path": "/etc/ssl", "access": "ro" }` if
  hostapd reports an error opening its configuration.
- [`billet explain`](../docs/SPEC.md#billet-explain) names a blocked call or path
  from the kernel log.
