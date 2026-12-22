// SPDX-License-Identifier: Apache-2.0

//! Sockets bound before confinement and passed to the daemon as descriptors
//! 3, 4, ... under the `LISTEN_FDS` convention (systemd's `sd_listen_fds`).
//!
//! The launcher creates IP and packet sockets under the daemon's UID,
//! then binds them with its own privileges in the supervisor's network
//! namespace, before any other layer. With `namespaces`, they pass unchanged
//! through PID 1 to the process that execs the daemon, which checks them again
//! against the spec and sets `LISTEN_PID` to its own PID (the daemon's, after
//! exec). The daemon then needs no capability to bind them, and its seccomp
//! profile can deny `socket` and `bind`. For a Unix socket, it needs no write
//! access to the socket's directory either.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::ops::Range;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, IntoRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;

use rustix::fs::{AtFlags, CWD, FileType, Mode, chownat, statat, unlinkat};
use rustix::io::Errno;
use rustix::net::{
    AddressFamily, SocketAddrUnix, SocketFlags, SocketType, getpeername, getsockname, socket_with,
    sockopt,
};
use rustix::process::{Gid, Uid, geteuid, umask};
use serde::Deserialize;

use crate::error::{Error, Result};
use crate::sys;

/// The first passed descriptor (`SD_LISTEN_FDS_START`).
pub const LISTEN_FDS_START: i32 = 3;

/// At most this many sockets per spec.
pub const MAX_SOCKETS: usize = 64;

/// The longest `LISTEN_FDNAMES` entry (systemd's limit).
pub const MAX_NAME_LEN: usize = 255;

/// The longest network device name (`IFNAMSIZ` less its NUL).
pub const MAX_DEVICE_LEN: usize = 15;

/// Variables billet sets for the daemon when the spec declares sockets.
pub const LISTEN_VARS: [&str; 3] = ["LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"];

/// The longest Unix socket path (`sun_path` less its NUL).
pub const MAX_UNIX_PATH: usize = 107;

/// A Unix socket's mode unless the spec gives one, as systemd's `SocketMode=`.
pub const DEFAULT_UNIX_MODE: u32 = 0o666;

/// The longest classic BPF program the kernel accepts (`BPF_MAXINSNS`).
pub const MAX_FILTER_LEN: usize = 4096;

/// One classic BPF instruction, `[code, jt, jf, k]`, in the order `tcpdump -dd`
/// prints them.
pub type FilterInsn = [u32; 4];

/// Transport of a passed socket.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    /// A bound UDP socket.
    Udp,
    /// A bound TCP socket, already listening.
    Tcp,
    /// A bound Unix stream socket, already listening.
    Unix,
    /// A bound Unix datagram socket.
    Unixgram,
    /// A bound Unix message socket (`SOCK_SEQPACKET`), already listening.
    Seqpacket,
    /// An `AF_PACKET` `SOCK_DGRAM` socket (link-layer header removed), bound
    /// to a device and an ethertype.
    Packet,
    /// An `AF_PACKET` `SOCK_RAW` socket (whole frames), bound to a device and
    /// an ethertype.
    Rawpacket,
}

impl Protocol {
    const fn socket_type(self) -> SocketType {
        match self {
            Self::Udp | Self::Unixgram | Self::Packet => SocketType::DGRAM,
            Self::Tcp | Self::Unix => SocketType::STREAM,
            Self::Seqpacket => SocketType::SEQPACKET,
            Self::Rawpacket => SocketType::RAW,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
            Self::Unix => "unix",
            Self::Unixgram => "unixgram",
            Self::Seqpacket => "seqpacket",
            Self::Packet => "packet",
            Self::Rawpacket => "rawpacket",
        }
    }

    /// Whether the socket is a Unix socket, bound to a path.
    #[must_use]
    pub const fn is_unix(self) -> bool {
        matches!(self, Self::Unix | Self::Unixgram | Self::Seqpacket)
    }

    /// Whether the socket is an `AF_PACKET` socket, bound to an ethertype.
    #[must_use]
    pub const fn is_packet(self) -> bool {
        matches!(self, Self::Packet | Self::Rawpacket)
    }

    /// Whether the socket listens for connections.
    const fn listens(self) -> bool {
        matches!(self, Self::Tcp | Self::Unix | Self::Seqpacket)
    }
}

/// Where a socket is bound: an IP address and port, such as `0.0.0.0:67` or
/// `[::]:53`, or the absolute path of a Unix socket, as systemd's `Listen*=`;
/// or, for a packet socket, the ethertype it receives, such as `ipv4`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub enum Address {
    /// An IP address and port.
    Ip(SocketAddr),
    /// The absolute path of a Unix socket.
    Unix(PathBuf),
    /// An ethertype, nonzero: `ipv4`, `arp`, `ipv6`, or `0x` and four hex digits.
    Ethertype(u16),
}

/// The ethertypes [`Address`] knows by name.
const ETHERTYPES: [(&str, u16); 3] = [("ipv4", 0x0800), ("arp", 0x0806), ("ipv6", 0x86dd)];

impl Address {
    /// The IP port; `None` for a Unix socket.
    #[must_use]
    pub const fn port(&self) -> Option<u16> {
        match self {
            Self::Ip(address) => Some(address.port()),
            Self::Unix(_) | Self::Ethertype(_) => None,
        }
    }
}

impl FromStr for Address {
    type Err = String;

    fn from_str(text: &str) -> std::result::Result<Self, String> {
        if text.starts_with('/') {
            return Ok(Self::Unix(PathBuf::from(text)));
        }
        if let Some((_, ethertype)) = ETHERTYPES.iter().find(|(name, _)| *name == text) {
            return Ok(Self::Ethertype(*ethertype));
        }
        if let Some(hex) = text.strip_prefix("0x") {
            return match u16::from_str_radix(hex, 16) {
                Ok(ethertype) if ethertype != 0 && hex.len() == 4 => Ok(Self::Ethertype(ethertype)),
                _ => Err(format!(
                    "expected an ethertype of 0x and four hex digits, not {text:?}"
                )),
            };
        }
        text.parse().map(Self::Ip).map_err(|_| {
            format!(
                "expected ADDRESS:PORT, [ADDRESS]:PORT, an absolute path or an ethertype (ipv4, arp, ipv6 or 0xNNNN), not {text:?}"
            )
        })
    }
}

impl TryFrom<String> for Address {
    type Error = String;

    fn try_from(text: String) -> std::result::Result<Self, String> {
        text.parse()
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(address) => address.fmt(f),
            Self::Unix(path) => path.display().fmt(f),
            Self::Ethertype(ethertype) => match ETHERTYPES.iter().find(|(_, t)| t == ethertype) {
                Some((name, _)) => f.write_str(name),
                None => write!(f, "{ethertype:#06x}"),
            },
        }
    }
}

/// One socket, as declared in the spec and passed to the daemon.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Socket {
    /// Its `LISTEN_FDNAMES` entry. Several sockets may share one.
    pub name: String,
    /// Kind of socket.
    pub protocol: Protocol,
    /// Local address, such as `0.0.0.0:67` or `[::]:53` (port 0 is refused),
    /// a Unix socket's path, or a packet socket's ethertype.
    pub address: Address,
    /// Network device to bind to: `SO_BINDTODEVICE` for an IP socket, and
    /// required for a packet socket, which is bound to its index.
    #[serde(default)]
    pub device: Option<String>,
    /// `SO_BROADCAST` (UDP only).
    #[serde(default)]
    pub broadcast: bool,
    /// `SO_REUSEADDR` (IP only).
    #[serde(default)]
    pub reuse_addr: bool,
    /// `IPV6_V6ONLY` (IPv6 only): accept IPv6 alone, not IPv4 as well. Always
    /// set, so the host's `net.ipv6.bindv6only` does not decide it.
    #[serde(default)]
    pub v6_only: bool,
    /// A Unix socket's owner (UID); billet's own by default.
    #[serde(default)]
    pub owner: Option<u32>,
    /// A Unix socket's group (GID); billet's own by default.
    #[serde(default)]
    pub group: Option<u32>,
    /// A Unix socket's permissions, `0o666` by default (JSON uses decimal).
    #[serde(default)]
    pub mode: Option<u32>,
    /// A packet socket's classic BPF receive filter, attached before the
    /// socket receives anything and locked (`SO_LOCK_FILTER`), so that the
    /// daemon can neither remove nor replace it.
    #[serde(default)]
    pub filter: Option<Vec<FilterInsn>>,
}

/// Why a `sockets` declaration is refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SocketError {
    /// More sockets are declared than can be passed.
    #[error("at most {MAX_SOCKETS} sockets, not {0}")]
    TooMany(usize),
    /// The name is empty, too long or has characters that are not allowed.
    #[error(
        "invalid socket name {0:?} (1 to {MAX_NAME_LEN} printable ASCII characters, no spaces or colons)"
    )]
    InvalidName(String),
    /// The named socket has an invalid device name.
    #[error("socket {0:?}: invalid device name {1:?}")]
    InvalidDevice(String, String),
    /// The named socket's address does not suit its protocol. Holds the
    /// protocol and the kind of address it needs.
    #[error("socket {0:?}: protocol {1} needs {2}")]
    AddressKind(String, &'static str, &'static str),
    /// The named socket sets a field its protocol does not have. Holds the
    /// field and the protocols that have it.
    #[error("socket {0:?}: {1} applies only to {2}")]
    NotApplicable(String, &'static str, &'static str),
    /// The named socket has an unusable Unix socket path.
    #[error(
        "socket {0:?}: a Unix socket path must be absolute and normal, without NUL, and at most {MAX_UNIX_PATH} bytes: {1:?}"
    )]
    InvalidPath(String, PathBuf),
    /// The named socket has permission bits outside `0o777`.
    #[error("socket {0:?}: mode {1:#o} is above 0o777")]
    InvalidMode(String, u32),
    /// The named socket has port 0.
    #[error("socket {0:?}: port 0 is not allowed")]
    PortZero(String),
    /// The named socket sets `broadcast` but is not UDP.
    #[error("socket {0:?}: broadcast applies only to udp")]
    BroadcastNeedsUdp(String),
    /// The named packet socket has no device.
    #[error("socket {0:?}: a packet socket needs a device")]
    DeviceRequired(String),
    /// The named socket has an invalid packet filter, for the reason given.
    #[error("socket {0:?}: invalid filter: {1}")]
    InvalidFilter(String, String),
    /// Two sockets, given by name, have the same address.
    #[error("socket {1:?} duplicates socket {0:?}")]
    DuplicateEndpoint(String, String),
    /// A descriptor in `keepFds` is also one that a socket is passed at.
    #[error("keepFds entry {0} collides with the descriptors passed for sockets")]
    KeepFdOverlap(i32),
    /// `env` sets a variable that Billet sets for sockets.
    #[error("env cannot set {0}: billet sets it for sockets")]
    EnvConflict(&'static str),
}

/// Whether `name` is a valid `LISTEN_FDNAMES` entry: 1 to [`MAX_NAME_LEN`]
/// printable ASCII bytes, without spaces or `:` (the separator).
#[must_use]
pub fn valid_name(name: &[u8]) -> bool {
    (1..=MAX_NAME_LEN).contains(&name.len())
        && name.iter().all(|&b| b.is_ascii_graphic() && b != b':')
}

/// Whether the kernel accepts `name` as a network device name (`dev_valid_name`):
/// 1 to 15 bytes, not `.` or `..`, and without `/`, `:`, NUL or whitespace.
#[must_use]
pub fn valid_device(name: &[u8]) -> bool {
    // The kernel's isspace() also covers vertical tab, unlike is_ascii_whitespace().
    let forbidden = |b: u8| matches!(b, 0 | b'/' | b':' | 0x0b) || b.is_ascii_whitespace();
    (1..=MAX_DEVICE_LEN).contains(&name.len())
        && name != b"."
        && name != b".."
        && !name.iter().copied().any(forbidden)
}

/// The descriptors `count` sockets occupy: 3, 4, ...
#[must_use]
pub fn listen_fds(count: usize) -> Range<i32> {
    let end = i32::try_from(count)
        .ok()
        .and_then(|n| LISTEN_FDS_START.checked_add(n))
        .unwrap_or(i32::MAX);
    LISTEN_FDS_START..end
}

/// Check that `count` sockets fit and that none of `keep_fds` lies where they go.
///
/// # Errors
///
/// [`SocketError::TooMany`] or [`SocketError::KeepFdOverlap`].
pub fn check_layout(count: usize, keep_fds: &[i32]) -> Result<(), SocketError> {
    if count > MAX_SOCKETS {
        return Err(SocketError::TooMany(count));
    }
    let fds = listen_fds(count);
    match keep_fds.iter().find(|fd| fds.contains(fd)) {
        Some(&fd) => Err(SocketError::KeepFdOverlap(fd)),
        None => Ok(()),
    }
}

/// Validate a spec's `sockets` against its `keepFds` and `env`.
///
/// # Errors
///
/// The first [`SocketError`] found.
pub fn validate(
    sockets: &[Socket],
    keep_fds: &[i32],
    env: &BTreeMap<String, String>,
) -> Result<(), SocketError> {
    check_layout(sockets.len(), keep_fds)?;
    for (i, socket) in sockets.iter().enumerate() {
        let earlier = &sockets[..i];
        validate_one(socket)?;
        if let Some(first) = earlier.iter().find(|other| same_endpoint(other, socket)) {
            return Err(SocketError::DuplicateEndpoint(
                first.name.clone(),
                socket.name.clone(),
            ));
        }
    }
    if !sockets.is_empty()
        && let Some(var) = LISTEN_VARS.into_iter().find(|var| env.contains_key(*var))
    {
        return Err(SocketError::EnvConflict(var));
    }
    Ok(())
}

/// Whether two sockets would claim the same endpoint. Unix sockets of either
/// kind cannot share a path.
fn same_endpoint(a: &Socket, b: &Socket) -> bool {
    match (&a.address, &b.address) {
        (Address::Unix(a), Address::Unix(b)) => a == b,
        (Address::Ip(x), Address::Ip(y)) => {
            a.protocol == b.protocol && x == y && a.device == b.device
        }
        // Packet sockets each get a copy of what they match.
        _ => false,
    }
}

fn validate_one(socket: &Socket) -> Result<(), SocketError> {
    let name = || socket.name.clone();
    let not_applicable =
        |field: &'static str, kind: &'static str| SocketError::NotApplicable(name(), field, kind);
    if !valid_name(socket.name.as_bytes()) {
        return Err(SocketError::InvalidName(name()));
    }
    let wanted = if socket.protocol.is_unix() {
        "an absolute path"
    } else if socket.protocol.is_packet() {
        "an ethertype"
    } else {
        "an IP address and port"
    };
    let fits = match &socket.address {
        Address::Ip(_) => wanted == "an IP address and port",
        Address::Unix(_) => socket.protocol.is_unix(),
        Address::Ethertype(_) => socket.protocol.is_packet(),
    };
    if !fits {
        return Err(SocketError::AddressKind(
            name(),
            socket.protocol.name(),
            wanted,
        ));
    }
    if socket.filter.is_some() && !socket.protocol.is_packet() {
        return Err(not_applicable("filter", "packet sockets"));
    }
    match &socket.address {
        Address::Ethertype(_) => {
            if socket.device.is_none() {
                return Err(SocketError::DeviceRequired(name()));
            }
            for (field, set) in [
                ("reuseAddr", socket.reuse_addr),
                ("v6Only", socket.v6_only),
                ("owner", socket.owner.is_some()),
                ("group", socket.group.is_some()),
                ("mode", socket.mode.is_some()),
            ] {
                if set {
                    return Err(not_applicable(field, "IP or Unix sockets"));
                }
            }
            if let Some(filter) = &socket.filter {
                check_filter(filter).map_err(|why| SocketError::InvalidFilter(name(), why))?;
            }
        }
        Address::Unix(path) => {
            if !valid_unix_path(path) {
                return Err(SocketError::InvalidPath(name(), path.clone()));
            }
            if socket.device.is_some() {
                return Err(not_applicable("device", "IP and packet sockets"));
            }
            if socket.reuse_addr {
                return Err(not_applicable("reuseAddr", "IP sockets"));
            }
        }
        Address::Ip(address) => {
            if address.port() == 0 {
                return Err(SocketError::PortZero(name()));
            }
            if socket.v6_only && !address.is_ipv6() {
                return Err(not_applicable("v6Only", "IPv6 sockets"));
            }
            for (field, set) in [
                ("owner", socket.owner.is_some()),
                ("group", socket.group.is_some()),
                ("mode", socket.mode.is_some()),
            ] {
                if set {
                    return Err(not_applicable(field, "Unix sockets"));
                }
            }
        }
    }
    if let Some(device) = &socket.device
        && !valid_device(device.as_bytes())
    {
        return Err(SocketError::InvalidDevice(name(), device.clone()));
    }
    if socket.broadcast && socket.protocol != Protocol::Udp {
        return Err(SocketError::BroadcastNeedsUdp(name()));
    }
    if let Some(mode) = socket.mode.filter(|&mode| mode > 0o777) {
        return Err(SocketError::InvalidMode(name(), mode));
    }
    Ok(())
}

/// Check that `filter` is a classic BPF program the kernel could take: 1 to
/// [`MAX_FILTER_LEN`] instructions, each field in range. The kernel checks the
/// rest when billet attaches it.
fn check_filter(filter: &[FilterInsn]) -> Result<(), String> {
    if filter.is_empty() || filter.len() > MAX_FILTER_LEN {
        return Err(format!(
            "1 to {MAX_FILTER_LEN} instructions, not {}",
            filter.len()
        ));
    }
    match filter.iter().position(|&[code, jt, jf, _]| {
        code > u32::from(u16::MAX) || jt > u32::from(u8::MAX) || jf > u32::from(u8::MAX)
    }) {
        Some(i) => Err(format!(
            "instruction {i}: code must fit 16 bits, and jt and jf 8 bits"
        )),
        None => Ok(()),
    }
}

/// Whether `path` can name a Unix socket: absolute, without `.` or `..`
/// components or NUL, and short enough for `sun_path`.
#[must_use]
pub fn valid_unix_path(path: &Path) -> bool {
    let bytes = path.as_os_str().as_bytes();
    path.is_absolute()
        && bytes.len() <= MAX_UNIX_PATH
        && !bytes.contains(&0)
        && !bytes.ends_with(b"/")
        && path
            .components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}

/// `LISTEN_PID`, `LISTEN_FDS` and `LISTEN_FDNAMES` for `sockets` passed to `pid`.
#[must_use]
pub fn listen_env(sockets: &[Socket], pid: u32) -> [(&'static str, String); 3] {
    let names: Vec<&str> = sockets.iter().map(|socket| socket.name.as_str()).collect();
    [
        ("LISTEN_PID", pid.to_string()),
        ("LISTEN_FDS", sockets.len().to_string()),
        ("LISTEN_FDNAMES", names.join(":")),
    ]
}

/// Bind `sockets` in order at descriptors 3, 4, ... (close-on-exec; the
/// descriptor stage keeps them). Inherited descriptors there are closed first.
///
/// Call before this process opens any descriptor of its own: each new socket
/// takes the lowest free descriptor, and lands where it must only if everything
/// below it is in use.
///
/// # Errors
///
/// [`Error::Sockets`] if a socket cannot be created, configured or bound, or
/// does not land on its descriptor.
pub fn open(sockets: &[Socket]) -> Result<()> {
    open_for(sockets, None)
}

pub(crate) fn open_for(sockets: &[Socket], uid: Option<u32>) -> Result<()> {
    let fds = listen_fds(sockets.len());
    if fds.is_empty() {
        return Ok(());
    }
    sys::close_inherited(fds.clone()).map_err(|e| {
        Error::Sockets(format!(
            "freeing descriptors {} to {}: {e}",
            fds.start,
            fds.end - 1
        ))
    })?;
    let owner = uid.map(Uid::from_raw);
    for (socket, expected) in sockets.iter().zip(fds) {
        let fd = bind_as(socket, owner).map_err(|reason| {
            Error::Sockets(format!("{} ({}): {reason}", socket.name, socket.address))
        })?;
        if fd.as_raw_fd() != expected {
            return Err(Error::Sockets(format!(
                "{} landed on descriptor {} instead of {expected} (are stdin, stdout and stderr open?)",
                socket.name,
                fd.as_raw_fd()
            )));
        }
        // Held until exec, which passes it on once the descriptor stage keeps it.
        let _ = fd.into_raw_fd();
    }
    Ok(())
}

fn step(what: &'static str) -> impl Fn(Errno) -> String {
    move |e| format!("{what}: {}", io::Error::from(e))
}

fn bind_as(socket: &Socket, uid: Option<Uid>) -> Result<OwnedFd, String> {
    let fd = match &socket.address {
        Address::Ip(address) => bind_ip(socket, address, uid)?,
        Address::Unix(path) => bind_unix(socket, path)?,
        Address::Ethertype(ethertype) => bind_packet(socket, *ethertype, uid)?,
    };
    if socket.protocol.listens() {
        rustix::net::listen(&fd, libc::SOMAXCONN).map_err(step("listen"))?;
    }
    Ok(fd)
}

// nftables meta skuid uses the file credentials from socket(2). Changing
// the socket inode owner after creation cannot change those credentials.
// Only socket creation runs as the daemon. Restore the launcher's identity
// and its original capability sets before binding, including on failure.
fn network_socket(
    domain: AddressFamily,
    kind: SocketType,
    uid: Option<Uid>,
) -> rustix::io::Result<OwnedFd> {
    use rustix::thread::{
        CapabilitySet, CapabilitySets, capabilities, set_capabilities, set_thread_res_uid,
    };
    let create = || socket_with(domain, kind, SocketFlags::CLOEXEC, None);
    let original = geteuid();
    let Some(uid) = uid.filter(|&target| target != original) else {
        return create();
    };
    // This is single-threaded startup. Retain the real root UID so the
    // kernel permits restoring the effective UID without CAP_SETUID.
    if !original.is_root() || !rustix::process::getuid().is_root() {
        return Err(Errno::PERM);
    }
    let saved = capabilities(None)?;
    set_thread_res_uid(None, uid, None)?;
    // AF_PACKET needs NET_RAW even before bind. Never return between the
    // credential change and restoration, including on a failed capset.
    let fd = if domain == AddressFamily::PACKET {
        set_capabilities(
            None,
            CapabilitySets {
                effective: saved.effective & CapabilitySet::NET_RAW,
                ..saved
            },
        )
        .and_then(|()| create())
    } else {
        create()
    };
    set_thread_res_uid(None, original, None)?;
    set_capabilities(None, saved)?;
    fd
}

fn bind_ip(socket: &Socket, address: &SocketAddr, uid: Option<Uid>) -> Result<OwnedFd, String> {
    let domain = match address {
        SocketAddr::V4(_) => AddressFamily::INET,
        SocketAddr::V6(_) => AddressFamily::INET6,
    };
    let fd = network_socket(domain, socket.protocol.socket_type(), uid).map_err(step("socket"))?;
    if address.is_ipv6() {
        sockopt::set_ipv6_v6only(&fd, socket.v6_only).map_err(step("IPV6_V6ONLY"))?;
    }
    if socket.reuse_addr {
        sockopt::set_socket_reuseaddr(&fd, true).map_err(step("SO_REUSEADDR"))?;
    }
    if socket.broadcast {
        sockopt::set_socket_broadcast(&fd, true).map_err(step("SO_BROADCAST"))?;
    }
    if let Some(device) = &socket.device {
        sys::set_bind_device(fd.as_fd(), device)
            .map_err(|e| format!("SO_BINDTODEVICE {device}: {e}"))?;
    }
    rustix::net::bind(&fd, address).map_err(step("bind"))?;
    Ok(fd)
}

/// Bind a packet socket to `ethertype` on its device, with its filter attached
/// and locked first. The socket is created with no protocol, so it receives
/// nothing until it is bound: no frame reaches it before its filter does.
fn bind_packet(socket: &Socket, ethertype: u16, uid: Option<Uid>) -> Result<OwnedFd, String> {
    let device = socket.device.as_deref().unwrap_or_default();
    let ifindex = sys::device_index(device).map_err(|e| format!("device {device}: {e}"))?;
    let fd = network_socket(AddressFamily::PACKET, socket.protocol.socket_type(), uid)
        .map_err(step("socket"))?;
    if let Some(filter) = &socket.filter {
        sys::attach_filter(fd.as_fd(), filter).map_err(|e| format!("SO_ATTACH_FILTER: {e}"))?;
        sys::lock_filter(fd.as_fd()).map_err(|e| format!("SO_LOCK_FILTER: {e}"))?;
    }
    sys::bind_packet(fd.as_fd(), ethertype, ifindex).map_err(|e| format!("bind: {e}"))?;
    Ok(fd)
}

/// Bind a Unix socket at `path`, replacing a stale socket there, with the
/// spec's mode (set through the umask, so the socket never has another) and
/// owner.
///
/// The directory must belong to root, or to billet's own user, and be writable
/// by no one else, so that no other user can swap what is at `path` while
/// billet works on it.
fn bind_unix(socket: &Socket, path: &Path) -> Result<OwnedFd, String> {
    let parent = path.parent().unwrap_or(Path::new("/"));
    let dir = statat(CWD, parent, AtFlags::empty())
        .map_err(|e| format!("{}: {}", parent.display(), io::Error::from(e)))?;
    if FileType::from_raw_mode(dir.st_mode) != FileType::Directory {
        return Err(format!("{} is not a directory", parent.display()));
    }
    if (dir.st_uid != 0 && dir.st_uid != geteuid().as_raw()) || dir.st_mode & 0o022 != 0 {
        return Err(format!(
            "{} must belong to root and be writable by no one else",
            parent.display()
        ));
    }
    match statat(CWD, path, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::Socket => {
            unlinkat(CWD, path, AtFlags::empty()).map_err(step("removing the stale socket"))?;
        }
        Ok(_) => return Err(format!("{} exists and is not a socket", path.display())),
        Err(Errno::NOENT) => {}
        Err(e) => return Err(step("checking the path")(e)),
    }
    let fd = socket_with(
        AddressFamily::UNIX,
        socket.protocol.socket_type(),
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(step("socket"))?;
    let address = SocketAddrUnix::new(path).map_err(step("address"))?;
    let mode = socket.mode.unwrap_or(DEFAULT_UNIX_MODE);
    // bind creates the socket with mode 0o777 less the umask.
    let previous = umask(Mode::from_raw_mode(!mode & 0o777));
    let bound = rustix::net::bind(&fd, &address);
    umask(previous);
    bound.map_err(step("bind"))?;
    if socket.owner.is_some() || socket.group.is_some() {
        chownat(
            CWD,
            path,
            socket.owner.map(Uid::from_raw),
            socket.group.map(Gid::from_raw),
            AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(step("chown"))?;
    }
    Ok(fd)
}

/// Check that descriptors 3, 4, ... are still exactly `sockets`, as [`open`] made them.
///
/// # Errors
///
/// [`Error::Sockets`] naming the first descriptor that differs.
pub fn check_inherited(sockets: &[Socket]) -> Result<()> {
    for (socket, raw) in sockets.iter().zip(listen_fds(sockets.len())) {
        sys::with_inherited_socket(raw, |fd| matches(fd, socket))
            .map_err(|e| e.to_string())
            .and_then(|checked| checked)
            .map_err(|reason| {
                Error::Sockets(format!("descriptor {raw} ({}): {reason}", socket.name))
            })?;
    }
    Ok(())
}

fn matches(fd: BorrowedFd<'_>, socket: &Socket) -> Result<(), String> {
    let errno = |e: Errno| io::Error::from(e).to_string();
    match &socket.address {
        Address::Ip(address) => matches_ip(fd, socket, address)?,
        Address::Ethertype(ethertype) => matches_packet(fd, socket, *ethertype)?,
        Address::Unix(path) => {
            if sockopt::socket_domain(fd).map_err(errno)? != AddressFamily::UNIX {
                return Err("not a Unix socket".to_owned());
            }
            check_type(fd, socket)?;
            let local = SocketAddrUnix::try_from(getsockname(fd).map_err(errno)?)
                .map_err(|_| "local address is not a Unix path".to_owned())?;
            let bound = local
                .path()
                .map_or_else(Vec::new, |p| p.to_bytes().to_vec());
            if bound != path.as_os_str().as_bytes() {
                return Err(format!(
                    "bound to {:?}, expected {}",
                    String::from_utf8_lossy(&bound),
                    path.display()
                ));
            }
        }
    }
    let listening = sockopt::socket_acceptconn(fd).map_err(errno)?;
    if socket.protocol.listens() && !listening {
        return Err("not listening".to_owned());
    }
    if !socket.protocol.listens() && getpeername(fd).is_ok() {
        return Err("connected to a single peer".to_owned());
    }
    Ok(())
}

fn check_type(fd: BorrowedFd<'_>, socket: &Socket) -> Result<(), String> {
    let errno = |e: Errno| io::Error::from(e).to_string();
    if sockopt::socket_type(fd).map_err(errno)? != socket.protocol.socket_type() {
        return Err(format!("not a {} socket", socket.protocol.name()));
    }
    Ok(())
}

fn matches_packet(fd: BorrowedFd<'_>, socket: &Socket, ethertype: u16) -> Result<(), String> {
    let errno = |e: Errno| io::Error::from(e).to_string();
    if sockopt::socket_domain(fd).map_err(errno)? != AddressFamily::PACKET {
        return Err("not a packet socket".to_owned());
    }
    check_type(fd, socket)?;
    let (bound_type, bound_index) = sys::packet_binding(fd).map_err(|e| e.to_string())?;
    if bound_type != ethertype {
        return Err(format!(
            "bound to ethertype {bound_type:#06x}, expected {}",
            Address::Ethertype(ethertype)
        ));
    }
    let device = socket.device.as_deref().unwrap_or_default();
    let ifindex = sys::device_index(device).map_err(|e| format!("device {device}: {e}"))?;
    if bound_index != ifindex {
        return Err(format!(
            "bound to interface {bound_index}, expected {device} ({ifindex})"
        ));
    }
    let filter = sys::socket_filter(fd).map_err(|e| format!("SO_GET_FILTER: {e}"))?;
    let expected = socket.filter.as_deref().unwrap_or_default();
    if filter != expected {
        return Err(if expected.is_empty() {
            "has a filter, expected none".to_owned()
        } else {
            "has another filter than the spec's".to_owned()
        });
    }
    let locked = sys::filter_locked(fd).map_err(|e| format!("SO_LOCK_FILTER: {e}"))?;
    if locked == expected.is_empty() {
        return Err(format!("SO_LOCK_FILTER is not {}", !expected.is_empty()));
    }
    Ok(())
}

fn matches_ip(fd: BorrowedFd<'_>, socket: &Socket, address: &SocketAddr) -> Result<(), String> {
    let errno = |e: Errno| io::Error::from(e).to_string();
    let (domain, family) = match address {
        SocketAddr::V4(_) => (AddressFamily::INET, "IPv4"),
        SocketAddr::V6(_) => (AddressFamily::INET6, "IPv6"),
    };
    if sockopt::socket_domain(fd).map_err(errno)? != domain {
        return Err(format!("not an {family} socket"));
    }
    check_type(fd, socket)?;
    let local = SocketAddr::try_from(getsockname(fd).map_err(errno)?)
        .map_err(|_| "local address is not an IP address".to_owned())?;
    if local != *address {
        return Err(format!("bound to {local}, expected {address}"));
    }
    let device = sys::bound_device(fd).map_err(|e| e.to_string())?;
    let expected = socket.device.as_deref().unwrap_or_default();
    if device != expected.as_bytes() {
        return Err(format!(
            "bound to device {:?}, expected {expected:?}",
            String::from_utf8_lossy(&device)
        ));
    }
    if sockopt::socket_broadcast(fd).map_err(errno)? != socket.broadcast {
        return Err(format!("SO_BROADCAST is not {}", socket.broadcast));
    }
    if sockopt::socket_reuseaddr(fd).map_err(errno)? != socket.reuse_addr {
        return Err(format!("SO_REUSEADDR is not {}", socket.reuse_addr));
    }
    if let SocketAddr::V6(addr) = address {
        // Linux forces IPV6_V6ONLY on bind to a specific native IPv6 address.
        // Wildcard and IPv4-mapped addresses keep the configured value.
        let ip = addr.ip();
        let expected = socket.v6_only || (!ip.is_unspecified() && ip.to_ipv4_mapped().is_none());
        if sockopt::ipv6_v6only(fd).map_err(errno)? != expected {
            return Err(format!("IPV6_V6ONLY is not {expected}"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
