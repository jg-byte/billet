// SPDX-License-Identifier: Apache-2.0

use super::*;

fn bind(socket: &Socket) -> Result<OwnedFd, String> {
    bind_as(socket, None)
}

#[test]
#[cfg_attr(miri, ignore = "requires Linux credential changes and packet sockets")]
fn network_socket_restores_launcher_credentials() {
    use rustix::thread::CapabilitySet;
    if crate::fixture::privileged(CapabilitySet::SETUID | CapabilitySet::NET_RAW) {
        crate::fixture::run("sockets::tests::socket_credentials_fixture");
    }
}

#[test]
#[ignore = "changes credentials in a child of network_socket_restores_launcher_credentials"]
fn socket_credentials_fixture() {
    let uid = Uid::from_raw(903);
    let saved = rustix::thread::capabilities(None).unwrap();
    assert_eq!(geteuid(), Uid::ROOT);
    for (domain, kind) in [
        (AddressFamily::INET, SocketType::DGRAM),
        (AddressFamily::INET, SocketType::STREAM),
        (AddressFamily::PACKET, SocketType::RAW),
    ] {
        let fd = network_socket(domain, kind, Some(uid)).unwrap();
        assert_eq!(rustix::fs::fstat(&fd).unwrap().st_uid, uid.as_raw());
        assert_eq!(geteuid(), Uid::ROOT);
        assert_eq!(rustix::thread::capabilities(None).unwrap(), saved);
        assert!(network_socket(AddressFamily::UNSPEC, kind, Some(uid)).is_err());
        assert_eq!(geteuid(), Uid::ROOT);
        assert_eq!(rustix::thread::capabilities(None).unwrap(), saved);
    }
}

fn udp(name: &str, address: &str) -> Socket {
    Socket {
        name: name.into(),
        protocol: Protocol::Udp,
        address: address.parse().unwrap(),
        device: None,
        broadcast: false,
        reuse_addr: false,
        v6_only: false,
        owner: None,
        group: None,
        mode: None,
        filter: None,
    }
}

fn packet(name: &str, ethertype: &str, device: &str) -> Socket {
    Socket {
        protocol: Protocol::Packet,
        ..on(device, udp(name, ethertype))
    }
}

/// Accept IPv4 UDP datagrams from port 67 to port 68 on a `packet` socket
/// (the network header at offset 0), as a DHCP client's filter would.
const DHCP_REPLIES: [FilterInsn; 9] = [
    [0x30, 0, 0, 9],           // ldb [9]: protocol
    [0x15, 0, 6, 17],          // jeq UDP, else drop
    [0x28, 0, 0, 6],           // ldh [6]: flags and fragment offset
    [0x45, 4, 0, 0x1fff],      // jset fragment offset: drop
    [0xb1, 0, 0, 0],           // ldxb 4 * ([0] & 0xf)
    [0x40, 0, 0, 0],           // ld [x + 0]: both ports
    [0x15, 0, 1, 0x0043_0044], // jeq 67 -> 68, else drop
    [0x06, 0, 0, 0xffff],      // accept
    [0x06, 0, 0, 0],           // drop
];

fn unix(name: &str, path: &str) -> Socket {
    Socket {
        protocol: Protocol::Unix,
        ..udp(name, path)
    }
}

/// The IP address of `socket`.
fn ip(socket: &Socket) -> SocketAddr {
    match &socket.address {
        Address::Ip(address) => *address,
        Address::Unix(path) => panic!("{} is not an IP socket", path.display()),
        Address::Ethertype(ethertype) => panic!("{ethertype:#x} is not an IP socket"),
    }
}

fn tcp(name: &str, address: &str) -> Socket {
    Socket {
        protocol: Protocol::Tcp,
        ..udp(name, address)
    }
}

fn on(device: &str, socket: Socket) -> Socket {
    Socket {
        device: Some(device.into()),
        ..socket
    }
}

/// Every byte at the start, middle and end of an otherwise valid name, and
/// every length up to one past `max`. Together these cover the whole rule,
/// because it is a per-byte check plus a length limit.
fn check_grammar(accepts: fn(&[u8]) -> bool, byte_ok: fn(u8) -> bool, max: usize) {
    for byte in 0..=u8::MAX {
        for name in [[byte, b'a', b'a'], [b'a', byte, b'a'], [b'a', b'a', byte]] {
            assert_eq!(accepts(&name), byte_ok(byte), "{name:?}");
        }
    }
    for len in 0..=max + 1 {
        let name = vec![b'a'; len];
        assert_eq!(accepts(&name), (1..=max).contains(&len), "length {len}");
    }
}

#[test]
fn names_are_printable_ascii_without_colons() {
    check_grammar(
        valid_name,
        |b| (0x21..=0x7e).contains(&b) && b != b':',
        MAX_NAME_LEN,
    );
    // The cases most likely to regress: the separator and the length limit.
    let (longest, overlong) = ("n".repeat(MAX_NAME_LEN), "n".repeat(MAX_NAME_LEN + 1));
    for (name, ok) in [
        ("a:b", false),
        (":", false),
        ("a b", false),
        (longest.as_str(), true),
        (overlong.as_str(), false),
    ] {
        assert_eq!(valid_name(name.as_bytes()), ok, "{name:?}");
    }
}

#[test]
fn device_names_follow_the_kernel_rule() {
    // dev_valid_name: any byte except NUL, '/', ':' and isspace(), which
    // includes vertical tab and form feed. "." and ".." name directories.
    check_grammar(
        valid_device,
        |b| {
            !matches!(
                b,
                0 | b'/' | b':' | b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r'
            )
        },
        MAX_DEVICE_LEN,
    );
    // Vertical tab and form feed are kernel isspace() but not Rust ASCII whitespace.
    for (name, ok) in [
        (".", false),
        ("..", false),
        ("...", true),
        (".a", true),
        ("a\u{b}b", false),
        ("a\u{c}b", false),
        ("aaaaaaaaaaaaaaa", true),
        ("aaaaaaaaaaaaaaaa", false),
    ] {
        assert_eq!(valid_device(name.as_bytes()), ok, "{name:?}");
    }
}

#[test]
fn accepted_names_round_trip_through_listen_fdnames() {
    // Every byte a name may hold, split across sockets, up to the longest name.
    let allowed: Vec<u8> = (0..=u8::MAX).filter(|&b| valid_name(&[b])).collect();
    let mut names: Vec<String> = allowed
        .chunks(7)
        .map(|chunk| String::from_utf8(chunk.to_vec()).unwrap())
        .collect();
    names.push("n".repeat(MAX_NAME_LEN));
    let sockets: Vec<Socket> = (1000..)
        .zip(&names)
        .map(|(port, name)| udp(name, &format!("127.0.0.1:{port}")))
        .collect();
    assert_eq!(validate(&sockets, &[], &BTreeMap::new()), Ok(()));

    let [(_, pid), (_, count), (_, joined)] = listen_env(&sockets, 7);
    assert_eq!(pid, "7");
    assert_eq!(count.parse::<usize>().unwrap(), sockets.len());
    assert_eq!(listen_fds(sockets.len()).len(), sockets.len());
    assert_eq!(joined.split(':').collect::<Vec<_>>(), names);
}

#[test]
fn sockets_occupy_descriptors_from_three() {
    assert_eq!(listen_fds(0), 3..3);
    assert_eq!(listen_fds(2), 3..5);
    assert_eq!(listen_fds(MAX_SOCKETS), 3..67);
}

#[test]
fn layout_refuses_too_many_sockets_and_overlapping_keep_fds() {
    assert_eq!(check_layout(0, &[3]), Ok(()));
    assert_eq!(check_layout(1, &[4, 9]), Ok(()));
    assert_eq!(check_layout(2, &[4]), Err(SocketError::KeepFdOverlap(4)));
    assert_eq!(
        check_layout(MAX_SOCKETS + 1, &[]),
        Err(SocketError::TooMany(MAX_SOCKETS + 1))
    );
}

#[test]
fn distinct_sockets_are_accepted() {
    let mut lan = on("lan10", udp("lan10", "0.0.0.0:67"));
    lan.broadcast = true;
    let sockets = [
        lan,
        on("lan20", udp("lan20", "0.0.0.0:67")),
        tcp("dns", "[::]:53"),
        udp("dns-udp", "[::]:53"),
        Socket {
            v6_only: true,
            ..tcp("dns6", "[::]:5353")
        },
        Socket {
            owner: Some(33),
            group: Some(33),
            mode: Some(0o660),
            ..unix("fpm", "/run/php/fpm.sock")
        },
        Socket {
            protocol: Protocol::Unixgram,
            ..unix("log", "/run/log.sock")
        },
        // Several sockets may share a name, as systemd allows.
        tcp("http", "0.0.0.0:80"),
        tcp("http", "[::]:8080"),
    ];
    assert_eq!(validate(&sockets, &[20], &BTreeMap::new()), Ok(()));
}

#[test]
fn addresses_are_ip_endpoints_or_absolute_paths() {
    assert_eq!(
        "[::]:53".parse::<Address>(),
        Ok(Address::Ip("[::]:53".parse().unwrap()))
    );
    assert_eq!(
        "/run/x.sock".parse::<Address>(),
        Ok(Address::Unix("/run/x.sock".into()))
    );
    for bad in ["run/x.sock", "localhost:53", "53", ""] {
        assert!(bad.parse::<Address>().is_err(), "{bad:?}");
    }
    assert_eq!(
        Address::Unix("/run/x.sock".into()).to_string(),
        "/run/x.sock"
    );
    assert_eq!(Address::Unix("/run/x.sock".into()).port(), None);
}

/// A fresh directory for Unix sockets, private to the test, and the right to
/// bind them. `bind` sets the umask, which every thread shares, so tests that
/// bind Unix sockets take turns.
fn socket_dir(test: &str) -> (std::sync::MutexGuard<'static, ()>, tempfile::TempDir) {
    use std::os::unix::fs::PermissionsExt;
    static UMASK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let turn = UMASK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let dir = tempfile::Builder::new()
        .prefix(&format!("billet-{test}-"))
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    (turn, dir)
}

#[test]
#[cfg_attr(miri, ignore = "requires Linux sockets")]
fn unix_sockets_are_bound_with_their_mode_and_replace_stale_ones() {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    let (_turn, scratch) = socket_dir("unix");
    let dir = scratch.path();
    let path = dir.join("d.sock");
    let spec = Socket {
        mode: Some(0o640),
        ..unix("d", path.to_str().unwrap())
    };
    let fd = bind(&spec).unwrap();
    let meta = std::fs::symlink_metadata(&path).unwrap();
    assert!(meta.file_type().is_socket());
    assert_eq!(meta.permissions().mode() & 0o777, 0o640);
    assert_eq!(matches(fd.as_fd(), &spec), Ok(()));
    let elsewhere = unix("d", dir.join("e.sock").to_str().unwrap());
    let refused = matches(fd.as_fd(), &elsewhere).unwrap_err();
    assert!(refused.contains("expected"), "{refused}");
    let datagram = Socket {
        protocol: Protocol::Unixgram,
        ..spec.clone()
    };
    assert!(
        matches(fd.as_fd(), &datagram)
            .unwrap_err()
            .contains("not a unixgram socket")
    );

    // A socket left by an earlier run is replaced; anything else is not.
    drop(fd);
    let fd = bind(&spec).unwrap();
    assert_eq!(matches(fd.as_fd(), &spec), Ok(()));
    let file = dir.join("file");
    std::fs::write(&file, "keep").unwrap();
    let refused = bind(&unix("f", file.to_str().unwrap())).unwrap_err();
    assert!(refused.contains("is not a socket"), "{refused}");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "keep");
    let link = dir.join("link");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    let refused = bind(&unix("l", link.to_str().unwrap())).unwrap_err();
    assert!(refused.contains("is not a socket"), "{refused}");

    // Nor in a directory others could change.
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o777)).unwrap();
    let refused = bind(&spec).unwrap_err();
    assert!(refused.contains("writable by no one else"), "{refused}");
    scratch.close().unwrap();
}

#[test]
#[cfg_attr(miri, ignore = "requires Linux sockets")]
fn ipv6_only_is_always_set() {
    let loopback = tcp("loopback", "[::1]:0");
    if let Ok(fd) = bind(&loopback) {
        let address = Address::Ip(SocketAddr::try_from(getsockname(&fd).unwrap()).unwrap());
        assert!(sockopt::ipv6_v6only(&fd).unwrap());
        let spec = Socket {
            address,
            ..loopback
        };
        assert_eq!(matches(fd.as_fd(), &spec), Ok(()));
    }
    for v6_only in [false, true] {
        let socket = Socket {
            v6_only,
            ..tcp("v6", "[::]:0")
        };
        // Hosts without IPv6 cannot run this.
        let Ok(fd) = bind(&socket) else {
            return;
        };
        let spec = Socket {
            address: Address::Ip(SocketAddr::try_from(getsockname(&fd).unwrap()).unwrap()),
            ..socket
        };
        assert_eq!(matches(fd.as_fd(), &spec), Ok(()));
        let flipped = Socket {
            v6_only: !v6_only,
            ..spec.clone()
        };
        assert_eq!(
            matches(fd.as_fd(), &flipped),
            Err(format!("IPV6_V6ONLY is not {}", !v6_only))
        );
    }
}

#[test]
fn invalid_sockets_are_refused() {
    use SocketError::*;
    let none = BTreeMap::new();
    let mut broadcast_tcp = tcp("x", "0.0.0.0:53");
    broadcast_tcp.broadcast = true;
    let too_many: Vec<_> = (0..=MAX_SOCKETS)
        .map(|i| udp(&format!("s{i}"), &format!("127.0.0.1:{}", 1000 + i)))
        .collect();
    let owned = Socket {
        owner: Some(0),
        ..udp("x", "0.0.0.0:67")
    };
    let v6_only = Socket {
        v6_only: true,
        ..tcp("x", "0.0.0.0:53")
    };
    let open_mode = Socket {
        mode: Some(0o1777),
        ..unix("x", "/run/x.sock")
    };
    let unix_device = on("lo", unix("x", "/run/x.sock"));
    let cases: [(&[Socket], SocketError); 15] = [
        (&[udp("a:b", "0.0.0.0:67")], InvalidName("a:b".into())),
        (
            &[tcp("x", "/run/x.sock")],
            AddressKind("x".into(), "tcp", "an IP address and port"),
        ),
        (
            &[unix("x", "127.0.0.1:80")],
            AddressKind("x".into(), "unix", "an absolute path"),
        ),
        (
            &[unix("x", "/run/../x.sock")],
            InvalidPath("x".into(), "/run/../x.sock".into()),
        ),
        (
            &[unix("x", &format!("/{}", "s".repeat(MAX_UNIX_PATH)))],
            InvalidPath("x".into(), format!("/{}", "s".repeat(MAX_UNIX_PATH)).into()),
        ),
        (&[open_mode], InvalidMode("x".into(), 0o1777)),
        (&[owned], NotApplicable("x".into(), "owner", "Unix sockets")),
        (
            &[v6_only],
            NotApplicable("x".into(), "v6Only", "IPv6 sockets"),
        ),
        (
            &[unix_device],
            NotApplicable("x".into(), "device", "IP and packet sockets"),
        ),
        (
            &[
                unix("a", "/run/x.sock"),
                Socket {
                    protocol: Protocol::Unixgram,
                    ..unix("b", "/run/x.sock")
                },
            ],
            DuplicateEndpoint("a".into(), "b".into()),
        ),
        (
            &[on("a/b", udp("x", "0.0.0.0:67"))],
            InvalidDevice("x".into(), "a/b".into()),
        ),
        (&[udp("x", "0.0.0.0:0")], PortZero("x".into())),
        (&[broadcast_tcp], BroadcastNeedsUdp("x".into())),
        (
            &[udp("a", "0.0.0.0:67"), udp("b", "0.0.0.0:67")],
            DuplicateEndpoint("a".into(), "b".into()),
        ),
        (&too_many, TooMany(MAX_SOCKETS + 1)),
    ];
    for (sockets, expected) in cases {
        assert_eq!(validate(sockets, &[], &none), Err(expected));
    }
}

#[test]
fn packet_sockets_name_an_ethertype_and_a_device() {
    use SocketError::*;
    let none = BTreeMap::new();
    for (text, ethertype) in [
        ("ipv4", 0x0800),
        ("arp", 0x0806),
        ("ipv6", 0x86dd),
        ("0x88b5", 0x88b5),
    ] {
        let address: Address = text.parse().unwrap();
        assert_eq!(address, Address::Ethertype(ethertype));
        assert_eq!(address.to_string(), text);
    }
    for bad in ["0x0000", "0x800", "0x08000", "0xzzzz", "ip"] {
        assert!(bad.parse::<Address>().is_err(), "{bad}");
    }
    let filtered = Socket {
        filter: Some(DHCP_REPLIES.to_vec()),
        ..packet("dhcp", "ipv4", "wan")
    };
    let raw_arp = Socket {
        protocol: Protocol::Rawpacket,
        ..packet("arp", "arp", "wan")
    };
    let listener = Socket {
        protocol: Protocol::Seqpacket,
        ..unix("netcfg", "/run/netcfg.sock")
    };
    // Packet sockets never conflict: each gets a copy of what it matches.
    let twice = [filtered.clone(), filtered.clone(), raw_arp, listener];
    assert_eq!(validate(&twice, &[], &none), Ok(()));

    let with = |change: fn(&mut Socket)| {
        let mut socket = filtered.clone();
        change(&mut socket);
        validate(&[socket], &[], &none)
    };
    assert_eq!(
        with(|s| s.device = None),
        Err(DeviceRequired("dhcp".into()))
    );
    assert_eq!(
        with(|s| s.protocol = Protocol::Udp),
        Err(AddressKind("dhcp".into(), "udp", "an IP address and port"))
    );
    assert_eq!(
        with(|s| s.address = "0.0.0.0:68".parse().unwrap()),
        Err(AddressKind("dhcp".into(), "packet", "an ethertype"))
    );
    assert_eq!(
        with(|s| s.reuse_addr = true),
        Err(NotApplicable(
            "dhcp".into(),
            "reuseAddr",
            "IP or Unix sockets"
        ))
    );
    assert_eq!(
        with(|s| s.mode = Some(0o600)),
        Err(NotApplicable("dhcp".into(), "mode", "IP or Unix sockets"))
    );
    assert_eq!(
        with(|s| s.broadcast = true),
        Err(BroadcastNeedsUdp("dhcp".into()))
    );
    assert!(matches!(
        with(|s| s.filter = Some(Vec::new())),
        Err(InvalidFilter(..))
    ));
    assert!(matches!(
        with(|s| s.filter = Some(vec![[0x06, 0, 0, 0]; MAX_FILTER_LEN + 1])),
        Err(InvalidFilter(..))
    ));
    for field in 0..3 {
        let mut insn = [0x06, 0, 0, 0];
        insn[field] = if field == 0 { 0x1_0000 } else { 0x100 };
        let mut socket = filtered.clone();
        socket.filter = Some(vec![insn]);
        assert!(
            matches!(validate(&[socket], &[], &none), Err(InvalidFilter(..))),
            "{insn:?}"
        );
    }
    // A filter belongs only on a packet socket.
    let filtered_udp = Socket {
        filter: Some(DHCP_REPLIES.to_vec()),
        ..udp("x", "0.0.0.0:68")
    };
    assert_eq!(
        validate(&[filtered_udp], &[], &none),
        Err(NotApplicable("x".into(), "filter", "packet sockets"))
    );
}

#[test]
#[cfg_attr(miri, ignore = "requires Linux sockets")]
fn seqpacket_sockets_listen() {
    let (_turn, scratch) = socket_dir("seqpacket");
    let path = scratch.path().join("s.sock");
    let spec = Socket {
        protocol: Protocol::Seqpacket,
        ..unix("s", path.to_str().unwrap())
    };
    let fd = bind(&spec).unwrap();
    assert_eq!(matches(fd.as_fd(), &spec), Ok(()));
    let stream = Socket {
        protocol: Protocol::Unix,
        ..spec.clone()
    };
    let refused = matches(fd.as_fd(), &stream).unwrap_err();
    assert!(refused.contains("not a unix socket"), "{refused}");
    scratch.close().unwrap();
}

#[test]
fn packet_sockets_keep_their_locked_filter() {
    use rustix::thread::CapabilitySet;
    if crate::fixture::privileged(CapabilitySet::NET_RAW) {
        packet_socket_checks();
    }
}

/// `bind` creates each packet socket with its filter locked, and `matches`
/// refuses any other ethertype, device, type, filter or lock.
fn packet_socket_checks() {
    let filtered = Socket {
        filter: Some(DHCP_REPLIES.to_vec()),
        ..packet("dhcp", "ipv4", "lo")
    };
    let fd = bind(&filtered).unwrap();
    assert_eq!(matches(fd.as_fd(), &filtered), Ok(()));
    // The daemon can neither remove the filter nor replace it.
    let detached = sys::detach_filter(fd.as_fd()).unwrap_err();
    assert_eq!(detached.raw_os_error(), Some(libc::EPERM));
    let replaced = sys::attach_filter(fd.as_fd(), &[[0x06, 0, 0, 0xffff]]).unwrap_err();
    assert_eq!(replaced.raw_os_error(), Some(libc::EPERM));
    assert_eq!(matches(fd.as_fd(), &filtered), Ok(()));

    let differs = |changed: Socket, reason: &str| {
        let refused = matches(fd.as_fd(), &changed).unwrap_err();
        assert!(refused.contains(reason), "{changed:?}: {refused}");
    };
    differs(
        Socket {
            address: "arp".parse().unwrap(),
            ..filtered.clone()
        },
        "bound to ethertype 0x0800, expected arp",
    );
    differs(
        Socket {
            protocol: Protocol::Rawpacket,
            ..filtered.clone()
        },
        "not a rawpacket socket",
    );
    differs(
        Socket {
            filter: None,
            ..filtered.clone()
        },
        "has a filter, expected none",
    );
    differs(
        Socket {
            filter: Some(DHCP_REPLIES[..7].to_vec()),
            ..filtered.clone()
        },
        "another filter",
    );
    differs(udp("dhcp", "127.0.0.1:68"), "not an IPv4 socket");

    // Without a filter, none is attached or locked; one attached later,
    // or left unlocked, is refused.
    let plain = Socket {
        protocol: Protocol::Rawpacket,
        ..packet("arp", "arp", "lo")
    };
    let fd = bind(&plain).unwrap();
    assert_eq!(matches(fd.as_fd(), &plain), Ok(()));
    sys::attach_filter(fd.as_fd(), &DHCP_REPLIES).unwrap();
    let refused = matches(fd.as_fd(), &plain).unwrap_err();
    assert!(refused.contains("has a filter, expected none"), "{refused}");
    let unlocked = Socket {
        filter: Some(DHCP_REPLIES.to_vec()),
        ..plain
    };
    let refused = matches(fd.as_fd(), &unlocked).unwrap_err();
    assert!(refused.contains("SO_LOCK_FILTER is not true"), "{refused}");
    let missing = Socket {
        device: Some("billet-none0".into()),
        ..filtered
    };
    assert!(bind(&missing).unwrap_err().contains("device billet-none0"));
}

#[test]
fn passed_sockets_reserve_their_descriptors_and_environment() {
    let sockets = [udp("x", "0.0.0.0:67")];
    assert_eq!(
        validate(&sockets, &[3], &BTreeMap::new()),
        Err(SocketError::KeepFdOverlap(3))
    );
    for key in LISTEN_VARS {
        let env = BTreeMap::from([(key.to_owned(), "1".to_owned())]);
        assert_eq!(
            validate(&sockets, &[], &env),
            Err(SocketError::EnvConflict(key))
        );
        assert_eq!(validate(&[], &[], &env), Ok(()));
    }
}

#[test]
fn listen_env_names_each_descriptor_in_order() {
    let sockets = [udp("lan10", "0.0.0.0:67"), tcp("dns", "[::]:53")];
    assert_eq!(
        listen_env(&sockets, 4242),
        [
            ("LISTEN_PID", "4242".to_owned()),
            ("LISTEN_FDS", "2".to_owned()),
            ("LISTEN_FDNAMES", "lan10:dns".to_owned()),
        ]
    );
}

/// Every socket count up to one past the limit against kept descriptors at
/// every position relative to the listening range: refused when too many,
/// refused on overlap, and otherwise the range starts at 3 and avoids them.
#[test]
#[cfg_attr(miri, ignore = "exhaustive enumeration is slow under Miri")]
fn listen_fds_never_overlap_kept_descriptors() {
    let start = i64::from(LISTEN_FDS_START);
    for count in 0..=MAX_SOCKETS + 1 {
        let end = start + i64::try_from(count).unwrap();
        let positions: Vec<i32> = [start, start + 1, end - 1, end, end + 1, i64::from(i32::MAX)]
            .into_iter()
            .filter_map(|fd| i32::try_from(fd).ok())
            .filter(|&fd| fd >= LISTEN_FDS_START)
            .collect();
        let mut keeps = vec![Vec::new()];
        for _ in 0..3 {
            let longer: Vec<Vec<i32>> = keeps
                .iter()
                .flat_map(|keep: &Vec<i32>| {
                    positions
                        .iter()
                        .map(move |&fd| [keep.as_slice(), &[fd]].concat())
                })
                .collect();
            keeps.extend(longer);
            keeps.sort();
            keeps.dedup();
        }
        for keep in &keeps {
            let overlap = keep.iter().find(|&&fd| i64::from(fd) < end).copied();
            let result = check_layout(count, keep);
            match (count > MAX_SOCKETS, overlap) {
                (true, _) => assert_eq!(result, Err(SocketError::TooMany(count))),
                (false, Some(fd)) => assert_eq!(
                    result,
                    Err(SocketError::KeepFdOverlap(fd)),
                    "{count} {keep:?}"
                ),
                (false, None) => {
                    assert_eq!(result, Ok(()), "{count} {keep:?}");
                    let fds = listen_fds(count);
                    assert_eq!(fds.start, LISTEN_FDS_START);
                    assert_eq!(fds.len(), count);
                    assert!(keep.iter().all(|fd| !fds.contains(fd)));
                }
            }
        }
    }
}

/// `socket` bound by [`bind`] on an ephemeral port, with the spec updated to
/// the port it got.
fn bound(socket: Socket) -> (OwnedFd, Socket) {
    let fd = bind(&socket).unwrap();
    let address = SocketAddr::try_from(getsockname(&fd).unwrap()).unwrap();
    let address = Address::Ip(address);
    (fd, Socket { address, ..socket })
}

/// `bind` applies every option, and `matches` accepts exactly the socket the
/// spec describes, naming the first difference otherwise.
#[test]
#[cfg_attr(miri, ignore = "requires Linux sockets")]
fn inherited_sockets_must_match_their_spec_exactly() {
    let options = |socket| Socket {
        broadcast: true,
        reuse_addr: true,
        ..socket
    };
    for socket in [
        udp("dhcp", "127.0.0.1:0"),
        tcp("dns", "127.0.0.1:0"),
        options(udp("relay", "127.0.0.1:0")),
        on("lo", udp("dev", "127.0.0.1:0")),
        Socket {
            reuse_addr: true,
            ..on("lo", tcp("web", "127.0.0.1:0"))
        },
    ] {
        let (fd, spec) = bound(socket);
        assert_eq!(matches(fd.as_fd(), &spec), Ok(()), "{spec:?}");

        let port = ip(&spec).port();
        let differs = |changed: Socket, reason: &str| {
            let refused = matches(fd.as_fd(), &changed).unwrap_err();
            assert!(refused.contains(reason), "{changed:?}: {refused}");
        };
        let other = if spec.protocol == Protocol::Udp {
            Protocol::Tcp
        } else {
            Protocol::Udp
        };
        differs(
            Socket {
                address: format!("[::1]:{port}").parse().unwrap(),
                ..spec.clone()
            },
            "not an IPv6 socket",
        );
        differs(
            Socket {
                protocol: other,
                broadcast: false,
                ..spec.clone()
            },
            &format!("not a {} socket", other.name()),
        );
        differs(
            Socket {
                address: format!("127.0.0.2:{port}").parse().unwrap(),
                ..spec.clone()
            },
            "expected 127.0.0.2",
        );
        let device = if spec.device.is_some() {
            None
        } else {
            Some("lo".to_owned())
        };
        differs(
            Socket {
                device,
                ..spec.clone()
            },
            "bound to device",
        );
        if spec.protocol == Protocol::Udp {
            differs(
                Socket {
                    broadcast: !spec.broadcast,
                    ..spec.clone()
                },
                "SO_BROADCAST is not",
            );
        }
        differs(
            Socket {
                reuse_addr: !spec.reuse_addr,
                ..spec.clone()
            },
            "SO_REUSEADDR is not",
        );
    }
}

#[test]
#[cfg_attr(miri, ignore = "requires Linux sockets")]
fn a_tcp_socket_must_listen_and_a_udp_socket_must_not_be_connected() {
    let raw = |socket: &Socket| {
        let fd = socket_with(
            AddressFamily::INET,
            socket.protocol.socket_type(),
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        rustix::net::bind(&fd, &ip(socket)).unwrap();
        let address = Address::Ip(SocketAddr::try_from(getsockname(&fd).unwrap()).unwrap());
        (
            fd,
            Socket {
                address,
                ..socket.clone()
            },
        )
    };
    let (fd, spec) = raw(&tcp("idle", "127.0.0.1:0"));
    assert_eq!(matches(fd.as_fd(), &spec), Err("not listening".to_owned()));

    let (fd, spec) = raw(&udp("peer", "127.0.0.1:0"));
    assert_eq!(matches(fd.as_fd(), &spec), Ok(()));
    rustix::net::connect(&fd, &ip(&spec)).unwrap();
    assert_eq!(
        matches(fd.as_fd(), &spec),
        Err("connected to a single peer".to_owned())
    );
}

#[test]
#[cfg_attr(miri, ignore = "requires Linux sockets")]
fn bind_failures_name_the_step() {
    let (_held, taken) = bound(tcp("first", "127.0.0.1:0"));
    let refused = bind(&taken).unwrap_err();
    assert!(refused.starts_with("bind: "), "{refused}");
    let refused = bind(&on("billet-missing", udp("dev", "127.0.0.1:0"))).unwrap_err();
    assert!(
        refused.starts_with("SO_BINDTODEVICE billet-missing: "),
        "{refused}"
    );
}

#[test]
#[cfg_attr(miri, ignore = "requires Linux subprocesses and sockets")]
fn sockets_land_on_their_descriptors() {
    crate::fixture::run("sockets::tests::open_fixture");
}

/// `open` frees descriptors 3 and up, binds each socket there in order, and
/// `check_inherited` then accepts them and refuses any other spec.
#[test]
#[ignore = "closes and binds descriptors 3 and up; run by sockets_land_on_their_descriptors"]
fn open_fixture() {
    let ports: Vec<SocketAddr> = (0..2)
        .map(|_| {
            let (_fd, spec) = bound(udp("probe", "127.0.0.1:0"));
            ip(&spec)
        })
        .collect();
    let sockets = [
        udp("dhcp", &ports[0].to_string()),
        tcp("dns", &ports[1].to_string()),
    ];
    // An inherited pipe, which lands on the lowest free descriptors: those
    // at 3 and 4 must be closed and replaced, any above must stay open.
    let (reader, writer) = std::io::pipe().unwrap();
    let pipe = [OwnedFd::from(reader), OwnedFd::from(writer)].map(IntoRawFd::into_raw_fd);
    let kind = |fd: i32| {
        std::fs::read_link(format!("/proc/self/fd/{fd}"))
            .unwrap()
            .to_string_lossy()
            .into_owned()
    };

    open(&sockets).unwrap();
    for fd in listen_fds(2) {
        assert!(kind(fd).starts_with("socket:"), "{fd}: {}", kind(fd));
    }
    for fd in pipe.into_iter().filter(|fd| !listen_fds(2).contains(fd)) {
        assert!(kind(fd).starts_with("pipe:"), "{fd}: {}", kind(fd));
    }
    check_inherited(&sockets).unwrap();
    let swapped = [sockets[1].clone(), sockets[0].clone()];
    let refused = check_inherited(&swapped).unwrap_err().to_string();
    assert!(refused.contains("descriptor 3 (dns)"), "{refused}");
    let refused = check_inherited(&[sockets[0].clone(), sockets[1].clone(), sockets[1].clone()])
        .unwrap_err()
        .to_string();
    assert!(refused.contains("descriptor 5"), "{refused}");
    open(&[]).unwrap();
}
