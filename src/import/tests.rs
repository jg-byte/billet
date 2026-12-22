// SPDX-License-Identifier: Apache-2.0

use super::paths::WRITE;
use super::*;

/// A host with the given directories and files.
#[derive(Default)]
struct FakeHost {
    files: BTreeMap<PathBuf, String>,
    dirs: Vec<PathBuf>,
    links: BTreeMap<PathBuf, PathBuf>,
}

impl FakeHost {
    fn with_dirs(dirs: &[&str]) -> Self {
        let mut host = Self::default();
        for dir in dirs {
            host.dirs.push(PathBuf::from(dir));
        }
        host.files.insert(
            "/etc/passwd".into(),
            "root:x:0:0::/root:/bin/sh\nunbound:x:101:102::/var/lib/unbound:/usr/sbin/nologin\n"
                .into(),
        );
        host.files.insert(
            "/etc/group".into(),
            "root:x:0:\nunbound:x:102:\nnet:x:7:\n".into(),
        );
        host
    }

    fn standard() -> Self {
        Self::with_dirs(&[
            "/bin",
            "/boot",
            "/dev",
            "/dev/null",
            "/dev/urandom",
            "/etc",
            "/home",
            "/proc",
            "/root",
            "/run",
            "/srv",
            "/sys",
            "/tmp",
            "/usr",
            "/var",
            "/var/lib",
            "/var/lib/unbound",
            "/var/log",
            "/var/cache",
        ])
    }
}

impl Host for FakeHost {
    fn entries(&self, dir: &Path) -> Vec<PathBuf> {
        self.dirs
            .iter()
            .filter(|path| path.parent() == Some(dir))
            .cloned()
            .collect()
    }

    fn canonical(&self, path: &Path) -> Option<PathBuf> {
        if let Some(target) = self.links.get(path) {
            return Some(target.clone());
        }
        (self.dirs.iter().any(|dir| dir == path) || self.files.contains_key(path))
            .then(|| path.to_path_buf())
    }

    fn read(&self, path: &Path) -> Option<String> {
        self.files.get(path).cloned()
    }
}

fn convert_with(
    service: &str,
    socket: Option<&str>,
    options: &Options,
) -> std::result::Result<Conversion, String> {
    convert_on(&FakeHost::standard(), service, socket, options)
}

fn convert_on(
    host: &FakeHost,
    service: &str,
    socket: Option<&str>,
    options: &Options,
) -> std::result::Result<Conversion, String> {
    let service = Unit::parse(service).unwrap();
    let socket = socket.map(|text| Unit::parse(text).unwrap());
    let units = Units {
        service: &service,
        socket: socket.as_ref(),
        name: "unbound",
    };
    convert(&units, host, options)
}

fn convert_text(service: &str) -> std::result::Result<Conversion, String> {
    convert_with(service, None, &Options::default())
}

fn grants(spec: &Value) -> Vec<(String, String)> {
    spec["landlock"]["grants"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| {
            (
                g["path"].as_str().unwrap().to_owned(),
                g["access"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

fn grant(path: &str, access: &str) -> (String, String) {
    (path.to_owned(), access.to_owned())
}

// --- Unit files ---

#[test]
fn parses_sections_comments_continuations_and_resets() {
    let unit = Unit::parse(
        "# comment\n[Unit]\nDescription=x\n\n[Service]\n; another\nExecStart=/usr/bin/d \\\n  --flag\n\
         Environment=A=1 \"B=two words\"\nEnvironment=\nEnvironment=C=3\nUser=a\nUser=b\n",
    )
    .unwrap();
    assert_eq!(
        unit.last("Service", "ExecStart"),
        Some("/usr/bin/d    --flag")
    );
    assert_eq!(unit.list("Service", "Environment").unwrap(), ["C=3"]);
    assert_eq!(unit.last("Service", "User"), Some("b"));
    assert_eq!(unit.last("Service", "Group"), None);
    assert_eq!(unit.last("Unit", "Description"), Some("x"));
}

#[test]
fn an_empty_assignment_resets_a_single_value() {
    let unit = Unit::parse("[Service]\nUser=a\nUser=\n").unwrap();
    assert_eq!(unit.last("Service", "User"), None);
}

#[test]
fn rejects_malformed_unit_files() {
    for text in ["ExecStart=/x\n", "[Service]\nno equals sign\n"] {
        assert!(Unit::parse(text).is_err(), "{text:?}");
    }
}

#[test]
fn splits_words_as_systemd_does() {
    assert_eq!(
        words(r#"a "b c" 'd "e"' f\ g "h\"i""#).unwrap(),
        ["a", "b c", "d \"e\"", "f g", "h\"i"]
    );
    assert_eq!(words(r#""" x"#).unwrap(), ["", "x"]);
    assert!(words("\"open").is_err());
    assert!(words("trailing\\").is_err());
}

#[test]
fn reads_booleans_as_systemd_spells_them() {
    for yes in ["1", "yes", "TRUE", "on", "t", "y"] {
        assert_eq!(boolean(yes), Some(true), "{yes}");
    }
    for no in ["0", "no", "False", "off", "f", "n"] {
        assert_eq!(boolean(no), Some(false), "{no}");
    }
    assert_eq!(boolean("strict"), None);
}

// --- Landlock grants ---

#[test]
fn an_unrestricted_tree_grants_the_root() {
    let tree = Tree::new(ALL);
    assert!(!tree.restricts());
    let (grants, notes) = tree.grants(&FakeHost::standard());
    assert_eq!(
        grants,
        [(PathBuf::from("/"), READ), (PathBuf::from("/"), WRITE)]
    );
    assert_eq!(notes, Vec::<String>::new());
}

#[test]
fn a_path_that_gets_less_than_its_parent_is_reached_through_its_siblings() {
    let mut tree = Tree::new(ALL);
    tree.overrides.insert("/usr".into(), READ);
    tree.overrides.insert("/var/lib/unbound".into(), NONE);
    let (grants, notes) = tree.grants(&FakeHost::standard());
    assert!(notes.is_empty(), "{notes:?}");
    let has = |path: &str, access| grants.contains(&(PathBuf::from(path), access));
    // Everything may be read but /var/lib/unbound, so reading is granted from
    // the top down to it, and around it.
    assert!(has("/bin", READ) && has("/usr", READ) && has("/var/log", READ));
    assert!(!has("/", READ) && !has("/var", READ) && !has("/var/lib", READ));
    assert!(has("/bin", WRITE) && has("/var/log", WRITE));
    assert!(!has("/usr", WRITE));
    assert!(
        grants
            .iter()
            .all(|(path, _)| !path.starts_with("/var/lib/unbound"))
    );
}

#[test]
fn a_path_that_gets_more_than_its_parent_is_granted_directly() {
    let mut tree = Tree::new(READ);
    tree.overrides.insert("/var/lib/unbound".into(), ALL);
    tree.overrides.insert("/srv/data".into(), ALL);
    assert_eq!(
        tree.grants(&FakeHost::standard()).0,
        [
            (PathBuf::from("/"), READ),
            (PathBuf::from("/srv/data"), WRITE),
            (PathBuf::from("/var/lib/unbound"), WRITE),
        ]
    );
}

#[test]
fn volatile_directories_are_never_split() {
    let host = FakeHost::with_dirs(&[
        "/proc",
        "/proc/1",
        "/proc/sys",
        "/run",
        "/run/user",
        "/run/lock",
    ]);
    let mut tree = Tree::new(ALL);
    tree.set(&host, &["/proc/sys"], READ);
    tree.set(&host, &["/run/user", "/missing"], NONE);
    tree.set(&host, &["/run/lock"], ALL);
    assert!(!tree.overrides.contains_key(Path::new("/missing")));
    let (grants, notes) = tree.grants(&host);
    // /proc/1 may be gone when the daemon starts, so /proc is granted whole,
    // read-only; /run likewise, and /run/user stays readable.
    assert!(grants.contains(&(PathBuf::from("/proc"), READ)));
    assert!(grants.contains(&(PathBuf::from("/run"), READ)));
    assert!(grants.contains(&(PathBuf::from("/run/lock"), WRITE)));
    assert!(!grants.iter().any(|(path, _)| path.starts_with("/proc/1")));
    assert!(!grants.contains(&(PathBuf::from("/proc"), WRITE)));
    assert_eq!(
        notes,
        [
            "/proc is read-only, as Landlock cannot leave only some of it writable",
            "/run is read-only, as Landlock cannot leave only some of it writable",
            "/run/user stays readable, as Landlock cannot hide it within /run",
        ]
    );
}

// --- Conversion ---

const HARDENED: &str = "\
[Unit]
Description=Validating DNS resolver

[Service]
Type=simple
ExecStart=/usr/sbin/unbound -d -p
User=unbound
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_SETUID
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
StateDirectory=unbound
MemoryDenyWriteExecute=yes
LockPersonality=yes
RestrictRealtime=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
MemoryMax=256M
TasksMax=64
LimitNOFILE=4096:8192
Restart=on-failure

[Install]
WantedBy=multi-user.target
";

fn hardened() -> Conversion {
    convert_with(
        HARDENED,
        None,
        &Options {
            bind_tcp: Some(vec![53]),
            connect_tcp: Some(vec![53, 853]),
            ignore: Vec::new(),
        },
    )
    .unwrap()
}

#[test]
fn converts_a_hardened_unit() {
    let Conversion { spec, command, .. } = hardened();
    assert_eq!(command, ["/usr/sbin/unbound", "-d", "-p"]);
    assert!(spec.get("allowRoot").is_none(), "the unit names its user");
    assert_eq!(
        spec["creds"],
        json!({ "uid": 101, "gid": 102, "caps": ["net_bind_service"] })
    );
    assert_eq!(
        spec["seccompPresets"],
        json!({ "sets": ["service"], "allow": [], "socketFamilies": ["inet", "inet6", "netlink", "unix"] })
    );
    assert_eq!(
        spec["cgroup"],
        json!({ "name": "unbound", "memoryMax": 268_435_456, "pidsMax": 64 })
    );
    assert_eq!(
        spec["rlimits"],
        json!({ "nofile": { "soft": 4096, "hard": 8192 } })
    );
    assert_eq!(spec["namespaces"], json!({}));
    assert_eq!(spec["clearEnv"], json!(true));
    assert_eq!(spec["env"]["PATH"], json!(SYSTEMD_PATH));
    assert_eq!(spec["landlock"]["bindTcp"], json!([53]));
    assert_eq!(spec["landlock"]["connectTcp"], json!([53, 853]));
}

#[test]
fn a_hardened_unit_gets_the_file_system_it_had() {
    let grants = grants(&hardened().spec);
    // ProtectSystem=strict: everything read-only…
    assert!(grants.contains(&grant("/usr", "rx")) && grants.contains(&grant("/etc", "rx")));
    assert!(!grants.contains(&grant("/usr", "rw")));
    // …but the state directory and the API file systems,
    assert!(grants.contains(&grant("/var/lib/unbound", "rw")));
    assert!(grants.contains(&grant("/proc", "rw")));
    // PrivateDevices=yes: only the basic devices that exist,
    assert!(
        grants.contains(&grant("/dev/null", "rw")) && grants.contains(&grant("/dev/urandom", "rw"))
    );
    assert!(!grants.iter().any(|(path, _)| path == "/dev"));
    // ProtectKernelTunables=yes: /sys read-only; ProtectHome=yes: no homes.
    assert!(grants.contains(&grant("/sys", "rx")) && !grants.contains(&grant("/sys", "rw")));
    assert!(
        !grants
            .iter()
            .any(|(path, _)| path == "/home" || path == "/root")
    );
}

#[test]
fn notes_what_the_operator_must_know() {
    let notes = hardened().notes.join("\n");
    assert!(
        notes.contains("PID, IPC, mount and UTS namespaces"),
        "{notes}"
    );
    assert!(
        !notes.contains("mdwe"),
        "MemoryDenyWriteExecute=yes needs no note: {notes}"
    );
    let plain = convert_text("[Service]\nExecStart=/usr/bin/d\n").unwrap();
    let notes = plain.notes.join("\n");
    assert!(
        notes.contains("runs as root with every capability"),
        "{notes}"
    );
    assert!(notes.contains("\"mdwe\": false"), "{notes}");
    assert!(notes.contains("REVIEW: the spec sets allowRoot"), "{notes}");
    let hardened = hardened().notes.join("\n");
    assert!(!hardened.contains("allowRoot"), "{hardened}");
}

#[test]
fn a_minimal_unit_converts_without_landlock() {
    let spec = convert_text("[Service]\nExecStart=/usr/bin/d --x\n")
        .unwrap()
        .spec;
    assert!(spec.get("landlock").is_none());
    assert!(spec.get("cgroup").is_none());
    assert!(spec.get("creds").is_none());
    assert_eq!(spec["allowRoot"], json!(true));
    assert_eq!(
        spec["seccompPresets"],
        json!({ "sets": ["service"], "allow": [] })
    );
}

#[test]
fn landlock_needs_the_tcp_ports_when_tcp_is_allowed() {
    let unit = "[Service]\nExecStart=/d\nProtectSystem=strict\n";
    let err = convert_text(unit).unwrap_err();
    assert!(err.contains("--bind-tcp and --connect-tcp"), "{err}");
    // A daemon without TCP sockets needs none.
    let unix_only = format!("{unit}RestrictAddressFamilies=AF_UNIX\n");
    let spec = convert_text(&unix_only).unwrap().spec;
    assert_eq!(spec["landlock"]["bindTcp"], json!([]));
    // SocketBindAllow= names the ports bound.
    let listed = format!(
        "{unit}SocketBindDeny=any\nSocketBindAllow=tcp:8080-8081\nSocketBindAllow=udp:53\n"
    );
    let err = convert_text(&listed).unwrap_err();
    assert!(err.contains("pass --connect-tcp ("), "{err}");
    let options = Options {
        connect_tcp: Some(Vec::new()),
        ..Options::default()
    };
    let spec = convert_with(&listed, None, &options).unwrap().spec;
    assert_eq!(spec["landlock"]["bindTcp"], json!([8080, 8081]));
}

#[test]
fn refuses_what_billet_cannot_enforce_unless_ignored() {
    let unit = "[Service]\nExecStart=/d\nPrivateUsers=yes\nDynamicUser=yes\nFrobnicate=1\n";
    let err = convert_text(unit).unwrap_err();
    for key in ["PrivateUsers=", "DynamicUser=", "Frobnicate="] {
        assert!(err.contains(key), "{key} in {err}");
    }
    let options = Options {
        ignore: vec![
            "PrivateUsers".into(),
            "DynamicUser".into(),
            "Frobnicate".into(),
        ],
        ..Options::default()
    };
    let notes = convert_with(unit, None, &options).unwrap().notes.join("\n");
    assert!(
        notes.contains("PrivateUsers= is left out (--ignore)"),
        "{notes}"
    );
}

#[test]
fn refuses_system_call_filters_the_presets_cannot_match() {
    for (filter, refused) in [
        ("SystemCallFilter=@system-service @mount", "allows @mount"),
        ("SystemCallFilter=~@ipc", "denies @ipc"),
        ("SystemCallFilter=~read", "denies read"),
    ] {
        let err = convert_text(&format!("[Service]\nExecStart=/d\n{filter}\n")).unwrap_err();
        assert!(err.contains(refused), "{filter}: {err}");
    }
    // Denying what no preset allows is already enforced; named calls are allowed.
    let spec = convert_text(
        "[Service]\nExecStart=/d\nSystemCallFilter=@system-service @clock mlock:EPERM\n\
         SystemCallFilter=~@mount @debug ptrace\n",
    )
    .unwrap()
    .spec;
    assert_eq!(
        spec["seccompPresets"],
        json!({ "sets": ["clock", "service"], "allow": ["mlock"] })
    ); // Calls the sets allow with conditions are not named again.
    let spec = convert_text(
        "[Service]\nExecStart=/d\nSystemCallFilter=@system-service socket clone3 read\n",
    )
    .unwrap()
    .spec;
    assert_eq!(spec["seccompPresets"]["allow"], json!([]));
}

#[test]
fn refuses_commands_that_escape_the_sandbox() {
    for exec in ["+/d", "!/d", "@/d argv0", "/a\nExecStart=/b"] {
        let unit = format!("[Service]\nExecStart={exec}\n");
        assert!(convert_text(&unit).is_err(), "{exec}");
    }
    // `-` (ignore failure) and an ExecStart= reset are fine.
    let spec = convert_text("[Service]\nExecStart=/a\nExecStart=\nExecStart=-/b x\n");
    assert_eq!(spec.unwrap().command, ["/b", "x"]);
}

#[test]
fn refuses_specifiers() {
    let err = convert_text("[Service]\nExecStart=/d --name %i\n").unwrap_err();
    assert!(err.contains("specifiers"), "{err}");
    for literal in ["50%", "100%%", "a%%b", ""] {
        assert!(!has_specifier(literal), "{literal}");
    }
    for specifier in ["%i", "--name=%n", "%%%i"] {
        assert!(has_specifier(specifier), "{specifier}");
    }
}

#[test]
fn a_root_daemon_keeps_its_bounding_set() {
    let spec = convert_text(
        "[Service]\nExecStart=/d\nCapabilityBoundingSet=CAP_NET_ADMIN cap_net_raw\nSecureBits=noroot-locked\n",
    )
    .unwrap()
    .spec;
    assert_eq!(
        spec["creds"],
        json!({ "caps": ["net_admin", "net_raw"], "securebits": ["noroot_locked"] })
    );
    assert_eq!(spec["allowRoot"], json!(true));
}

#[test]
fn reads_users_and_groups_by_name_or_number() {
    let creds = |unit: &str| {
        convert_text(&format!("[Service]\nExecStart=/d\n{unit}")).map(|c| c.spec["creds"].clone())
    };
    assert_eq!(creds("User=unbound\nGroup=net\n").unwrap()["gid"], json!(7));
    assert_eq!(creds("User=500\nGroup=600\n").unwrap()["uid"], json!(500));
    assert!(creds("User=nobody-here\n").is_err());
    assert!(
        creds("User=500\n").is_err(),
        "a numeric user unknown to the host needs Group="
    );
}

#[test]
fn converts_process_settings() {
    let spec = convert_text(
        "[Service]\nExecStart=/d\nEnvironment=\"A=1 2\" PATH=/bin\nWorkingDirectory=/srv\nUMask=0027\n\
         OOMScoreAdjust=-500\nLimitMEMLOCK=64K\nLimitNPROC=infinity\nCPUQuota=50%\nCPUWeight=200\nAllowedCPUs=0-1 3\n",
    )
    .unwrap()
    .spec;
    assert_eq!(spec["env"], json!({ "A": "1 2", "PATH": "/bin" }));
    assert_eq!(spec["cwd"], json!("/srv"));
    assert_eq!(spec["umask"], json!(0o027));
    assert_eq!(spec["oomScoreAdj"], json!(-500));
    assert_eq!(
        spec["rlimits"],
        json!({ "memlock": 65_536, "nproc": u64::MAX })
    );
    assert_eq!(
        spec["cgroup"],
        json!({ "name": "unbound", "cpuQuotaPercent": 50, "cpuWeight": 200, "cpus": "0-1,3" })
    );
}

#[test]
fn converts_a_socket_unit() {
    let socket = "[Socket]\nListenDatagram=0.0.0.0:67\nBindToDevice=lan0\nBroadcast=yes\n\
                  FileDescriptorName=dhcp\n";
    let spec = convert_with(
        "[Service]\nExecStart=/d\n",
        Some(socket),
        &Options::default(),
    )
    .unwrap()
    .spec;
    assert_eq!(
        spec["sockets"],
        json!([{
            "name": "dhcp", "protocol": "udp", "address": "0.0.0.0:67",
            "reuseAddr": false, "device": "lan0", "broadcast": true,
        }])
    );
    let two = "[Socket]\nListenStream=53\nListenDatagram=[::]:53\n";
    let spec = convert_with("[Service]\nExecStart=/d\n", Some(two), &Options::default())
        .unwrap()
        .spec;
    let names: Vec<&str> = spec["sockets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["unbound.socket-1", "unbound.socket-2"]);
    assert_eq!(spec["sockets"][0]["address"], json!("[::]:53"));
    for refused in [
        "[Socket]\nListenStream=/run/d.sock\n",
        "[Socket]\nListenStream=80\nAccept=yes\n",
        "[Socket]\nListenFIFO=/run/fifo\n",
    ] {
        let result = convert_with(
            "[Service]\nExecStart=/d\n",
            Some(refused),
            &Options::default(),
        );
        assert!(result.is_err(), "{refused}");
    }
}

#[test]
fn parses_amounts() {
    assert_eq!(amount("K", "512", true), Ok(512));
    assert_eq!(amount("K", "2G", true), Ok(2 << 30));
    assert_eq!(amount("K", "infinity", false), Ok(u64::MAX));
    assert!(amount("K", "2G", false).is_err());
    assert!(amount("K", "16E", true).is_err(), "overflow");
    assert!(amount("K", "50%", true).is_err());
}

#[test]
fn names_cgroups_and_quotes_command_lines() {
    assert_eq!(cgroup_name("Node_Exporter"), "node-exporter");
    assert_eq!(
        shell_line(&[
            "/d".into(),
            "--x=1".into(),
            "two words".into(),
            "it's".into()
        ]),
        r"/d --x=1 'two words' 'it'\''s'"
    );
}

/// Each group billet treats as denied anyway shares no call with `service`.
#[test]
fn denied_groups_share_no_call_with_the_service_preset() {
    // Representative members of each group, from systemd's seccomp-util.c.
    let members = [
        ("@aio", "io_setup"),
        ("@chown", "fchownat"),
        ("@clock", "clock_settime"),
        ("@cpu-emulation", "modify_ldt"),
        ("@debug", "ptrace"),
        ("@keyring", "keyctl"),
        ("@memlock", "mlock"),
        ("@module", "init_module"),
        ("@mount", "mount"),
        ("@obsolete", "uselib"),
        ("@pkey", "pkey_alloc"),
        ("@privileged", "setuid"),
        ("@raw-io", "iopl"),
        ("@reboot", "reboot"),
        ("@resources", "setrlimit"),
        ("@setuid", "setresuid"),
        ("@swap", "swapon"),
    ];
    let (_, allowed) = preset_syscalls(&json!({ "sets": ["service"] })).unwrap();
    assert_eq!(members.len(), DENIED_ANYWAY.len());
    for (group, call) in members {
        assert!(DENIED_ANYWAY.contains(&group), "{group}");
        assert!(!allowed.contains(call), "service allows {call} of {group}");
    }
}

fn ignoring(key: &str) -> Options {
    Options {
        ignore: vec![key.into()],
        ..Options::default()
    }
}

#[test]
fn converts_a_private_tmp() {
    for (value, private) in [("yes", true), ("disconnected", true), ("no", false)] {
        let unit = format!("[Service]\nExecStart=/d\nPrivateTmp={value}\n");
        let spec = convert_text(&unit).unwrap().spec;
        let expected = private.then_some(&Value::Bool(true));
        assert_eq!(spec["namespaces"].get("privateTmp"), expected, "{value}");
        assert!(spec.get("landlock").is_none(), "{value}");
    }
    assert!(convert_text("[Service]\nExecStart=/d\nPrivateTmp=maybe\n").is_err());
}

#[test]
fn a_private_tmp_is_writable_unless_the_unit_restricts_it() {
    let strict = "[Service]\nExecStart=/d\nProtectSystem=strict\nRestrictAddressFamilies=AF_UNIX\n";
    let writable = grant("/tmp", "rw");
    let shared = convert_text(strict).unwrap().spec;
    assert!(!grants(&shared).contains(&writable));
    let private = format!("{strict}PrivateTmp=yes\n");
    assert!(grants(&convert_text(&private).unwrap().spec).contains(&writable));
    let read_only = format!("{private}ReadOnlyPaths=/tmp\n");
    assert!(!grants(&convert_text(&read_only).unwrap().spec).contains(&writable));
}

#[test]
fn refuses_a_private_tmp_that_would_leave_var_tmp_shared() {
    let unit = "[Service]\nExecStart=/d\nPrivateTmp=yes\n";
    let mut host = FakeHost::standard();
    host.links.insert("/var/tmp".into(), "/srv/tmp".into());
    let err = convert_on(&host, unit, None, &Options::default()).unwrap_err();
    assert!(err.contains("/var/tmp is a symlink to /srv/tmp"), "{err}");
    let spec = convert_on(&host, unit, None, &ignoring("PrivateTmp"))
        .unwrap()
        .spec;
    assert_eq!(spec["namespaces"].get("privateTmp"), None);
    host.links.insert("/var/tmp".into(), "/tmp".into());
    let spec = convert_on(&host, unit, None, &Options::default())
        .unwrap()
        .spec;
    assert_eq!(spec["namespaces"]["privateTmp"], true);
}

#[test]
fn converts_environment_files() {
    let conversion = convert_text(
        "[Service]\nExecStart=/d\nEnvironmentFile=/old\nEnvironmentFile=\n\
         EnvironmentFile=/etc/default/d\nEnvironmentFile=-/etc/default/d.local\n",
    )
    .unwrap();
    assert_eq!(
        conversion.spec["envFiles"],
        json!(["/etc/default/d", "-/etc/default/d.local"])
    );
    let notes = conversion.notes.join("\n");
    assert!(notes.contains("the spec's PATH overrides"), "{notes}");
}

#[test]
fn refuses_environment_files_it_cannot_match_exactly() {
    for (settings, reason) in [
        (
            "Environment=A=1\nEnvironmentFile=/etc/d",
            "overrides Environment=",
        ),
        ("EnvironmentFile=/etc/d/*.env", "wildcards"),
        ("EnvironmentFile=-/etc/%p", "specifiers"),
    ] {
        let unit = format!("[Service]\nExecStart=/d\n{settings}\n");
        let err = convert_text(&unit).unwrap_err();
        assert!(err.contains(reason), "{settings}: {err}");
        let spec = convert_with(&unit, None, &ignoring("EnvironmentFile"))
            .unwrap()
            .spec;
        assert!(spec.get("envFiles").is_none(), "{settings}");
    }
    let relative = "[Service]\nExecStart=/d\nEnvironmentFile=etc/d\n";
    assert!(convert_text(relative).is_err());
}
