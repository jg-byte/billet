// SPDX-License-Identifier: Apache-2.0

//! `billet import`: convert a systemd service unit, and its socket unit, into a
//! billet spec.
//!
//! Each setting of the service is translated, already enforced by billet,
//! without bearing on confinement, or refused. A security setting billet cannot
//! enforce stops the conversion unless `--ignore` names it, so the spec never
//! quietly promises less than the unit did. The spec is then checked as
//! `--check-spec` would check it, for every architecture, before it is printed.

mod paths;
mod unit;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};

use crate::cli::ImportArgs;
use crate::envfile::EnvFile;
use crate::error::{Error, Result};
use crate::seccomp::presets::Presets;
use crate::seccomp::profile::LinuxSeccompAction;
use crate::seccomp::{Abi, Arch};
use crate::spec;
use paths::{ALL, Host, NONE, READ, System, Tree};
use unit::{Unit, boolean, words};

const SERVICE: &str = "Service";
const SOCKET: &str = "Socket";

/// systemd's `PATH` for services, which billet sets unless the unit does.
const SYSTEMD_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin";

/// Settings `convert` reads. Each is checked where it is translated.
const TRANSLATED: [&str; 42] = [
    "ExecStart",
    "Type",
    "User",
    "Group",
    "CapabilityBoundingSet",
    "AmbientCapabilities",
    "NoNewPrivileges",
    "SecureBits",
    "Environment",
    "EnvironmentFile",
    "WorkingDirectory",
    "UMask",
    "OOMScoreAdjust",
    "MemoryMax",
    "MemoryHigh",
    "TasksMax",
    "CPUQuota",
    "CPUWeight",
    "AllowedCPUs",
    "MemoryDenyWriteExecute",
    "PrivateNetwork",
    "PrivateTmp",
    "ProtectProc",
    "SystemCallFilter",
    "SystemCallErrorNumber",
    "RestrictAddressFamilies",
    "ProtectSystem",
    "ProtectHome",
    "PrivateDevices",
    "ProtectKernelTunables",
    "ProtectKernelLogs",
    "ProtectControlGroups",
    "ReadWritePaths",
    "ReadOnlyPaths",
    "InaccessiblePaths",
    "StateDirectory",
    "RuntimeDirectory",
    "CacheDirectory",
    "LogsDirectory",
    "ConfigurationDirectory",
    "SocketBindAllow",
    "SocketBindDeny",
];

/// `Limit*=` settings and their `rlimits` fields; `true` for sizes in bytes.
const RLIMITS: [(&str, &str, bool); 9] = [
    ("LimitNOFILE", "nofile", false),
    ("LimitNPROC", "nproc", false),
    ("LimitFSIZE", "fsize", true),
    ("LimitMEMLOCK", "memlock", true),
    ("LimitCPU", "cpu", false),
    ("LimitAS", "as", true),
    ("LimitSTACK", "stack", true),
    ("LimitRTPRIO", "rtprio", false),
    ("LimitMSGQUEUE", "msgqueue", true),
];

/// `SystemCallFilter=` groups whose calls `service` allows, or a part of them.
const WITHIN_SERVICE: [&str; 11] = [
    "@system-service",
    "@default",
    "@basic-io",
    "@file-system",
    "@io-event",
    "@network-io",
    "@process",
    "@signal",
    "@sync",
    "@timer",
    "@sandbox",
];

/// `SystemCallFilter=~` groups of which `service` allows no call, so denying
/// them is already enforced (checked against systemd's tables in the tests).
const DENIED_ANYWAY: [&str; 17] = [
    "@aio",
    "@chown",
    "@clock",
    "@cpu-emulation",
    "@debug",
    "@keyring",
    "@memlock",
    "@module",
    "@mount",
    "@obsolete",
    "@pkey",
    "@privileged",
    "@raw-io",
    "@reboot",
    "@resources",
    "@setuid",
    "@swap",
];

/// systemd's `*Directory=` settings: where each puts its directories, and the
/// access the service gets there.
const DIRECTORIES: [(&str, &str, u8); 5] = [
    ("StateDirectory", "/var/lib", ALL),
    ("RuntimeDirectory", "/run", ALL),
    ("CacheDirectory", "/var/cache", ALL),
    ("LogsDirectory", "/var/log", ALL),
    ("ConfigurationDirectory", "/etc", READ),
];

/// The devices `PrivateDevices=yes` leaves in `/dev`.
const PRIVATE_DEVICES: [&str; 9] = [
    "/dev/null",
    "/dev/zero",
    "/dev/full",
    "/dev/random",
    "/dev/urandom",
    "/dev/tty",
    "/dev/ptmx",
    "/dev/pts",
    "/dev/shm",
];

/// Settings billet enforces whatever the unit says. `LockPersonality=`:
/// `personality` is forbidden; `ProtectKernelModules=`, `KeyringMode=` and
/// `RestrictNamespaces=`: so are module, keyring and namespace calls;
/// `ProtectClock=`, `ProtectHostname=`, `RestrictRealtime=`: no preset allows the
/// calls without `clock`, and real-time priority is 0; `RestrictSUIDSGID=`:
/// `no_new_privs` voids set-user-ID bits; `LimitCORE=`, `CoredumpFilter=`: no
/// core dumps.
const COVERED: &str = "LockPersonality ProtectKernelModules ProtectClock ProtectHostname
RestrictSUIDSGID RestrictRealtime RestrictNamespaces KeyringMode SystemCallArchitectures
CoredumpFilter LimitCORE";

/// Settings with no bearing on confinement: the supervisor's business.
const IGNORED: &str = "Description Restart RestartSec RestartSteps RestartMaxDelaySec
RestartMode RestartPreventExitStatus RestartForceExitStatus SuccessExitStatus TimeoutSec
TimeoutStartSec TimeoutStopSec TimeoutAbortSec TimeoutStartFailureMode TimeoutStopFailureMode
WatchdogSec WatchdogSignal RuntimeMaxSec RuntimeRandomizedExtraSec KillMode KillSignal
RestartKillSignal FinalKillSignal SendSIGKILL SendSIGHUP RemainAfterExit PIDFile BusName
GuessMainPID NotifyAccess ExitType ReloadSignal StandardInput StandardOutput StandardError
SyslogIdentifier SyslogFacility SyslogLevel SyslogLevelPrefix LogLevelMax LogExtraFields
LogRateLimitIntervalSec LogRateLimitBurst TTYPath TTYReset TTYVHangup TTYVTDisallocate
UtmpIdentifier UtmpMode FileDescriptorStoreMax FileDescriptorStorePreserve Sockets OOMPolicy
Slice StateDirectoryMode RuntimeDirectoryMode CacheDirectoryMode LogsDirectoryMode
ConfigurationDirectoryMode RuntimeDirectoryPreserve IgnoreSIGPIPE SystemCallLog RemoveIPC
IPAccounting MemoryAccounting CPUAccounting TasksAccounting IOAccounting";

/// Commands besides `ExecStart=`, which billet does not run.
const OTHER_COMMANDS: &str =
    "ExecStartPre ExecStartPost ExecCondition ExecReload ExecStop ExecStopPost";

/// Resource settings billet does not apply, which confine nothing.
const SCHEDULING: &str = "Nice IOSchedulingClass IOSchedulingPriority CPUSchedulingPolicy
CPUSchedulingPriority CPUSchedulingResetOnFork CPUAffinity NUMAPolicy NUMAMask MemoryLow
MemoryMin MemorySwapMax MemoryZSwapMax IOWeight IODeviceWeight IOReadBandwidthMax
IOWriteBandwidthMax IOReadIOPSMax IOWriteIOPSMax StartupCPUWeight StartupIOWeight
CPUQuotaPeriodSec Delegate";

/// Security settings with no billet equivalent.
const UNSUPPORTED: &str = "PrivateUsers PrivateMounts PrivateIPC PrivatePIDs
TemporaryFileSystem BindPaths BindReadOnlyPaths RootDirectory RootImage MountImages
ExtensionImages ExtensionDirectories MountAPIVFS MountFlags ProcSubset ExecPaths NoExecPaths
IPAddressAllow IPAddressDeny IPIngressFilterPath IPEgressFilterPath RestrictNetworkInterfaces
NetworkNamespacePath IPCNamespacePath RestrictFileSystems DeviceAllow DevicePolicy OpenFile";

const CREDENTIALS: &str = "LoadCredential LoadCredentialEncrypted SetCredential
SetCredentialEncrypted ImportCredential";

const LABELS: &str = "SELinuxContext AppArmorProfile SmackProcessLabel";

const INHERITED_ENVIRONMENT: &str = "PassEnvironment UnsetEnvironment";

fn listed(list: &str, key: &str) -> bool {
    list.split_ascii_whitespace().any(|name| name == key)
}

/// Whether `value` holds a systemd specifier such as `%i`: a `%` followed by
/// another character. `%%` is a literal `%`, and so is a trailing `%`.
fn has_specifier(value: &str) -> bool {
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c == '%' && chars.next().is_some_and(|next| next != '%') {
            return true;
        }
    }
    false
}

/// What happens to a `[Service]` setting that `convert` does not read.
enum Kind {
    /// billet enforces it whatever the unit says, or it confines nothing.
    Accepted,
    /// Not applied, which the person running the daemon should know.
    Noted(&'static str),
    /// A security setting billet cannot enforce.
    Refused(&'static str),
}

fn classify(key: &str) -> Kind {
    if listed(COVERED, key) || listed(IGNORED, key) {
        Kind::Accepted
    } else if listed(OTHER_COMMANDS, key) {
        Kind::Noted(
            "billet runs only ExecStart=: run the other commands from the service's run or finish script",
        )
    } else if listed(SCHEDULING, key) {
        Kind::Noted("billet applies no scheduling, NUMA, swap or I/O settings")
    } else if listed(UNSUPPORTED, key) {
        Kind::Refused("billet has no equivalent")
    } else if key == "SupplementaryGroups" {
        Kind::Refused("billet drops every supplementary group")
    } else if key == "DynamicUser" {
        Kind::Refused("billet needs a fixed user: create one and name it in User=")
    } else if listed(CREDENTIALS, key) {
        Kind::Refused("billet does not pass credentials to the daemon")
    } else if listed(LABELS, key) {
        Kind::Refused("billet does not set security labels")
    } else if listed(INHERITED_ENVIRONMENT, key) {
        Kind::Refused(
            "the daemon gets only the variables in Environment= or EnvironmentFile=: set them there",
        )
    } else if key == "Personality" {
        Kind::Refused("billet forbids changing the execution domain")
    } else if key.starts_with("Limit") {
        Kind::Refused("billet does not set this resource limit")
    } else {
        Kind::Refused("billet import does not know this setting")
    }
}

/// What `billet import` needs besides the unit files.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// TCP ports the daemon binds itself, for Landlock.
    pub bind_tcp: Option<Vec<u16>>,
    /// TCP ports the daemon connects to, for Landlock.
    pub connect_tcp: Option<Vec<u16>>,
    /// Settings to leave out although billet cannot enforce them.
    pub ignore: Vec<String>,
}

/// The unit files to convert.
pub(crate) struct Units<'a> {
    pub service: &'a Unit,
    pub socket: Option<&'a Unit>,
    /// The service's name, such as `unbound` for `unbound.service`.
    pub name: &'a str,
}

/// A converted unit.
#[derive(Clone, Debug, PartialEq)]
pub struct Conversion {
    /// The spec, already checked for every architecture.
    pub spec: Value,
    /// The daemon's command line, from `ExecStart=`.
    pub command: Vec<String>,
    /// What the person running the daemon should know.
    pub notes: Vec<String>,
}

struct Converter<'a> {
    unit: &'a Unit,
    host: &'a dyn Host,
    options: &'a Options,
    notes: Vec<String>,
    refused: Vec<String>,
}

/// Convert `units` into a spec, reading users, groups and directories from `host`.
pub(crate) fn convert(
    units: &Units<'_>,
    host: &dyn Host,
    options: &Options,
) -> std::result::Result<Conversion, String> {
    let mut c = Converter {
        unit: units.service,
        host,
        options,
        notes: Vec::new(),
        refused: Vec::new(),
    };
    c.check_settings();
    let command = c.command()?;
    c.service_type();
    let mut spec = Map::new();
    let namespaces = c.namespaces()?;
    let private_tmp = namespaces.get("privateTmp").is_some();
    spec.insert("namespaces".into(), namespaces);
    if let Some(cgroup) = c.cgroup(units.name)? {
        spec.insert("cgroup".into(), cgroup);
    }
    let creds = c.creds()?;
    // A root unit says root explicitly, as billet requires of a root launch.
    if creds
        .as_ref()
        .is_none_or(|creds| creds.get("uid").is_none())
    {
        spec.insert("allowRoot".into(), true.into());
        c.note(
            "REVIEW: the spec sets allowRoot, so the daemon keeps root's identity: \
             set User= in the unit, or uid and gid in the spec, to run it as a service account",
        );
    }
    if let Some(creds) = creds {
        spec.insert("creds".into(), creds);
    }
    let (presets, tcp) = c.seccomp()?;
    spec.insert("seccompPresets".into(), presets);
    if let Some(landlock) = c.landlock(tcp, private_tmp)? {
        spec.insert("landlock".into(), landlock);
    }
    c.environment(&mut spec)?;
    c.process(&mut spec)?;
    if let Some(socket) = units.socket {
        let sockets = c.sockets(socket, &format!("{}.socket", units.name))?;
        spec.insert("sockets".into(), sockets);
    }
    if !c.refused.is_empty() {
        return Err(format!(
            "billet cannot enforce these settings:\n  {}\nChange the unit, or pass --ignore SETTING \
             for each to leave it out.",
            c.refused.join("\n  ")
        ));
    }
    let spec = Value::Object(spec);
    check(&spec)?;
    Ok(Conversion {
        spec,
        command,
        notes: c.notes,
    })
}

/// Refuse anything billet itself would refuse, for every architecture.
fn check(spec: &Value) -> std::result::Result<(), String> {
    for arch in Arch::ALL {
        let raw: spec::RawSpec = serde_json::from_value(spec.clone())
            .map_err(|e| format!("the converted spec does not parse: {e}"))?;
        spec::compile(raw, Path::new("converted spec"), Abi::of(arch))
            .map_err(|e| format!("the converted spec is invalid on {}: {e}", arch.name()))?;
    }
    Ok(())
}

impl Converter<'_> {
    fn note(&mut self, note: impl Into<String>) {
        let note = note.into();
        if !self.notes.contains(&note) {
            self.notes.push(note);
        }
    }

    /// A setting billet cannot enforce: refused, unless `--ignore` names it.
    fn refuse(&mut self, key: &str, reason: &str) {
        if self.options.ignore.iter().any(|ignored| ignored == key) {
            self.note(format!("{key}= is left out (--ignore): {reason}"));
        } else {
            let refusal = format!("{key}=: {reason}");
            if !self.refused.contains(&refusal) {
                self.refused.push(refusal);
            }
        }
    }

    fn check_settings(&mut self) {
        let unit = self.unit;
        for setting in &unit.settings {
            let section = setting.section.as_str();
            if matches!(section, "Unit" | "Install") || section.starts_with("X-") {
                continue;
            }
            let key = setting.key.as_str();
            if section != SERVICE {
                self.refuse(&format!("[{section}] {key}"), "not a service setting");
            } else if TRANSLATED.contains(&key) || RLIMITS.iter().any(|(k, _, _)| *k == key) {
                if has_specifier(&setting.value) {
                    self.refuse(
                        key,
                        "specifiers such as %i are not expanded: write the value out",
                    );
                }
            } else {
                match classify(key) {
                    Kind::Accepted => {}
                    Kind::Noted(why) => self.note(format!("{key}= is not applied: {why}")),
                    Kind::Refused(why) => self.refuse(key, why),
                }
            }
        }
    }

    /// The daemon's command line.
    fn command(&mut self) -> std::result::Result<Vec<String>, String> {
        let mut lines = Vec::new();
        for value in self.unit.values(SERVICE, "ExecStart") {
            if value.is_empty() {
                lines.clear();
            } else {
                lines.push(value);
            }
        }
        let [line] = lines.as_slice() else {
            return Err(format!(
                "ExecStart=: billet runs one command, and the unit has {}",
                lines.len()
            ));
        };
        let prefix: String = line.chars().take_while(|c| "@-:+!|".contains(*c)).collect();
        if prefix.contains(['+', '!']) {
            return Err("ExecStart=+ and ! run the daemon outside the sandbox".into());
        }
        if prefix.contains(['@', '|']) {
            return Err(
                "ExecStart=@ and | change how the command is run; billet runs it as is".into(),
            );
        }
        let command = words(&line[prefix.len()..])?;
        if command.iter().any(|word| word.contains('$')) && !prefix.contains(':') {
            self.note(
                "ExecStart= refers to environment variables, which billet does not expand: \
                 expand them in the run script",
            );
        }
        Ok(command)
    }

    fn service_type(&mut self) {
        let note = match self.unit.last(SERVICE, "Type") {
            Some("forking") => {
                "Type=forking: run the daemon in the foreground (drop its daemonize option)"
            }
            Some("notify" | "notify-reload") => {
                "Type=notify: the daemon may wait for NOTIFY_SOCKET, which billet does not set"
            }
            Some("dbus") => "Type=dbus: start the daemon after the D-Bus system bus",
            Some("oneshot") => "Type=oneshot: run it as a oneshot of your supervisor",
            _ => return,
        };
        self.note(note);
    }

    fn namespaces(&mut self) -> std::result::Result<Value, String> {
        let mut ns = Map::new();
        if self.unit.flag(SERVICE, "PrivateNetwork")? == Some(true) {
            ns.insert("netLoopback".into(), true.into());
        }
        if self.private_tmp()? {
            ns.insert("privateTmp".into(), true.into());
            self.note(
                "PrivateTmp= becomes empty /tmp and /var/tmp directories held in memory, \
                 which counts towards MemoryMax=",
            );
        }
        match self.unit.last(SERVICE, "ProtectProc") {
            None | Some("default") => {}
            Some("invisible" | "noaccess" | "ptraceable") => {
                ns.insert("mountProc".into(), true.into());
                self.note(
                    "ProtectProc= becomes a private /proc: the daemon sees only its own processes",
                );
            }
            Some(other) => return Err(format!("ProtectProc={other}: unknown value")),
        }
        self.note(
            "billet adds PID, IPC, mount and UTS namespaces (\"namespaces\"); with them, \
             billet --debug explains a seccomp kill",
        );
        Ok(Value::Object(ns))
    }

    /// Whether `PrivateTmp=` asks for a private `/tmp` that billet can give.
    /// billet leaves a symlinked `/var/tmp` alone, so its target would stay
    /// shared unless that is the private `/tmp`.
    fn private_tmp(&mut self) -> std::result::Result<bool, String> {
        let private = match self.unit.last(SERVICE, "PrivateTmp") {
            None => false,
            Some("disconnected") => true,
            Some(value) => {
                boolean(value).ok_or_else(|| format!("PrivateTmp={value}: unknown value"))?
            }
        };
        if !private {
            return Ok(false);
        }
        let shared = self
            .host
            .canonical(Path::new("/var/tmp"))
            .filter(|real| real != Path::new("/var/tmp") && real != Path::new("/tmp"));
        if let Some(real) = shared {
            self.refuse(
                "PrivateTmp",
                &format!(
                    "/var/tmp is a symlink to {}, which billet would leave shared",
                    real.display()
                ),
            );
            return Ok(false);
        }
        Ok(true)
    }

    fn cgroup(&mut self, name: &str) -> std::result::Result<Option<Value>, String> {
        let unit = self.unit;
        let mut cg = Map::new();
        for (key, field) in [("MemoryMax", "memoryMax"), ("MemoryHigh", "memoryHigh")] {
            if let Some(bytes) = unit
                .last(SERVICE, key)
                .map(|v| amount(key, v, true))
                .transpose()?
                && bytes != u64::MAX
            {
                cg.insert(field.into(), bytes.into());
            }
        }
        if let Some(tasks) = unit.last(SERVICE, "TasksMax")
            && tasks != "infinity"
        {
            let tasks: u32 = tasks
                .parse()
                .map_err(|_| format!("TasksMax={tasks}: billet needs a number of tasks"))?;
            cg.insert("pidsMax".into(), tasks.into());
        }
        if let Some(quota) = unit.last(SERVICE, "CPUQuota") {
            let percent: u32 = quota
                .strip_suffix('%')
                .and_then(|p| p.parse().ok())
                .ok_or_else(|| format!("CPUQuota={quota}: billet needs a whole percentage"))?;
            cg.insert("cpuQuotaPercent".into(), percent.into());
        }
        if let Some(weight) = unit.last(SERVICE, "CPUWeight") {
            let weight: u16 = weight
                .parse()
                .map_err(|_| format!("CPUWeight={weight}: billet needs a number"))?;
            cg.insert("cpuWeight".into(), weight.into());
        }
        let cpus = unit.list(SERVICE, "AllowedCPUs")?;
        if !cpus.is_empty() {
            cg.insert("cpus".into(), cpus.join(",").into());
        }
        if cg.is_empty() {
            return Ok(None);
        }
        cg.insert("name".into(), name.into());
        Ok(Some(Value::Object(cg)))
    }

    /// The user's ID and group, or `None` for root (the spec then sets `allowRoot`).
    fn ids(&self, user: &str) -> std::result::Result<Option<(u32, u32)>, String> {
        let passwd = self.host.read(Path::new("/etc/passwd")).unwrap_or_default();
        let entry: Option<Vec<&str>> = passwd
            .lines()
            .map(|line| line.split(':').collect::<Vec<_>>())
            .find(|fields| fields.len() >= 4 && (fields[0] == user || fields[2] == user));
        let id = match user.parse::<u32>() {
            Ok(id) => id,
            Err(_) => entry
                .as_ref()
                .and_then(|fields| fields[2].parse().ok())
                .ok_or_else(|| {
                    format!("User={user}: not in this host's /etc/passwd; give a number")
                })?,
        };
        if id == 0 {
            return Ok(None);
        }
        let group = match self.unit.last(SERVICE, "Group") {
            Some(group) => self.group_id(group)?,
            None => entry
                .as_ref()
                .and_then(|fields| fields[3].parse().ok())
                .ok_or_else(|| {
                    format!("User={user}: set Group= too, as this host does not know the user")
                })?,
        };
        Ok(Some((id, group)))
    }

    fn group_id(&self, group: &str) -> std::result::Result<u32, String> {
        if let Ok(id) = group.parse() {
            return Ok(id);
        }
        self.host
            .read(Path::new("/etc/group"))
            .unwrap_or_default()
            .lines()
            .map(|line| line.split(':').collect::<Vec<_>>())
            .find(|fields| fields.len() >= 3 && fields[0] == group)
            .and_then(|fields| fields[2].parse().ok())
            .ok_or_else(|| format!("Group={group}: not in this host's /etc/group; give a number"))
    }

    /// A capability set, lowercased without `cap_`; `None` when unset.
    fn caps(&mut self, key: &str) -> std::result::Result<Option<BTreeSet<String>>, String> {
        let unit = self.unit;
        let mut set: Option<BTreeSet<String>> = None;
        for value in unit.values(SERVICE, key) {
            if value.is_empty() {
                set = Some(BTreeSet::new());
            } else if value.starts_with('~') {
                self.refuse(
                    key,
                    "inverted sets (~) are not supported: list what the daemon keeps",
                );
            } else {
                let names = words(value)?.into_iter().map(|cap| {
                    let cap = cap.to_ascii_lowercase();
                    cap.strip_prefix("cap_").unwrap_or(&cap).to_owned()
                });
                set.get_or_insert_with(BTreeSet::new).extend(names);
            }
        }
        Ok(set)
    }

    fn creds(&mut self) -> std::result::Result<Option<Value>, String> {
        let unit = self.unit;
        let ids = unit
            .last(SERVICE, "User")
            .map(|user| self.ids(user))
            .transpose()?
            .flatten();
        let bounding = self.caps("CapabilityBoundingSet")?;
        let ambient = self.caps("AmbientCapabilities")?.unwrap_or_default();
        let mut creds = Map::new();
        if let Some((user, group)) = ids {
            // A non-root daemon keeps only ambient capabilities, within the bound.
            let kept: Vec<String> = match &bounding {
                Some(bound) => ambient.intersection(bound).cloned().collect(),
                None => ambient.into_iter().collect(),
            };
            creds.insert("uid".into(), user.into());
            creds.insert("gid".into(), group.into());
            creds.insert("caps".into(), kept.into());
        } else if let Some(bound) = bounding {
            creds.insert("caps".into(), bound.into_iter().collect::<Vec<_>>().into());
        } else {
            self.note(
                "the daemon runs as root with every capability, as the unit says: \
                 set User= or CapabilityBoundingSet= to drop them",
            );
        }
        let bits = unit.list(SERVICE, "SecureBits")?;
        if !bits.is_empty() {
            let bits: Vec<String> = bits.iter().map(|bit| bit.replace('-', "_")).collect();
            creds.insert("securebits".into(), bits.into());
        }
        if unit.flag(SERVICE, "NoNewPrivileges")? == Some(false) {
            self.note("billet sets no_new_privs although the unit has NoNewPrivileges=no");
        }
        Ok((!creds.is_empty()).then_some(Value::Object(creds)))
    }

    /// `seccompPresets`, and whether they let the daemon open TCP sockets.
    fn seccomp(&mut self) -> std::result::Result<(Value, bool), String> {
        let unit = self.unit;
        let (mut allow_items, mut deny_items) = (Vec::new(), Vec::new());
        for value in unit.values(SERVICE, "SystemCallFilter") {
            if value.is_empty() {
                allow_items.clear();
                deny_items.clear();
            } else if let Some(denied) = value.strip_prefix('~') {
                deny_items.extend(words(denied)?);
            } else {
                allow_items.extend(words(value)?);
            }
        }
        // A trailing `:errno` only changes how systemd refuses the call.
        let bare = |item: &String| item.split(':').next().unwrap_or_default().to_owned();
        let mut sets = BTreeSet::from(["service"]);
        let mut allow = BTreeSet::new();
        for item in allow_items.iter().map(bare) {
            match item.as_str() {
                group if WITHIN_SERVICE.contains(&group) => {}
                "@clock" => {
                    sets.insert("clock");
                }
                group if group.starts_with('@') => self.refuse(
                    "SystemCallFilter",
                    &format!("it allows {group}, for which billet has no preset set"),
                ),
                name => {
                    allow.insert(name.to_owned());
                }
            }
        }
        let families = self.families()?;
        let mut presets = json!({ "sets": sets });
        if let Some(families) = &families {
            presets["socketFamilies"] = json!(families);
        }
        // Calls the sets already decide, which `allow` must not name: some they
        // allow only with conditions (`clone`, `socket`, `prctl`), and `clone3`
        // fails with ENOSYS so libc falls back to the filtered `clone`.
        let (decided, mut allowed) = preset_syscalls(&presets)?;
        allow.retain(|name: &String| !decided.contains(name));
        presets["allow"] = json!(allow);
        allowed.extend(allow);
        for item in deny_items.iter().map(bare) {
            let denied_anyway = DENIED_ANYWAY.contains(&item.as_str())
                && !(item == "@clock" && sets.contains("clock"));
            if !denied_anyway && (item.starts_with('@') || allowed.contains(&item)) {
                self.refuse(
                    "SystemCallFilter",
                    &format!("it denies {item}, which the presets would allow"),
                );
            }
        }
        if let Some(errno) = unit.last(SERVICE, "SystemCallErrorNumber") {
            self.note(format!(
                "SystemCallErrorNumber={errno}: billet kills the daemon for a refused call instead"
            ));
        }
        let tcp = families
            .as_ref()
            .is_none_or(|families| families.contains(&"inet") || families.contains(&"inet6"));
        Ok((presets, tcp))
    }

    /// `socketFamilies` from `RestrictAddressFamilies=`; `None` if unset.
    fn families(&mut self) -> std::result::Result<Option<Vec<&'static str>>, String> {
        let unit = self.unit;
        if unit
            .values(SERVICE, "RestrictAddressFamilies")
            .next()
            .is_none()
        {
            self.note("RestrictAddressFamilies= is unset: the service preset allows only unix, inet and inet6 sockets");
            return Ok(None);
        }
        let items = unit.list(SERVICE, "RestrictAddressFamilies")?;
        if items.is_empty() {
            // Reset to systemd's default: any family.
            return Ok(None);
        }
        if items.first().is_some_and(|first| first.starts_with('~')) {
            self.refuse(
                "RestrictAddressFamilies",
                "denying families (~) is not supported: list the ones the daemon uses",
            );
            return Ok(None);
        }
        let mut families = Vec::new();
        for item in items.iter().filter(|item| *item != "none") {
            match item.as_str() {
                "AF_UNIX" | "AF_LOCAL" => families.push("unix"),
                "AF_INET" => families.push("inet"),
                "AF_INET6" => families.push("inet6"),
                "AF_NETLINK" => families.push("netlink"),
                "AF_PACKET" => families.push("packet"),
                other => self.refuse(
                    "RestrictAddressFamilies",
                    &format!("billet's presets cannot allow {other}"),
                ),
            }
        }
        families.sort_unstable();
        families.dedup();
        Ok(Some(families))
    }

    fn landlock(
        &mut self,
        tcp: bool,
        private_tmp: bool,
    ) -> std::result::Result<Option<Value>, String> {
        let mut tree = Tree::new(ALL);
        self.protect(&mut tree)?;
        if private_tmp {
            // Writable even under ProtectSystem=strict, as systemd has it.
            tree.set(self.host, &["/tmp", "/var/tmp"], ALL);
        }
        self.directories(&mut tree)?;
        for (key, access) in [
            ("ReadWritePaths", ALL),
            ("ReadOnlyPaths", READ),
            ("InaccessiblePaths", NONE),
        ] {
            self.paths(&mut tree, key, access)?;
        }
        let socket_bind = self.socket_bind()?;
        let options = self.options;
        if !tree.restricts()
            && socket_bind.is_none()
            && options.bind_tcp.is_none()
            && options.connect_tcp.is_none()
        {
            return Ok(None);
        }
        let mut missing = Vec::new();
        let mut ports = |given: Option<Vec<u16>>, flag: &'static str| {
            given.unwrap_or_else(|| {
                if tcp {
                    missing.push(flag);
                }
                Vec::new()
            })
        };
        let bind = ports(options.bind_tcp.clone().or(socket_bind), "--bind-tcp");
        let connect = ports(options.connect_tcp.clone(), "--connect-tcp");
        if !missing.is_empty() {
            return Err(format!(
                "Landlock will restrict TCP, and the unit does not say which ports the daemon \
                 binds or connects to: pass {} (comma-separated ports, or none)",
                missing.join(" and ")
            ));
        }
        let (granted, notes) = tree.grants(self.host);
        for note in notes {
            self.note(note);
        }
        let mut grants = Vec::new();
        for (path, access) in granted {
            let path = path
                .to_str()
                .ok_or_else(|| format!("{}: not UTF-8", path.display()))?
                .to_owned();
            let access = if access == READ { "rx" } else { "rw" };
            grants.push(json!({ "path": path, "access": access }));
        }
        Ok(Some(
            json!({ "grants": grants, "bindTcp": bind, "connectTcp": connect }),
        ))
    }

    /// `ProtectSystem=`, `ProtectHome=`, `PrivateDevices=` and `ProtectKernel*=`,
    /// for the paths this host has.
    fn protect(&mut self, tree: &mut Tree) -> std::result::Result<(), String> {
        let (unit, host) = (self.unit, self.host);
        let homes = ["/home", "/root", "/run/user"];
        match unit.last(SERVICE, "ProtectSystem") {
            Some("strict") => {
                tree.base = READ;
                // systemd leaves the API file systems writable unless told otherwise.
                tree.set(host, &["/dev", "/proc", "/sys"], ALL);
            }
            Some("full") => tree.set(host, &["/usr", "/boot", "/efi", "/etc"], READ),
            Some(value) if boolean(value) == Some(true) => {
                tree.set(host, &["/usr", "/boot", "/efi"], READ);
            }
            Some(value) if boolean(value).is_none() => {
                return Err(format!("ProtectSystem={value}: unknown value"));
            }
            _ => {}
        }
        let home = match unit.last(SERVICE, "ProtectHome") {
            Some("read-only") => Some(READ),
            Some("tmpfs") => Some(NONE),
            Some(value) => match boolean(value) {
                Some(true) => Some(NONE),
                Some(false) => None,
                None => return Err(format!("ProtectHome={value}: unknown value")),
            },
            None => None,
        };
        if let Some(access) = home {
            tree.set(host, &homes, access);
        }
        if unit.flag(SERVICE, "PrivateDevices")? == Some(true) {
            tree.set(host, &["/dev"], NONE);
            tree.set(host, &PRIVATE_DEVICES, ALL);
        }
        if unit.flag(SERVICE, "ProtectKernelTunables")? == Some(true) {
            tree.set(host, &["/proc/sys", "/proc/sysrq-trigger", "/sys"], READ);
        }
        if unit.flag(SERVICE, "ProtectControlGroups")? == Some(true) {
            tree.set(host, &["/sys/fs/cgroup"], READ);
        }
        if unit.flag(SERVICE, "ProtectKernelLogs")? == Some(true) {
            tree.set(host, &["/proc/kmsg", "/dev/kmsg"], NONE);
        }
        Ok(())
    }

    /// `StateDirectory=` and the like: systemd creates them, billet does not.
    fn directories(&mut self, tree: &mut Tree) -> std::result::Result<(), String> {
        let unit = self.unit;
        for (key, root, access) in DIRECTORIES {
            for item in unit.list(SERVICE, key)? {
                let name = item.split(':').next().unwrap_or_default();
                if name.is_empty() || name.starts_with('/') || name.split('/').any(|c| c == "..") {
                    return Err(format!("{key}={item}: expected a relative directory name"));
                }
                let path = Path::new(root).join(name);
                let target = self.host.canonical(&path).unwrap_or_else(|| {
                    self.note(format!(
                        "{key}= has systemd create {}: create it, owned by the daemon's user, \
                             before billet starts the daemon",
                        path.display()
                    ));
                    path
                });
                tree.overrides.insert(target, access);
            }
        }
        Ok(())
    }

    /// `ReadWritePaths=`, `ReadOnlyPaths=` or `InaccessiblePaths=`.
    fn paths(&mut self, tree: &mut Tree, key: &str, access: u8) -> std::result::Result<(), String> {
        let unit = self.unit;
        for item in unit.list(SERVICE, key)? {
            let path = item.trim_start_matches(['-', '+']);
            let prefix = &item[..item.len() - path.len()];
            if prefix.contains('+') {
                self.refuse(
                    key,
                    "+ paths are relative to RootDirectory=, which billet does not support",
                );
                continue;
            }
            if !path.starts_with('/') {
                return Err(format!("{key}={item}: expected an absolute path"));
            }
            match self.host.canonical(Path::new(path)) {
                Some(real) => {
                    tree.overrides.insert(real, access);
                }
                // Nothing to hide, or optional (`-`) and absent.
                None if access == NONE || prefix.contains('-') => {}
                None => {
                    self.note(format!(
                        "{key}={path} does not exist on this host: billet will refuse to start until it does"
                    ));
                    tree.overrides.insert(PathBuf::from(path), access);
                }
            }
        }
        Ok(())
    }

    /// The TCP ports `SocketBindAllow=` lists when `SocketBindDeny=any`.
    fn socket_bind(&mut self) -> std::result::Result<Option<Vec<u16>>, String> {
        let unit = self.unit;
        let deny = unit.list(SERVICE, "SocketBindDeny")?;
        if deny.is_empty() {
            return Ok(None);
        }
        if deny != ["any"] {
            self.refuse(
                "SocketBindDeny",
                "billet can only list the ports allowed, not deny some",
            );
            return Ok(None);
        }
        let mut ports = Vec::new();
        for item in unit.list(SERVICE, "SocketBindAllow")? {
            let fields: Vec<&str> = item.split(':').collect();
            let (protocol, range) = match fields[..] {
                [range] => (None, range),
                [protocol @ ("tcp" | "udp"), range] => (Some(protocol), range),
                [_family, range] => (None, range),
                [_family, protocol, range] => (Some(protocol), range),
                _ => return Err(format!("SocketBindAllow={item}: unknown form")),
            };
            if protocol == Some("udp") {
                self.note("SocketBindAllow= UDP ports are not restricted by the spec");
                continue;
            }
            let (low, high) = range.split_once('-').unwrap_or((range, range));
            let port = |p: &str| {
                p.parse::<u16>()
                    .map_err(|_| format!("SocketBindAllow={item}: expected a port or a range"))
            };
            ports.extend(port(low)?..=port(high)?);
        }
        ports.sort_unstable();
        ports.dedup();
        Ok(Some(ports))
    }

    /// `envFiles` from `EnvironmentFile=`. In systemd a file overrides
    /// `Environment=`, and in a spec `env` overrides the files, so a unit with
    /// both has no exact equivalent.
    fn environment_files(
        &mut self,
        has_environment: bool,
    ) -> std::result::Result<Vec<String>, String> {
        const KEY: &str = "EnvironmentFile";
        let unit = self.unit;
        let mut files = Vec::new();
        for value in unit.values(SERVICE, KEY) {
            if value.is_empty() {
                files.clear();
            } else {
                files.push(value);
            }
        }
        if files.is_empty() {
            return Ok(Vec::new());
        }
        if has_environment {
            self.refuse(
                KEY,
                "it overrides Environment= in systemd, but env overrides envFiles in a spec: \
                 keep each variable in only one of them, then add the file to envFiles",
            );
            return Ok(Vec::new());
        }
        let mut converted = Vec::new();
        for file in files {
            // `check_settings` has refused it: left out if ignored.
            if has_specifier(file) {
                continue;
            }
            if file.contains(['*', '?', '[']) {
                self.refuse(
                    KEY,
                    "wildcards are not expanded: list each file in envFiles",
                );
                continue;
            }
            EnvFile::parse(file).map_err(|_| format!("{KEY}={file}: expected an absolute path"))?;
            converted.push(file.to_owned());
        }
        if !converted.is_empty() {
            self.note(
                "EnvironmentFile= becomes envFiles: billet refuses to start if a file is a symlink, \
                 does not belong to root, can be written by others or has a malformed line",
            );
            self.note(
                "REVIEW: the spec's PATH overrides one set in an EnvironmentFile=: \
                 if a file sets PATH, copy it to env",
            );
        }
        Ok(converted)
    }

    fn environment(&mut self, spec: &mut Map<String, Value>) -> std::result::Result<(), String> {
        let mut env = BTreeMap::new();
        for item in self.unit.list(SERVICE, "Environment")? {
            let (name, value) = item
                .split_once('=')
                .ok_or_else(|| format!("Environment={item}: expected NAME=VALUE"))?;
            env.insert(name.to_owned(), value.to_owned());
        }
        let files = self.environment_files(!env.is_empty())?;
        if !files.is_empty() {
            spec.insert("envFiles".into(), files.into());
        }
        env.entry("PATH".to_owned())
            .or_insert_with(|| SYSTEMD_PATH.to_owned());
        spec.insert("clearEnv".into(), true.into());
        spec.insert("env".into(), json!(env));
        Ok(())
    }

    /// `cwd`, `umask`, `oomScoreAdj` and `rlimits`.
    fn process(&mut self, spec: &mut Map<String, Value>) -> std::result::Result<(), String> {
        let unit = self.unit;
        if let Some(dir) = unit.last(SERVICE, "WorkingDirectory") {
            let dir = dir.strip_prefix('-').unwrap_or(dir);
            if !dir.starts_with('/') {
                return Err(format!(
                    "WorkingDirectory={dir}: billet needs an absolute path"
                ));
            }
            spec.insert("cwd".into(), dir.into());
        }
        if let Some(mask) = unit.last(SERVICE, "UMask") {
            let mask = u32::from_str_radix(mask, 8)
                .map_err(|_| format!("UMask={mask}: expected an octal mask"))?;
            spec.insert("umask".into(), mask.into());
        }
        if let Some(adjust) = unit.last(SERVICE, "OOMScoreAdjust") {
            let adjust: i16 = adjust
                .parse()
                .map_err(|_| format!("OOMScoreAdjust={adjust}: expected a number"))?;
            spec.insert("oomScoreAdj".into(), adjust.into());
        }
        let mut rlimits = Map::new();
        for (key, field, bytes) in RLIMITS {
            if let Some(value) = unit.last(SERVICE, key) {
                let limit = match value.split_once(':') {
                    Some((soft, hard)) => json!({
                        "soft": amount(key, soft, bytes)?,
                        "hard": amount(key, hard, bytes)?,
                    }),
                    None => amount(key, value, bytes)?.into(),
                };
                rlimits.insert(field.into(), limit);
            }
        }
        if !rlimits.is_empty() {
            spec.insert("rlimits".into(), Value::Object(rlimits));
        }
        if unit.flag(SERVICE, "MemoryDenyWriteExecute")? != Some(true) {
            self.note(
                "billet keeps memory W^X (\"mdwe\") although the unit does not set \
                 MemoryDenyWriteExecute=yes: if the daemon compiles code as it runs, set \"mdwe\": false",
            );
        }
        Ok(())
    }

    fn sockets(&mut self, socket: &Unit, default_name: &str) -> std::result::Result<Value, String> {
        for setting in &socket.settings {
            let section = setting.section.as_str();
            if matches!(section, "Unit" | "Install") || section.starts_with("X-") {
                continue;
            }
            match (section, setting.key.as_str()) {
                (
                    SOCKET,
                    "ListenStream" | "ListenDatagram" | "BindToDevice" | "Broadcast"
                    | "ReuseAddress" | "FileDescriptorName" | "Service" | "Accept" | "BindIPv6Only"
                    | "SocketUser" | "SocketGroup" | "SocketMode" | "DirectoryMode"
                    | "RemoveOnStop",
                ) => {}
                (SOCKET, "Backlog") => {
                    self.note("Backlog= is not applied: billet listens with SOMAXCONN");
                }
                (SOCKET, key) => self.refuse(key, "billet binds only plain TCP and UDP sockets"),
                (section, key) => {
                    self.refuse(&format!("[{section}] {key}"), "not a socket setting");
                }
            }
        }
        if socket.flag(SOCKET, "Accept")? == Some(true) {
            return Err(
                "Accept=yes starts a daemon per connection: use s6-tcpserver or inetd for that"
                    .into(),
            );
        }
        if socket
            .last(SOCKET, "BindIPv6Only")
            .is_some_and(|v| v != "default")
        {
            self.refuse(
                "BindIPv6Only",
                "billet binds IPv6 sockets as the kernel's default says",
            );
        }
        let name = socket
            .last(SOCKET, "FileDescriptorName")
            .unwrap_or(default_name);
        let device = socket.last(SOCKET, "BindToDevice");
        let broadcast = socket.flag(SOCKET, "Broadcast")?.unwrap_or(false);
        let reuse = socket.flag(SOCKET, "ReuseAddress")?.unwrap_or(false);
        let mut sockets = Vec::new();
        for (key, protocol) in [("ListenStream", "tcp"), ("ListenDatagram", "udp")] {
            for address in socket.list(SOCKET, key)? {
                let mut entry = json!({
                    "name": name,
                    "protocol": protocol,
                    "address": socket_address(key, &address)?,
                    "reuseAddr": reuse,
                });
                if let Some(device) = device {
                    entry["device"] = device.into();
                }
                if protocol == "udp" && broadcast {
                    entry["broadcast"] = true.into();
                }
                sockets.push(entry);
            }
        }
        if sockets.is_empty() {
            return Err("the socket unit has no ListenStream= or ListenDatagram=".into());
        }
        if sockets.len() > 1 {
            // billet needs distinct names; systemd gives them all the same one.
            for (index, entry) in sockets.iter_mut().enumerate() {
                entry["name"] = format!("{name}-{}", index + 1).into();
            }
            self.note(format!(
                "the sockets are named {name}-1, {name}-2, ... in LISTEN_FDNAMES, as billet needs distinct names"
            ));
        }
        self.note("the daemon must accept systemd socket activation (LISTEN_FDS)");
        Ok(Value::Array(sockets))
    }
}

/// The calls `presets` allow, with or without conditions.
/// The calls `presets` decide (allow, or refuse with an errno), and of those the
/// ones they allow, some only with conditions.
fn preset_syscalls(
    presets: &Value,
) -> std::result::Result<(BTreeSet<String>, BTreeSet<String>), String> {
    let presets: Presets = serde_json::from_value(presets.clone()).map_err(|e| e.to_string())?;
    let (mut decided, mut allowed) = (BTreeSet::new(), BTreeSet::new());
    for rule in presets.expand()?.syscalls.unwrap_or_default() {
        match rule.action {
            LinuxSeccompAction::ScmpActAllow => {
                allowed.extend(rule.names.iter().cloned());
                decided.extend(rule.names);
            }
            LinuxSeccompAction::ScmpActErrno => decided.extend(rule.names),
            _ => {}
        }
    }
    Ok((decided, allowed))
}

/// A limit or size: a number, with a `K`, `M`, `G`, `T`, `P` or `E` suffix
/// (powers of 1024) if `bytes`, or `infinity`.
fn amount(key: &str, value: &str, bytes: bool) -> std::result::Result<u64, String> {
    if value == "infinity" {
        return Ok(u64::MAX);
    }
    let fail = || format!("{key}={value}: expected a number, a size or infinity");
    let split = value
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(value.len());
    let (digits, suffix) = value.split_at(split);
    let shift = match suffix {
        "" => 0,
        "K" if bytes => 10,
        "M" if bytes => 20,
        "G" if bytes => 30,
        "T" if bytes => 40,
        "P" if bytes => 50,
        "E" if bytes => 60,
        _ => return Err(fail()),
    };
    digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(1_u64 << shift))
        .ok_or_else(fail)
}

/// A `ListenStream=` or `ListenDatagram=` address as billet writes it.
fn socket_address(key: &str, address: &str) -> std::result::Result<String, String> {
    if address.starts_with(['/', '@']) {
        return Err(format!(
            "{key}={address}: billet binds TCP and UDP sockets, not Unix ones"
        ));
    }
    if !address.is_empty() && address.bytes().all(|b| b.is_ascii_digit()) {
        // A bare port: systemd listens on every address, IPv4 and IPv6.
        return Ok(format!("[::]:{address}"));
    }
    if address.starts_with('[') || (address.contains('.') && address.contains(':')) {
        return Ok(address.to_owned());
    }
    Err(format!(
        "{key}={address}: expected PORT, ADDRESS:PORT or [ADDRESS]:PORT"
    ))
}

/// A cgroup name from a unit's name: lowercase, with anything but letters,
/// digits and `-` replaced.
fn cgroup_name(unit: &str) -> String {
    let name: String = unit
        .chars()
        .map(|c| {
            let c = c.to_ascii_lowercase();
            if c.is_ascii_lowercase() || c.is_ascii_digit() {
                c
            } else {
                '-'
            }
        })
        .collect();
    let name = name.trim_start_matches('-');
    let name: String = name.chars().take(64).collect();
    if crate::cgroup::is_valid_name(&name) {
        name
    } else {
        "service".to_owned()
    }
}

/// `words` as a shell command line.
fn shell_line(words: &[String]) -> String {
    words
        .iter()
        .map(|word| {
            let plain = !word.is_empty()
                && word
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "_./=:,@%+-".contains(c));
            if plain {
                word.clone()
            } else {
                format!("'{}'", word.replace('\'', r"'\''"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn read_unit(path: &Path) -> std::result::Result<Unit, String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    Unit::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
}

/// `billet import`: print the spec for a unit, then notes on standard error.
///
/// # Errors
///
/// [`Error::Import`] if a unit cannot be read, holds a setting billet cannot
/// enforce (unless ignored), or converts into a spec billet would refuse.
pub fn run(args: &ImportArgs) -> Result<u8> {
    let fail = |reason: String| Error::Import {
        path: args.unit.clone(),
        reason,
    };
    let service = read_unit(&args.unit).map_err(fail)?;
    let socket_path = args.socket.clone().or_else(|| {
        let beside = args.unit.with_extension("socket");
        beside.exists().then_some(beside)
    });
    let socket = socket_path
        .as_deref()
        .map(read_unit)
        .transpose()
        .map_err(fail)?;
    let stem = args
        .unit
        .file_stem()
        .and_then(std::ffi::OsStr::to_str)
        .ok_or_else(|| fail("the unit's file name is not UTF-8".into()))?;
    if stem.contains('@') {
        return Err(fail(
            "template units (name@.service) are not supported: write out an instance".into(),
        ));
    }
    let name = cgroup_name(stem);
    let options = Options {
        bind_tcp: args.bind_tcp.clone().map(|ports| ports.0),
        connect_tcp: args.connect_tcp.clone().map(|ports| ports.0),
        ignore: args.ignore.clone(),
    };
    let units = Units {
        service: &service,
        socket: socket.as_ref(),
        name: &name,
    };
    let conversion = convert(&units, &System, &options).map_err(fail)?;
    let text = serde_json::to_string_pretty(&conversion.spec).map_err(|e| fail(e.to_string()))?;
    println!("{text}");
    for note in &conversion.notes {
        eprintln!("billet: note: {note}");
    }
    eprintln!(
        "billet: run it with: billet --spec /etc/billet/{name}.json -- {}",
        shell_line(&conversion.command)
    );
    Ok(0)
}

#[cfg(test)]
mod tests;
