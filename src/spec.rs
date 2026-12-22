// SPDX-License-Identifier: Apache-2.0

//! Declarative JSON confinement spec loading, validation, and pre-compilation.
//! Every layer is validated and compiled before any process state is mutated.

use std::collections::BTreeMap;
use std::num::{NonZeroU16, NonZeroU32, NonZeroU64};
use std::path::{Path, PathBuf};

use rustix::thread::{CapabilitiesSecureBits, CapabilitySet};
use serde::Deserialize;

use crate::cgroup;
use crate::chroot::{
    ChrootConfig, DEFAULT_TMPFS_SIZE, Manifest, MountEntry, MountPlan, NonRootAbsPath,
};
use crate::creds::{self, is_valid_id, parse_capability, parse_securebit};
use crate::envfile::EnvFile;
use crate::error::{Error, Result};
use crate::landlock::{self, Access, Grant};
use crate::namespaces;
use crate::seccomp;
use crate::seccomp::profile::LinuxSeccomp;
use crate::sockets::{self, Socket};

const fn default_true() -> bool {
    true
}

/// Raw JSON access level mapped onto both mount flags and Landlock rights.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum RawAccess {
    /// `rx`: read and execute.
    Rx,
    /// `ro`: read only.
    Ro,
    /// `rw`: read and write.
    Rw,
}

impl From<RawAccess> for Access {
    fn from(raw: RawAccess) -> Self {
        match raw {
            RawAccess::Rx => Self::ReadExecute,
            RawAccess::Ro => Self::ReadOnly,
            RawAccess::Rw => Self::ReadWrite,
        }
    }
}

/// Path + access declaration shared by chroot mounts, manifests, and Landlock grants.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RawPathAccess {
    /// Absolute path.
    pub path: PathBuf,
    /// Access granted to it.
    pub access: RawAccess,
}

/// Optional rootfs / mount permission-group block in a confinement spec.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RawChroot {
    /// `root`: directory that becomes the service's root.
    pub root: PathBuf,
    /// `mounts`: paths mounted beneath the new root.
    #[serde(default)]
    pub mounts: Vec<RawPathAccess>,
    /// `manifests`: files that list more paths to mount.
    #[serde(default)]
    pub manifests: Vec<RawPathAccess>,
    /// `tmpfsSize`: size of the new root's `tmpfs`, in bytes.
    #[serde(default)]
    pub tmpfs_size: Option<u64>,
}

/// Optional UID/GID/capabilities/securebits/`no_new_privs` block.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RawCreds {
    /// `uid`: user ID to switch to.
    pub uid: Option<u32>,
    /// `gid`: group ID to switch to.
    pub gid: Option<u32>,
    /// `clearGroups`: drop all supplementary groups. On by default.
    #[serde(default = "default_true")]
    pub clear_groups: bool,
    /// `caps`: names of the capabilities the service keeps.
    #[serde(default)]
    pub caps: Vec<String>,
    /// `securebits`: names of the securebits to add.
    #[serde(default)]
    pub securebits: Vec<String>,
    /// `noNewPrivs`: set `no_new_privs`. On by default.
    #[serde(default = "default_true")]
    pub no_new_privs: bool,
}

/// Device ioctl access is meaningful only on Landlock grants.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RawGrant {
    /// `path`: file or directory the grant covers.
    pub path: PathBuf,
    /// `access`: access allowed there.
    pub access: RawAccess,
    /// `ioctl`: also allow device `ioctl` calls.
    #[serde(default)]
    pub ioctl: bool,
}

// An omitted list disables this control. An explicitly empty list denies all.
// Reject null so a configuration error cannot disable enforcement.
fn present_list<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> std::result::Result<Option<Vec<T>>, D::Error> {
    Vec::deserialize(d).map(Some)
}

/// Optional Landlock policy block.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RawLandlock {
    /// `grants`: paths the service may use.
    #[serde(default)]
    pub grants: Vec<RawGrant>,
    /// `allowAbi4`: accept Landlock ABI 4 instead of requiring ABI 6.
    #[serde(default)]
    pub allow_abi4: bool,
    /// `allowedCapabilities`: capabilities that may be used. Omit to leave them
    /// unrestricted.
    #[serde(default, deserialize_with = "present_list")]
    pub allowed_capabilities: Option<Vec<String>>,
    /// `allowedNamespaces`: namespace types that may be used. Omit to leave
    /// them unrestricted.
    #[serde(default, deserialize_with = "present_list")]
    pub allowed_namespaces: Option<Vec<String>>,
    /// `connectSendUdp`: UDP ports that may be sent to. Omit to leave them
    /// unrestricted.
    #[serde(default, deserialize_with = "present_list")]
    pub connect_send_udp: Option<Vec<u16>>,
    /// `bindUdp`: UDP ports that may be bound. Omit to leave them unrestricted.
    #[serde(default, deserialize_with = "present_list")]
    pub bind_udp: Option<Vec<u16>>,
    /// `resolveUnix`: Unix socket paths that may be connected to. Omit to leave
    /// them unrestricted.
    #[serde(default, deserialize_with = "present_list")]
    pub resolve_unix: Option<Vec<PathBuf>>,
    /// `bindTcp`: TCP ports that may be bound.
    #[serde(default)]
    pub bind_tcp: Vec<u16>,
    /// `connectTcp`: TCP ports that may be connected to.
    #[serde(default)]
    pub connect_tcp: Vec<u16>,
}

/// Optional namespace isolation block (`PID`, `IPC`, `mount`, `UTS`, optional `net` and `/proc`).
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "JSON flags are validated and converted to Network before use"
)]
pub struct RawNamespaces {
    /// `mountProc`: mount a private `/proc`.
    #[serde(default)]
    pub mount_proc: bool,
    /// `privateTmp`: mount an empty private `/tmp` and `/var/tmp`.
    #[serde(default)]
    pub private_tmp: bool,
    /// `netNone`: use a private network with loopback down.
    #[serde(default)]
    pub net_none: bool,
    /// `netLoopback`: use a private network with loopback up.
    #[serde(default)]
    pub net_loopback: bool,
    /// `netPath`: join the network namespace at this path.
    #[serde(default)]
    pub net_path: Option<PathBuf>,
}

/// Optional cgroup v2 resource containment block.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RawCgroup {
    /// `name`: name of the service's cgroup.
    pub name: String,
    /// `root`: parent cgroup in which it is created.
    #[serde(default)]
    pub root: Option<PathBuf>,
    /// `memoryMax`: hard memory limit, in bytes.
    #[serde(default)]
    pub memory_max: Option<NonZeroU64>,
    /// `pidsMax`: most tasks at once, counting threads.
    #[serde(default)]
    pub pids_max: Option<NonZeroU32>,
    /// `cpuQuotaPercent`: CPU time limit, where 100 is one whole CPU.
    #[serde(default)]
    pub cpu_quota_percent: Option<NonZeroU32>,
    /// `memoryHigh`: memory use, in bytes, above which the service is slowed
    /// down.
    #[serde(default)]
    pub memory_high: Option<NonZeroU64>,
    /// `oomGroup`: kill the whole cgroup when it runs out of memory.
    #[serde(default)]
    pub oom_group: bool,
    /// `cpuWeight`: share of CPU time relative to sibling cgroups.
    #[serde(default)]
    pub cpu_weight: Option<NonZeroU16>,
    /// `cpus`: CPUs the service may run on.
    #[serde(default)]
    pub cpus: Option<cgroup::CpuList>,
}

/// Maximum valid POSIX file mode creation mask (`0o777`).
pub(crate) const MAX_UMASK: u32 = 0o777;

/// Range of `/proc/<pid>/oom_score_adj` (`OOM_SCORE_ADJ_MIN..=OOM_SCORE_ADJ_MAX`).
pub(crate) const OOM_SCORE_ADJ: std::ops::RangeInclusive<i16> = -1000..=1000;

/// Explicit `{ soft, hard }` pair for a resource limit.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RawRlimitPair {
    /// `soft`: the limit in force.
    pub soft: u64,
    /// `hard`: the most the soft limit can be raised to.
    pub hard: u64,
}

/// One resource limit: either a single value (sets both soft and hard) or `{ soft, hard }`.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum RawRlimit {
    /// One value for both limits.
    Both(u64),
    /// Separate soft and hard limits.
    Pair(RawRlimitPair),
}

/// Optional POSIX resource limits block (`RLIMIT_CORE` is always forced to `0`).
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RawRlimits {
    /// `nofile`: one more than the highest descriptor number.
    pub nofile: Option<RawRlimit>,
    /// `nproc`: tasks of the service's user.
    pub nproc: Option<RawRlimit>,
    /// `fsize`: size of a file it writes, in bytes.
    pub fsize: Option<RawRlimit>,
    /// `memlock`: locked memory, in bytes.
    pub memlock: Option<RawRlimit>,
    /// `cpu`: CPU time, in seconds.
    pub cpu: Option<RawRlimit>,
    /// `as`: address space, in bytes.
    #[serde(rename = "as")]
    pub address_space: Option<RawRlimit>,
    /// `stack`: main thread's stack, in bytes.
    pub stack: Option<RawRlimit>,
    /// `rtprio`: real-time priority.
    pub rtprio: Option<RawRlimit>,
    /// `msgqueue`: POSIX message queues of the service's user, in bytes.
    pub msgqueue: Option<RawRlimit>,
}

/// Validated `(soft, hard)` resource limit pair (`soft <= hard`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RlimitPair {
    /// The limit in force.
    pub soft: u64,
    /// The most the soft limit can be raised to.
    pub hard: u64,
}

/// Validated POSIX resource limits applied before `execve`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CompiledRlimits {
    /// `RLIMIT_NOFILE`, or `None` to leave it unchanged.
    pub nofile: Option<RlimitPair>,
    /// `RLIMIT_NPROC`, or `None` to leave it unchanged.
    pub nproc: Option<RlimitPair>,
    /// `RLIMIT_FSIZE`, or `None` to leave it unchanged.
    pub fsize: Option<RlimitPair>,
    /// `RLIMIT_MEMLOCK`, or `None` to leave it unchanged.
    pub memlock: Option<RlimitPair>,
    /// `RLIMIT_CPU`, or `None` to leave it unchanged.
    pub cpu: Option<RlimitPair>,
    /// `RLIMIT_AS`, or `None` to leave it unchanged.
    pub address_space: Option<RlimitPair>,
    /// `RLIMIT_STACK`, or `None` to leave it unchanged.
    pub stack: Option<RlimitPair>,
    /// `None` still sets `RLIMIT_RTPRIO` to `0`.
    pub rtprio: Option<RlimitPair>,
    /// `RLIMIT_MSGQUEUE`, or `None` to leave it unchanged.
    pub msgqueue: Option<RlimitPair>,
}

/// Declarative per-service confinement spec (`--spec <FILE>`).
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RawSpec {
    /// `namespaces`: process, mount and network isolation.
    pub namespaces: Option<RawNamespaces>,
    /// `cgroup`: resource limits for the whole service.
    pub cgroup: Option<RawCgroup>,
    /// `chroot`: root directory and what is mounted in it.
    pub chroot: Option<RawChroot>,
    /// `creds`: user, groups and capabilities.
    pub creds: Option<RawCreds>,
    /// Authorize a root daemon: required for `creds.uid` 0, and for a root
    /// launch that leaves `creds.uid` or `creds.gid` unset (see
    /// [`creds::require_identity`]). Conflicts with a nonzero `creds.uid`.
    #[serde(default)]
    pub allow_root: bool,
    /// `landlock`: file and network access.
    pub landlock: Option<RawLandlock>,
    /// `seccomp`: system calls, as an OCI profile.
    pub seccomp: Option<LinuxSeccomp>,
    /// `clearEnv`: start from an empty environment.
    #[serde(default)]
    pub clear_env: bool,
    /// `mdwe`: refuse memory that is both writable and executable. On by
    /// default.
    #[serde(default = "default_true")]
    pub mdwe: bool,
    /// `seccompPresets`: system calls, from named sets.
    pub seccomp_presets: Option<seccomp::presets::Presets>,
    /// `env`: environment variables, which override those in `envFiles`.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Environment files read at startup; `-` before a path allows it to be missing.
    #[serde(default)]
    pub env_files: Vec<String>,
    /// `keepFds`: inherited descriptors to pass on.
    #[serde(default)]
    pub keep_fds: Vec<u32>,
    /// `sockets`: sockets to open and pass to the service.
    #[serde(default)]
    pub sockets: Vec<Socket>,
    /// `cwd`: working directory.
    pub cwd: Option<PathBuf>,
    /// `umask`: file mode creation mask.
    pub umask: Option<u32>,
    /// `rlimits`: limits for each process.
    pub rlimits: Option<RawRlimits>,
    /// `oomScoreAdj`: how readily the kernel kills the service when memory runs
    /// out.
    pub oom_score_adj: Option<i16>,
    /// Notes for people reading the spec; billet ignores them.
    #[serde(default)]
    pub comment: Vec<String>,
}

/// Owned Landlock configuration borrowing out cleanly to [`landlock::Policy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledLandlock {
    /// Paths the service may use.
    pub grants: Vec<Grant>,
    /// Capabilities that may be used, as a bit mask. `None` leaves them
    /// unrestricted.
    pub allowed_capabilities: Option<u64>,
    /// Namespace types that may be used, as `CLONE_NEW*` flags. `None` leaves
    /// them unrestricted.
    pub allowed_namespaces: Option<u64>,
    /// Accept Landlock ABI 4 instead of requiring ABI 6.
    pub allow_abi4: bool,
    /// UDP ports that may be sent to. `None` leaves them unrestricted.
    pub connect_send_udp: Option<Vec<u16>>,
    /// UDP ports that may be bound. `None` leaves them unrestricted.
    pub bind_udp: Option<Vec<u16>>,
    /// Unix socket paths that may be connected to. `None` leaves them
    /// unrestricted.
    pub resolve_unix: Option<Vec<PathBuf>>,
    /// TCP ports that may be bound.
    pub bind_tcp: Vec<u16>,
    /// TCP ports that may be connected to.
    pub connect_tcp: Vec<u16>,
}

impl CompiledLandlock {
    /// Borrow this configuration as a layer to apply.
    #[must_use]
    pub fn as_policy(&self) -> landlock::Policy<'_> {
        landlock::Policy {
            grants: &self.grants,
            allowed_capabilities: self.allowed_capabilities,
            allowed_namespaces: self.allowed_namespaces,
            allow_abi4: self.allow_abi4,
            connect_send_udp: self.connect_send_udp.as_deref(),
            bind_udp: self.bind_udp.as_deref(),
            resolve_unix: self.resolve_unix.as_deref(),
            bind_tcp: &self.bind_tcp,
            connect_tcp: &self.connect_tcp,
        }
    }
}

impl RawSpec {
    fn has_restrictions(&self) -> bool {
        self.namespaces.is_some()
            || self.cgroup.is_some()
            || self.chroot.is_some()
            || self.creds.is_some()
            || self.landlock.is_some()
            || self.seccomp.is_some()
            || self.seccomp_presets.is_some()
    }
}

/// Validated and pre-compiled confinement layers ready for irreversible application.
#[derive(Debug)]
pub struct CompiledSpec {
    /// Namespaces to create.
    pub namespaces: Option<namespaces::Config>,
    /// Cgroup to create.
    pub cgroup: Option<cgroup::Config>,
    /// Root directory to build and enter.
    pub chroot: Option<ChrootConfig>,
    /// Credentials to switch to.
    pub creds: Option<creds::Policy>,
    /// The service may run as root.
    pub allow_root: bool,
    /// Landlock rules to apply.
    pub landlock: Option<CompiledLandlock>,
    /// Compiled seccomp filters to install.
    pub seccomp: Option<seccomp::Filters>,
    /// Start from an empty environment.
    pub clear_env: bool,
    /// Refuse memory that is both writable and executable.
    pub mdwe: bool,
    /// The profile the filters were compiled from, for reports.
    pub seccomp_checked: Option<seccomp::Checked>,
    /// Environment variables, which override those in `env_files`.
    pub env: BTreeMap<String, String>,
    /// Environment files to read at startup.
    pub env_files: Vec<EnvFile>,
    /// Inherited descriptors to pass on.
    pub keep_fds: Vec<i32>,
    /// Sockets to open and pass to the service.
    pub sockets: Vec<Socket>,
    /// Working directory.
    pub cwd: Option<PathBuf>,
    /// File mode creation mask.
    pub umask: Option<u32>,
    /// Limits for each process.
    pub rlimits: CompiledRlimits,
    /// Value for the service's `oom_score_adj`.
    pub oom_score_adj: Option<i16>,
}

impl CompiledSpec {
    pub(crate) const fn needs_supervisor(&self) -> bool {
        self.namespaces.is_some() || self.cgroup.is_some()
    }

    /// Descriptors kept open across exec: `keepFds` and the passed sockets, ascending.
    #[must_use]
    pub fn preserved_fds(&self) -> Vec<i32> {
        let mut fds: Vec<i32> = self.keep_fds.clone();
        fds.extend(sockets::listen_fds(self.sockets.len()));
        fds.sort_unstable();
        fds
    }
}

fn validate_abs_no_nul(path: &Path, spec_path: &Path, field: &str) -> Result<()> {
    let raw = path.as_os_str().as_encoded_bytes();
    if !path.is_absolute() || raw.contains(&0) {
        return Err(Error::spec(
            spec_path,
            format!(
                "{field} must be a NUL-free absolute path: {}",
                path.display()
            ),
        ));
    }
    Ok(())
}

fn compile_namespaces(raw: RawNamespaces, spec_path: &Path) -> Result<namespaces::Config> {
    let network = match (raw.net_none, raw.net_loopback, raw.net_path) {
        (false, false, None) => namespaces::Network::Host,
        (true, false, None) => namespaces::Network::None,
        (false, true, None) => namespaces::Network::Loopback,
        (false, false, Some(path)) => {
            validate_abs_no_nul(&path, spec_path, "namespaces.netPath")?;
            namespaces::Network::Path(path)
        }
        _ => {
            return Err(Error::spec(
                spec_path,
                "namespaces.netNone, namespaces.netLoopback, and namespaces.netPath are mutually exclusive",
            ));
        }
    };
    Ok(namespaces::Config {
        mount_proc: raw.mount_proc,
        private_tmp: raw.private_tmp,
        network,
    })
}

fn compile_cgroup(raw: RawCgroup, spec_path: &Path) -> Result<cgroup::Config> {
    if !cgroup::is_valid_name(&raw.name) {
        return Err(Error::spec(
            spec_path,
            format!(
                "cgroup.name must match [a-z0-9][a-z0-9-]* (max 64 chars): {:?}",
                raw.name
            ),
        ));
    }
    let root = match raw.root {
        Some(path) => {
            validate_abs_no_nul(&path, spec_path, "cgroup.root")?;
            path
        }
        None => PathBuf::from(cgroup::DEFAULT_ROOT),
    };
    let limits = cgroup::Limits {
        memory_max: raw.memory_max,
        memory_high: raw.memory_high,
        oom_group: raw.oom_group,
        pids_max: raw.pids_max,
        cpu_quota_percent: raw.cpu_quota_percent,
        cpu_weight: raw.cpu_weight,
        cpus: raw.cpus,
    };
    limits
        .validate()
        .map_err(|e| Error::spec(spec_path, format!("cgroup: {e}")))?;
    Ok(cgroup::Config {
        root,
        name: raw.name,
        limits,
    })
}

fn compile_chroot(raw: RawChroot, spec_path: &Path) -> Result<ChrootConfig> {
    let root = NonRootAbsPath::parse(raw.root)
        .map_err(|e| Error::spec(spec_path, format!("chroot.root: {e}")))?;
    let mut mounts = Vec::with_capacity(raw.mounts.len());
    for entry in raw.mounts {
        let path = NonRootAbsPath::parse(entry.path)
            .map_err(|e| Error::spec(spec_path, format!("chroot.mounts: {e}")))?;
        mounts.push(MountEntry {
            path,
            access: entry.access.into(),
        });
    }
    let mut manifests = Vec::with_capacity(raw.manifests.len());
    for entry in raw.manifests {
        validate_abs_no_nul(&entry.path, spec_path, "chroot.manifests.path")?;
        manifests.push(Manifest {
            path: entry.path,
            access: entry.access.into(),
        });
    }
    if raw.tmpfs_size.is_some() && mounts.is_empty() && manifests.is_empty() {
        return Err(Error::spec(
            spec_path,
            "chroot.tmpfsSize requires at least one mount or manifest",
        ));
    }
    let tmpfs_size = raw.tmpfs_size.unwrap_or(DEFAULT_TMPFS_SIZE);
    // Validate static mount conflicts and tmpfs_size upfront (without reading manifest files)
    // so offline `--check-spec` catches bad mount tables at build time.
    MountPlan::new(mounts.clone(), tmpfs_size)
        .map_err(|e| Error::spec(spec_path, format!("chroot: {e}")))?;
    Ok(ChrootConfig {
        root,
        mounts,
        manifests,
        tmpfs_size,
    })
}

/// `allowRoot` is the one field that marks a root daemon, whatever the
/// launcher: required for `creds.uid` 0, refused beside any other UID.
fn check_allow_root(raw: &RawSpec, spec_path: &Path) -> Result<()> {
    match (raw.creds.as_ref().and_then(|c| c.uid), raw.allow_root) {
        (Some(0), false) => Err(Error::spec(
            spec_path,
            "creds.uid 0 runs the daemon as root: set allowRoot to confirm",
        )),
        (Some(uid), true) if uid != 0 => Err(Error::spec(
            spec_path,
            format!("allowRoot conflicts with creds.uid {uid}: remove one"),
        )),
        _ => Ok(()),
    }
}

fn compile_creds(raw: &RawCreds, spec_path: &Path) -> Result<creds::Policy> {
    if raw.uid.is_some_and(|u| !is_valid_id(u)) {
        return Err(Error::spec(spec_path, "creds.uid cannot be u32::MAX"));
    }
    if raw.gid.is_some_and(|g| !is_valid_id(g)) {
        return Err(Error::spec(spec_path, "creds.gid cannot be u32::MAX"));
    }
    let mut caps = CapabilitySet::empty();
    for name in &raw.caps {
        let cap = parse_capability(name)
            .ok_or_else(|| Error::spec(spec_path, format!("unknown capability {name:?}")))?;
        caps |= cap;
    }
    let mut securebits = CapabilitiesSecureBits::empty();
    for name in &raw.securebits {
        let bit = parse_securebit(name)
            .ok_or_else(|| Error::spec(spec_path, format!("unknown securebit {name:?}")))?;
        securebits |= bit;
    }
    Ok(creds::Policy {
        uid: raw.uid,
        gid: raw.gid,
        clear_groups: raw.clear_groups,
        caps,
        securebits,
        no_new_privs: raw.no_new_privs,
    })
}

fn compile_landlock(raw: RawLandlock, spec_path: &Path) -> Result<CompiledLandlock> {
    let mut grants = Vec::with_capacity(raw.grants.len());
    for entry in raw.grants {
        validate_abs_no_nul(&entry.path, spec_path, "landlock.grants.path")?;
        grants.push(Grant {
            ioctl: entry.ioctl,
            path: entry.path,
            access: entry.access.into(),
        });
    }
    for path in raw.resolve_unix.iter().flatten() {
        validate_abs_no_nul(path, spec_path, "landlock.resolveUnix")?;
    }
    if raw
        .connect_send_udp
        .as_ref()
        .is_some_and(|ports| ports.contains(&0))
    {
        return Err(Error::spec(
            spec_path,
            "landlock.connectSendUdp cannot contain port 0",
        ));
    }
    if raw.bind_tcp.contains(&0) {
        return Err(Error::spec(
            spec_path,
            "landlock.bindTcp cannot contain port 0",
        ));
    }
    if raw.connect_tcp.contains(&0) {
        return Err(Error::spec(
            spec_path,
            "landlock.connectTcp cannot contain port 0",
        ));
    }
    let allowed_capabilities = raw
        .allowed_capabilities
        .map(|names| {
            names.iter().try_fold(0, |mask, name| {
                parse_capability(name)
                    .map(|cap| mask | cap.bits())
                    .ok_or_else(|| Error::spec(spec_path, format!("unknown capability {name:?}")))
            })
        })
        .transpose()?;
    let allowed_namespaces = raw
        .allowed_namespaces
        .map(|names| {
            names.iter().try_fold(0, |mask, name| {
                let bit = match name.as_str() {
                    "mount" => libc::CLONE_NEWNS,
                    "ipc" => libc::CLONE_NEWIPC,
                    "uts" => libc::CLONE_NEWUTS,
                    "pid" => libc::CLONE_NEWPID,
                    "user" => libc::CLONE_NEWUSER,
                    "net" => libc::CLONE_NEWNET,
                    "cgroup" => libc::CLONE_NEWCGROUP,
                    "time" => libc::CLONE_NEWTIME,
                    _ => {
                        return Err(Error::spec(
                            spec_path,
                            format!("unknown namespace {name:?}"),
                        ));
                    }
                };
                Ok(mask | u64::from(bit.unsigned_abs()))
            })
        })
        .transpose()?;
    Ok(CompiledLandlock {
        allowed_capabilities,
        allowed_namespaces,
        grants,
        allow_abi4: raw.allow_abi4,
        connect_send_udp: raw.connect_send_udp,
        bind_udp: raw.bind_udp,
        resolve_unix: raw.resolve_unix,
        bind_tcp: raw.bind_tcp,
        connect_tcp: raw.connect_tcp,
    })
}

fn validate_env(env: &BTreeMap<String, String>, spec_path: &Path) -> Result<()> {
    for (k, v) in env {
        if k.is_empty() || k.contains('=') || k.contains('\0') {
            return Err(Error::spec(spec_path, format!("invalid env key {k:?}")));
        }
        if v.contains('\0') {
            return Err(Error::spec(
                spec_path,
                format!("env value for {k:?} contains NUL byte"),
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, thiserror::Error)]
pub(crate) enum KeepFdError {
    #[error("keepFds entry {0} must be >= {min} (stdio is always preserved)", min = crate::sys::FIRST_NON_STDIO_FD)]
    Stdio(u32),
    #[error("keepFds entry {0} exceeds i32::MAX")]
    OutOfRange(u32),
    #[error("duplicate keepFds entry {0}")]
    Duplicate(i32),
}

pub(crate) fn validate_keep_fds(raw: &[u32]) -> Result<Vec<i32>, KeepFdError> {
    let mut fds = Vec::with_capacity(raw.len());
    for &fd in raw {
        if fd < crate::sys::FIRST_NON_STDIO_FD.cast_unsigned() {
            return Err(KeepFdError::Stdio(fd));
        }
        let fd = i32::try_from(fd).map_err(|_| KeepFdError::OutOfRange(fd))?;
        if fds.contains(&fd) {
            return Err(KeepFdError::Duplicate(fd));
        }
        fds.push(fd);
    }
    fds.sort_unstable();
    Ok(fds)
}

#[derive(Clone, Copy, Debug, thiserror::Error)]
#[error("umask 0o{0:o} exceeds 0o{max:o}", max = MAX_UMASK)]
struct UmaskError(u32);

#[derive(Clone, Copy, Debug, thiserror::Error)]
#[error("soft limit ({soft}) exceeds hard limit ({hard})")]
struct RlimitError {
    soft: u64,
    hard: u64,
}

const fn validate_umask(mask: u32) -> std::result::Result<u32, UmaskError> {
    if mask > MAX_UMASK {
        return Err(UmaskError(mask));
    }
    Ok(mask)
}

const fn validate_rlimit(raw: RawRlimit) -> std::result::Result<RlimitPair, RlimitError> {
    let (soft, hard) = match raw {
        RawRlimit::Both(v) => (v, v),
        RawRlimit::Pair(RawRlimitPair { soft, hard }) => (soft, hard),
    };
    if soft > hard {
        return Err(RlimitError { soft, hard });
    }
    Ok(RlimitPair { soft, hard })
}

fn compile_rlimits(raw: RawRlimits, spec_path: &Path) -> Result<CompiledRlimits> {
    let field = |name: &str, v: Option<RawRlimit>| -> Result<Option<RlimitPair>> {
        v.map(|r| {
            validate_rlimit(r).map_err(|e| Error::spec(spec_path, format!("rlimits.{name}: {e}")))
        })
        .transpose()
    };
    Ok(CompiledRlimits {
        nofile: field("nofile", raw.nofile)?,
        nproc: field("nproc", raw.nproc)?,
        fsize: field("fsize", raw.fsize)?,
        memlock: field("memlock", raw.memlock)?,
        cpu: field("cpu", raw.cpu)?,
        address_space: field("as", raw.address_space)?,
        stack: field("stack", raw.stack)?,
        rtprio: field("rtprio", raw.rtprio)?,
        msgqueue: field("msgqueue", raw.msgqueue)?,
    })
}

/// Validate and compile a deserialized [`RawSpec`] for `abi`.
///
/// # Errors
///
/// Fails closed if the spec declares no restriction layers, has invalid paths,
/// credentials, TCP ports, or environment entries, or has a seccomp profile
/// that cannot be resolved or compiled for `abi`.
pub fn compile(raw: RawSpec, spec_path: &Path, abi: seccomp::Abi) -> Result<CompiledSpec> {
    if !raw.has_restrictions() {
        return Err(Error::spec(
            spec_path,
            "spec must declare at least one of namespaces, cgroup, chroot, creds, landlock, or seccomp",
        ));
    }
    check_allow_root(&raw, spec_path)?;
    validate_env(&raw.env, spec_path)?;
    let env_files = raw
        .env_files
        .iter()
        .map(|entry| EnvFile::parse(entry).map_err(|e| Error::spec(spec_path, e)))
        .collect::<Result<Vec<_>>>()?;
    let keep_fds =
        validate_keep_fds(&raw.keep_fds).map_err(|e| Error::spec(spec_path, e.to_string()))?;
    sockets::validate(&raw.sockets, &keep_fds, &raw.env)
        .map_err(|e| Error::spec(spec_path, e.to_string()))?;
    if let Some(ref cwd) = raw.cwd {
        validate_abs_no_nul(cwd, spec_path, "cwd")?;
    }
    let umask = raw
        .umask
        .map(|m| validate_umask(m).map_err(|e| Error::spec(spec_path, e.to_string())))
        .transpose()?;
    if let Some(adj) = raw.oom_score_adj.filter(|adj| !OOM_SCORE_ADJ.contains(adj)) {
        return Err(Error::spec(
            spec_path,
            format!("oomScoreAdj {adj} is outside -1000..=1000"),
        ));
    }
    let rlimits = raw
        .rlimits
        .map(|r| compile_rlimits(r, spec_path))
        .transpose()?
        .unwrap_or_default();
    let namespaces = raw
        .namespaces
        .map(|ns| compile_namespaces(ns, spec_path))
        .transpose()?;
    let cgroup = raw
        .cgroup
        .map(|cg| compile_cgroup(cg, spec_path))
        .transpose()?;
    let chroot = raw
        .chroot
        .map(|c| compile_chroot(c, spec_path))
        .transpose()?;
    let creds = raw
        .creds
        .as_ref()
        .map(|c| compile_creds(c, spec_path))
        .transpose()?;
    let landlock = raw
        .landlock
        .map(|l| compile_landlock(l, spec_path))
        .transpose()?;
    let profile = match (raw.seccomp, raw.seccomp_presets) {
        (Some(_), Some(_)) => {
            return Err(Error::spec(spec_path, "choose seccomp or seccompPresets"));
        }
        (None, Some(sets)) => Some(sets.expand().map_err(|e| Error::spec(spec_path, e))?),
        (profile, None) => profile,
    };
    let (seccomp, seccomp_checked) = match profile {
        Some(profile) => {
            let checked = seccomp::profile::resolve(&profile, abi).map_err(|reason| {
                Error::SeccompProfile {
                    path: spec_path.to_owned(),
                    reason,
                }
            })?;
            let filters = seccomp::Filters::compile_for(&checked.resolved, abi)?;
            (Some(filters), Some(checked))
        }
        None => (None, None),
    };
    Ok(CompiledSpec {
        namespaces,
        cgroup,
        chroot,
        creds,
        allow_root: raw.allow_root,
        landlock,
        seccomp,
        seccomp_checked,
        env: raw.env,
        env_files,
        clear_env: raw.clear_env,
        mdwe: raw.mdwe,
        keep_fds,
        sockets: raw.sockets,
        cwd: raw.cwd,
        umask,
        rlimits,
        oom_score_adj: raw.oom_score_adj,
    })
}

/// Read JSON from `path`, validate every layer, and pre-compile seccomp BPF for `abi`.
///
/// # Errors
///
/// Returns [`Error::Spec`], [`Error::SeccompProfile`], or [`Error::SeccompCompile`]
/// on I/O, JSON syntax, validation, or seccomp resolution failure.
pub fn load_and_compile(path: &Path, abi: seccomp::Abi) -> Result<CompiledSpec> {
    load_snapshot(path, abi).map(|(compiled, _)| compiled)
}

/// Keep the exact bytes that produced the validated policy for namespace re-exec.
pub(crate) fn load_snapshot(path: &Path, abi: seccomp::Abi) -> Result<(CompiledSpec, Vec<u8>)> {
    let bytes = std::fs::read(path).map_err(|e| Error::spec(path, e.to_string()))?;
    Ok((compile_bytes(&bytes, path, abi)?, bytes))
}

pub(crate) fn compile_bytes(bytes: &[u8], path: &Path, abi: seccomp::Abi) -> Result<CompiledSpec> {
    let raw = serde_json::from_slice(bytes).map_err(|e| Error::spec(path, e.to_string()))?;
    compile(raw, path, abi)
}

#[cfg(test)]
mod tests;
