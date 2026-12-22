// SPDX-License-Identifier: Apache-2.0

//! Direct cgroup v2 resource containment (`memory.max`, `pids.max`, `cpu.max`)
//! with `openat2`-pinned directory handles and `cgroup.kill` teardown on drop.

use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::num::{NonZeroU16, NonZeroU32, NonZeroU64};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rustix::fs::{
    AtFlags, CWD, Mode, OFlags, ResolveFlags, fstat, fstatfs, mkdirat, openat2, statat, unlinkat,
};
use rustix::io::Errno;

use crate::error::{Error, Result};
use crate::mounts::NO_LINKS;

/// Standard cgroup v2 mount point.
pub const DEFAULT_ROOT: &str = "/sys/fs/cgroup";

/// CFS quota period in microseconds (100 ms, the standard Linux default).
pub const CPU_PERIOD_US: u64 = 100_000;

/// Largest `cpu.weight` (the kernel's `CGROUP_WEIGHT_MAX`; the default is 100).
pub const CPU_WEIGHT_MAX: u16 = 10_000;

/// Highest CPU number a [`CpuList`] accepts (the largest `CONFIG_NR_CPUS`).
pub const MAX_CPU: u32 = 8191;

/// Maximum length of a cgroup service name.
const MAX_NAME_LEN: usize = 64;
const KILL_POLL_INTERVAL: Duration = Duration::from_millis(10);
const KILL_MAX_RETRIES: usize = 50;

/// Whether `cgroup.events` indicates the cgroup still contains tasks.
/// Defaults to `true` (fail safe to waiting) unless `"populated 0"` is present.
#[must_use]
///
/// Works on bytes (the kernel writes ASCII): no UTF-8 decoding to fail or to verify.
pub(crate) fn is_cgroup_populated(events: &[u8]) -> bool {
    !events
        .split(|&b| b == b'\n')
        .any(|line| line.trim_ascii() == b"populated 0")
}

/// `CGROUP2_SUPER_MAGIC` from `<linux/magic.h>`.
const CGROUP2_SUPER_MAGIC: i128 = 0x6367_7270;

/// Open the directory `path` (the cgroup root, or a cgroup) without following
/// any symlink in it.
fn open_dir(path: &Path) -> io::Result<OwnedFd> {
    openat2(
        CWD,
        path,
        OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        NO_LINKS,
    )
    .map_err(io::Error::from)
}

/// Open the cgroup `name` in the pinned root `parent`.
pub(crate) fn open_child(parent: BorrowedFd<'_>, name: &str) -> io::Result<OwnedFd> {
    openat2(
        parent,
        name,
        OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        NO_LINKS | ResolveFlags::BENEATH | ResolveFlags::NO_XDEV,
    )
    .map_err(io::Error::from)
}

fn open_control(dir_fd: impl AsFd, file: &str) -> io::Result<OwnedFd> {
    openat2(
        dir_fd,
        file,
        OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        NO_LINKS | ResolveFlags::BENEATH | ResolveFlags::NO_XDEV,
    )
    .map_err(io::Error::from)
}

pub(crate) fn write_rel(dir_fd: impl AsFd, file: &str, value: &str) -> io::Result<()> {
    let fd = open_control(dir_fd, file)?;
    fs::File::from(fd).write_all(value.as_bytes())
}

pub(crate) fn read_rel(dir_fd: impl AsFd, file: &str) -> io::Result<String> {
    let fd = openat2(
        dir_fd,
        file,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        NO_LINKS | ResolveFlags::BENEATH | ResolveFlags::NO_XDEV,
    )
    .map_err(io::Error::from)?;
    let mut handle = fs::File::from(fd);
    let mut out = String::new();
    handle.read_to_string(&mut out)?;
    Ok(out)
}

/// The `+name` request for each controller in `wanted` that `enabled` (a
/// `cgroup.subtree_control`) lacks, or `None` if it lacks none.
///
/// # Errors
///
/// The first missing controller that `available` (`cgroup.controllers`) does
/// not offer either: the kernel lacks it, or the parent has not enabled it.
pub(crate) fn controller_request(
    enabled: &str,
    available: &str,
    wanted: &[&'static str],
) -> std::result::Result<Option<String>, &'static str> {
    let has = |list: &str, name: &str| list.split_whitespace().any(|c| c == name);
    let missing: Vec<&'static str> = wanted
        .iter()
        .copied()
        .filter(|&c| !has(enabled, c))
        .collect();
    if let Some(absent) = missing.iter().copied().find(|&c| !has(available, c)) {
        return Err(absent);
    }
    Ok((!missing.is_empty()).then(|| {
        missing
            .iter()
            .map(|c| format!("+{c}"))
            .collect::<Vec<_>>()
            .join(" ")
    }))
}

/// Enable `wanted` for the children of the cgroup `dir`, leaving the
/// controllers it already enables as they are.
pub(crate) fn enable_controllers(dir: BorrowedFd<'_>, wanted: &[&'static str]) -> io::Result<()> {
    if wanted.is_empty() {
        return Ok(());
    }
    let enabled = read_rel(dir, "cgroup.subtree_control")?;
    let available = read_rel(dir, "cgroup.controllers")?;
    match controller_request(&enabled, &available, wanted) {
        Ok(None) => Ok(()),
        Ok(Some(request)) => write_rel(dir, "cgroup.subtree_control", &request),
        Err(absent) => Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "no {absent} controller here (cgroup.controllers: {:?})",
                available.trim()
            ),
        )),
    }
}

/// Kill the cgroup's processes and remove `name` from the pinned root `parent`.
fn kill_and_remove(dir_fd: &fs::File, parent: BorrowedFd<'_>, name: &str, path: &Path) {
    if let Err(error) = write_rel(dir_fd, "cgroup.kill", "1") {
        eprintln!("billet: writing {}/cgroup.kill: {error}", path.display());
    }
    for attempt in 1..=KILL_MAX_RETRIES {
        match unlinkat(parent, name, AtFlags::REMOVEDIR).map_err(io::Error::from) {
            Ok(()) => return,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return,
            Err(e) if attempt == KILL_MAX_RETRIES => {
                let events = read_rel(dir_fd, "cgroup.events")
                    .unwrap_or_else(|e| format!("unavailable ({e})"));
                eprintln!(
                    "billet: removing {}: {e}; cgroup.events: {}",
                    path.display(),
                    events.trim()
                );
            }
            Err(_) => std::thread::sleep(KILL_POLL_INTERVAL),
        }
    }
}

/// A non-empty set of CPUs in the kernel's list format (`0-2,5`).
///
/// Held as sorted, merged ranges, so equal sets compare and print equal: a
/// list read back from `cpuset.cpus.effective` can be compared with the one
/// written.
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(try_from = "String")]
pub struct CpuList(Vec<(u32, u32)>);

/// Why a string is not a [`CpuList`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CpuListError {
    /// An empty list would mean "inherit every CPU of the parent".
    #[error("the CPU list is empty")]
    Empty,
    /// This part of the list is not a CPU number or range.
    #[error("{0:?} is not a CPU number or a range of them")]
    Malformed(String),
    /// This range ends before it starts.
    #[error("CPU range {0:?} runs backwards")]
    Reversed(String),
    /// This CPU number is above the largest one accepted.
    #[error("CPU {0:?} exceeds {MAX_CPU}")]
    OutOfRange(String),
}

impl CpuList {
    /// Parse a comma-separated list of CPU numbers and `low-high` ranges.
    ///
    /// # Errors
    ///
    /// [`CpuListError`] for an empty list, an empty or non-decimal item, a
    /// backwards range, or a CPU above [`MAX_CPU`].
    pub fn parse(list: &str) -> std::result::Result<Self, CpuListError> {
        if list.is_empty() {
            return Err(CpuListError::Empty);
        }
        let mut ranges = Vec::new();
        for item in list.split(',') {
            let cpu = |digits: &str| {
                if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(CpuListError::Malformed(item.to_owned()));
                }
                digits
                    .parse::<u32>()
                    .ok()
                    .filter(|&n| n <= MAX_CPU)
                    .ok_or_else(|| CpuListError::OutOfRange(digits.to_owned()))
            };
            let range = match item.split_once('-') {
                Some((low, high)) => (cpu(low)?, cpu(high)?),
                None => (cpu(item)?, cpu(item)?),
            };
            if range.0 > range.1 {
                return Err(CpuListError::Reversed(item.to_owned()));
            }
            ranges.push(range);
        }
        ranges.sort_unstable();
        let mut merged: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
        for (low, high) in ranges {
            match merged.last_mut() {
                Some(prev) if low <= prev.1.saturating_add(1) => prev.1 = prev.1.max(high),
                _ => merged.push((low, high)),
            }
        }
        Ok(Self(merged))
    }

    /// Whether `cpu` is in the list.
    #[must_use]
    pub fn contains(&self, cpu: u32) -> bool {
        self.0
            .iter()
            .any(|&(low, high)| (low..=high).contains(&cpu))
    }
}

impl fmt::Display for CpuList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, &(low, high)) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(",")?;
            }
            if low == high {
                write!(f, "{low}")?;
            } else {
                write!(f, "{low}-{high}")?;
            }
        }
        Ok(())
    }
}

impl std::str::FromStr for CpuList {
    type Err = CpuListError;
    fn from_str(list: &str) -> std::result::Result<Self, CpuListError> {
        Self::parse(list)
    }
}

impl TryFrom<String> for CpuList {
    type Error = CpuListError;
    fn try_from(list: String) -> std::result::Result<Self, CpuListError> {
        Self::parse(&list)
    }
}

/// Resource limits applied to one confined service's cgroup v2 directory.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Limits {
    /// Physical memory cap in bytes (`memory.max`; also sets `memory.swap.max = 0`).
    pub memory_max: Option<NonZeroU64>,
    /// Memory use in bytes above which the group is throttled and reclaimed
    /// (`memory.high`), before `memory.max` would invoke the OOM killer.
    pub memory_high: Option<NonZeroU64>,
    /// Whether the OOM killer takes the whole group at once (`memory.oom.group`).
    pub oom_group: bool,
    /// Maximum processes + threads in the service tree (`pids.max`).
    pub pids_max: Option<NonZeroU32>,
    /// CPU bandwidth quota as a percentage of one core (`cpu.max`), e.g. 50 = 50%
    /// of one core, 200 = two cores.
    pub cpu_quota_percent: Option<NonZeroU32>,
    /// Share of CPU time against sibling groups (`cpu.weight`, 1..=10000).
    pub cpu_weight: Option<NonZeroU16>,
    /// The only CPUs the service may run on (`cpuset.cpus`); billet refuses to
    /// start unless the kernel grants every one of them.
    pub cpus: Option<CpuList>,
}

/// A [`Limits`] combination the kernel would accept but that cannot be meant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LimitsError {
    /// `cpuWeight` is above the kernel's maximum.
    #[error("cpuWeight {0} exceeds {CPU_WEIGHT_MAX}")]
    CpuWeight(u16),
    /// `memoryHigh` is above `memoryMax`.
    #[error("memoryHigh ({high}) exceeds memoryMax ({max}), so it would never apply")]
    MemoryHigh {
        /// The `memoryHigh` value, in bytes.
        high: u64,
        /// The `memoryMax` value, in bytes.
        max: u64,
    },
}

impl Limits {
    /// Whether no limit is configured (the service still gets its own cgroup
    /// for accounting and `cgroup.kill` teardown).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// The controllers these limits write to.
    #[must_use]
    pub fn controllers(&self) -> Vec<&'static str> {
        let mut controllers = Vec::new();
        if self.cpus.is_some() {
            controllers.push("cpuset");
        }
        if self.cpu_quota_percent.is_some() || self.cpu_weight.is_some() {
            controllers.push("cpu");
        }
        if self.memory_max.is_some() || self.memory_high.is_some() || self.oom_group {
            controllers.push("memory");
        }
        if self.pids_max.is_some() {
            controllers.push("pids");
        }
        controllers
    }

    /// Check the limits against each other and the kernel's ranges.
    ///
    /// # Errors
    ///
    /// [`LimitsError`] for a `cpu_weight` above [`CPU_WEIGHT_MAX`] or a
    /// `memory_high` above `memory_max`.
    pub fn validate(&self) -> std::result::Result<(), LimitsError> {
        if let Some(weight) = self.cpu_weight.filter(|w| w.get() > CPU_WEIGHT_MAX) {
            return Err(LimitsError::CpuWeight(weight.get()));
        }
        if let (Some(high), Some(max)) = (self.memory_high, self.memory_max)
            && high > max
        {
            return Err(LimitsError::MemoryHigh {
                high: high.get(),
                max: max.get(),
            });
        }
        Ok(())
    }
}

/// Configuration for a service's cgroup v2 directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// Parent cgroup in which the service's cgroup is created.
    pub root: PathBuf,
    /// Name of the service's cgroup.
    pub name: String,
    /// Resource limits written to it.
    pub limits: Limits,
}

/// Validate a cgroup name for use as a single directory component under `root`
/// (`[a-z0-9][a-z0-9-]*`, max 64 bytes) so a name can never traverse out of the
/// cgroup root.
#[must_use]
pub fn is_valid_name(name: &str) -> bool {
    valid_name_bytes(name.as_bytes())
}

fn valid_name_bytes(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > MAX_NAME_LEN {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Convert a CPU quota percentage (1% = 1,000 us per 100,000 us period) into
/// the `(quota_us, period_us)` pair written to `cpu.max`.
#[must_use]
pub fn cpu_max_pair(quota_percent: NonZeroU32) -> (u64, u64) {
    let quota_us = u64::from(quota_percent.get()) * (CPU_PERIOD_US / 100);
    (quota_us, CPU_PERIOD_US)
}

/// Format the `cpu.max` control file value for `quota_percent`.
#[must_use]
pub fn cpu_max_value(quota_percent: NonZeroU32) -> String {
    let (quota, period) = cpu_max_pair(quota_percent);
    format!("{quota} {period}")
}

/// Serialize name changes between supervisors, including the gap between
/// mkdirat and opening the new directory. A fresh open file description
/// releases the lock on drop, independently of the retained parent descriptor.
fn lock_parent(parent: BorrowedFd<'_>) -> io::Result<fs::File> {
    let lock = fs::File::from(open_child(parent, ".")?);
    lock.lock()?;
    Ok(lock)
}

/// Owns a created cgroup v2 directory and tears it down on drop.
///
/// The child lock covers the entire lifetime, including startup before
/// cgroup.events reports any processes. The parent lock covers only name
/// changes. The cgroup root must be exclusively managed by billet.
#[derive(Debug)]
pub struct Guard {
    path: PathBuf,
    parent_fd: OwnedFd,
    name: String,
    dir_fd: fs::File,
    dev: u64,
    ino: u64,
}

impl Guard {
    /// Create `<root>/<name>` and apply `config.limits`.
    ///
    /// A stale empty cgroup directory (`populated 0`) left over from a crash
    /// is reclaimed; an existing populated cgroup belonging to another
    /// live instance is refused rather than killed.
    ///
    /// # Errors
    ///
    /// [`Error::Cgroup`] if the name is invalid, an already-populated cgroup
    /// exists at that path, the directory cannot be created, or any controller
    /// file cannot be written.
    pub fn create(config: &Config) -> Result<Self> {
        if !is_valid_name(&config.name) {
            return Err(Error::cgroup(
                &config.root,
                format!("invalid cgroup service name {:?}", config.name),
            ));
        }
        config
            .limits
            .validate()
            .map_err(|e| Error::cgroup(&config.root, e.to_string()))?;
        let parent_fd = open_dir(&config.root)
            .map_err(|e| Error::cgroup(&config.root, format!("opening cgroup root: {e}")))?;
        // Checked through the descriptor used from here on, so the answer is
        // about the directory billet writes to.
        match fstatfs(&parent_fd).map(|fs| i128::from(fs.f_type)) {
            Ok(CGROUP2_SUPER_MAGIC) => Self::create_in(config, parent_fd),
            Ok(_) => Err(Error::cgroup(
                &config.root,
                "not a cgroup v2 mount (mount -t cgroup2 cgroup2 <root> at boot)",
            )),
            Err(e) => Err(Error::cgroup(
                &config.root,
                format!("statfs cgroup root: {e}"),
            )),
        }
    }

    /// [`Guard::create`] after the root is open and known to be cgroup v2.
    fn create_in(config: &Config, parent_fd: OwnedFd) -> Result<Self> {
        let path = config.root.join(&config.name);
        let fail = |what: &str, e: io::Error| Error::cgroup(&path, format!("{what}: {e}"));
        let name = config.name.as_str();
        let parent = parent_fd.as_fd();
        enable_controllers(parent, &config.limits.controllers()).map_err(|e| {
            Error::cgroup(
                &config.root,
                format!("enabling controllers for children: {e}"),
            )
        })?;
        let transaction = lock_parent(parent).map_err(|e| fail("locking cgroup root", e))?;
        let claim = || {
            let dir = fs::File::from(
                open_child(parent, name).map_err(|e| fail("opening cgroup directory", e))?,
            );
            dir.try_lock()
                .map_err(|e| Error::cgroup(&path, format!("cgroup is populated or in use: {e}")))?;
            Ok::<_, Error>(dir)
        };
        let mkdir = || mkdirat(parent, name, Mode::from_raw_mode(0o755));

        match mkdir() {
            Ok(()) => {}
            Err(Errno::EXIST) => {
                let stale = claim()?;
                let events = read_rel(&stale, "cgroup.events");
                if events.is_ok_and(|s| !is_cgroup_populated(s.as_bytes())) {
                    unlinkat(parent, name, AtFlags::REMOVEDIR)
                        .map_err(|e| fail("removing stale cgroup directory", e.into()))?;
                    mkdir().map_err(|e| fail("creating cgroup directory", e.into()))?;
                } else {
                    return Err(Error::cgroup(
                        &path,
                        "cgroup already exists and is populated by another running instance",
                    ));
                }
            }
            Err(e) => return Err(fail("creating cgroup directory", e.into())),
        }

        let dir_fd = claim()?;
        drop(transaction);
        let meta = fstat(&dir_fd).map_err(|e| fail("stat cgroup directory", io::Error::from(e)))?;
        let guard = Self {
            path,
            name: name.to_owned(),
            parent_fd,
            dir_fd,
            dev: meta.st_dev,
            ino: meta.st_ino,
        };
        guard.apply_limits(&config.limits)?;
        Ok(guard)
    }

    /// Open the membership file in the same cgroup that received the limits.
    pub(crate) fn membership_file(&self) -> Result<OwnedFd> {
        open_control(&self.dir_fd, "cgroup.procs")
            .map_err(|e| Error::cgroup(&self.path, format!("opening cgroup.procs: {e}")))
    }

    /// Path to the created cgroup directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn apply_limits(&self, limits: &Limits) -> Result<()> {
        if let Some(cpus) = &limits.cpus {
            self.pin_cpus(cpus)?;
        }
        if let Some(bytes) = limits.memory_high {
            self.write_ctl("memory.high", &bytes.to_string())?;
        }
        if let Some(bytes) = limits.memory_max {
            self.write_ctl("memory.max", &bytes.to_string())?;
            // Disallow swap when memory.swap.max exists; kernels with CONFIG_SWAP=n
            // omit the file, which is fine.
            match write_rel(&self.dir_fd, "memory.swap.max", "0") {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(Error::cgroup(
                        &self.path,
                        format!("writing memory.swap.max: {e}"),
                    ));
                }
            }
        }
        if let Some(pids) = limits.pids_max {
            self.write_ctl("pids.max", &pids.to_string())?;
        }
        if limits.oom_group {
            self.write_ctl("memory.oom.group", "1")?;
        }
        if let Some(pct) = limits.cpu_quota_percent {
            self.write_ctl("cpu.max", &cpu_max_value(pct))?;
        }
        if let Some(weight) = limits.cpu_weight {
            self.write_ctl("cpu.weight", &weight.to_string())?;
        }
        Ok(())
    }

    /// Write `cpuset.cpus`, then require `cpuset.cpus.effective` to be exactly
    /// that set. The kernel grants only CPUs that are online and allowed to
    /// the parent, and if it can grant none it silently falls back to every
    /// CPU of the parent: either way the service would not run where the spec
    /// says, so billet refuses.
    fn pin_cpus(&self, cpus: &CpuList) -> Result<()> {
        let wanted = cpus.to_string();
        self.write_ctl("cpuset.cpus", &wanted)?;
        let effective = read_rel(&self.dir_fd, "cpuset.cpus.effective").map_err(|e| {
            Error::cgroup(&self.path, format!("reading cpuset.cpus.effective: {e}"))
        })?;
        let effective = effective.trim();
        if CpuList::parse(effective).as_ref() == Ok(cpus) {
            return Ok(());
        }
        Err(Error::cgroup(
            &self.path,
            format!(
                "cpuset.cpus {wanted} is not fully available: the kernel granted {effective:?}"
            ),
        ))
    }

    fn write_ctl(&self, file: &str, value: &str) -> Result<()> {
        write_rel(&self.dir_fd, file, value).map_err(|e| {
            let hint = if e.kind() == io::ErrorKind::NotFound {
                " (is its controller enabled in the parent's cgroup.subtree_control?)"
            } else {
                ""
            };
            Error::cgroup(&self.path, format!("writing {file}={value}: {e}{hint}"))
        })
    }

    /// Kill any remaining processes in the cgroup and remove its directory,
    /// provided `(dev, ino)` still matches the directory created by [`Guard::create`].
    pub fn cleanup(&self) {
        let parent = self.parent_fd.as_fd();
        let _transaction = match lock_parent(parent) {
            Ok(lock) => lock,
            Err(e) => {
                eprintln!(
                    "billet: locking cgroup root for {}: {e}",
                    self.path.display()
                );
                return;
            }
        };
        let Ok(meta) = statat(parent, self.name.as_str(), AtFlags::SYMLINK_NOFOLLOW) else {
            return;
        };
        if (meta.st_dev, meta.st_ino) != (self.dev, self.ino) {
            return;
        }
        kill_and_remove(&self.dir_fd, parent, &self.name, &self.path);
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// Move the calling process into `cgroup_dir` by writing `"0"` to `cgroup.procs`.
///
/// # Errors
///
/// [`Error::Cgroup`] if `cgroup.procs` cannot be written.
pub fn join(cgroup_dir: &Path) -> Result<()> {
    let dir_fd = open_dir(cgroup_dir)
        .map_err(|e| Error::cgroup(cgroup_dir, format!("opening cgroup directory: {e}")))?;
    write_rel(&dir_fd, "cgroup.procs", "0")
        .map_err(|e| Error::cgroup(cgroup_dir, format!("joining cgroup.procs: {e}")))
}

#[cfg(test)]
mod tests;
