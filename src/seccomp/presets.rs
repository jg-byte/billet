// SPDX-License-Identifier: Apache-2.0

//! Expand named sets into OCI rules before normal cross-architecture validation.
use std::collections::BTreeSet;

use serde::Deserialize;

use super::profile::{
    LinuxSeccomp, LinuxSeccompAction, LinuxSeccompArg, LinuxSeccompOperator, LinuxSyscall,
};

/// System calls to permit, given as named sets instead of an OCI profile.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Presets {
    sets: Vec<Set>,
    /// `None` when omitted: `service` then allows `unix`, `inet` and `inet6`.
    #[serde(default)]
    socket_families: Option<BTreeSet<Family>>,
    #[serde(default)]
    allow: BTreeSet<String>,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
enum Set {
    Core,
    Net,
    FsWrite,
    Threads,
    Timers,
    Spawn,
    Clock,
    Service,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
enum Family {
    Unix = 1,
    Inet = 2,
    Inet6 = 10,
    Netlink = 16,
    Packet = 17,
}

impl Presets {
    pub(crate) fn expand(self) -> Result<LinuxSeccomp, String> {
        let mut names = self.allow;
        if names.contains("socket") {
            return Err("use socketFamilies to allow socket".into());
        }
        let mut core = false;
        let mut threads = false;
        let mut spawn = false;
        let mut service = false;
        for set in self.sets {
            let groups: &[&str] = match set {
                Set::Core => {
                    core = true;
                    &[CORE]
                }
                Set::Net => &[NET],
                Set::FsWrite => &[FS_WRITE],
                Set::Threads => {
                    threads = true;
                    &[THREADS]
                }
                Set::Timers => &[TIMERS],
                Set::Spawn => {
                    spawn = true;
                    &[SPAWN]
                }
                Set::Clock => &[CLOCK],
                Set::Service => {
                    (core, threads, spawn, service) = (true, true, true, true);
                    &SERVICE_GROUPS
                }
            };
            for group in groups {
                names.extend(group.split_ascii_whitespace().map(str::to_owned));
            }
        }
        if core {
            names.extend(SANDBOX.split_ascii_whitespace().map(str::to_owned));
        }
        let mut rules = Vec::new();
        if !names.is_empty() {
            rules.push(LinuxSyscall {
                names: names.iter().cloned().collect(),
                action: LinuxSeccompAction::ScmpActAllow,
                errno_ret: None,
                args: None,
            });
        }
        if names.contains("prlimit64") {
            rules.push(LinuxSyscall {
                names: vec!["prlimit64".into()],
                action: LinuxSeccompAction::ScmpActKillProcess,
                errno_ret: None,
                args: Some(vec![LinuxSeccompArg {
                    index: 0,
                    value: 0,
                    value_two: None,
                    op: LinuxSeccompOperator::ScmpCmpNe,
                }]),
            });
        }
        if (threads || spawn) && (names.contains("clone") || names.contains("clone3")) {
            return Err(
                "threads/spawn cannot be combined with unrestricted clone or clone3".into(),
            );
        }
        let mut prctl_options = Vec::new();
        if core {
            prctl_options.extend([libc::PR_SET_NO_NEW_PRIVS, libc::PR_GET_NO_NEW_PRIVS]);
        }
        if threads {
            // Rust names worker threads through prctl.
            prctl_options.extend([libc::PR_SET_NAME, libc::PR_GET_NAME]);
        }
        push_prctl_rules(&prctl_options, &mut rules);
        if spawn {
            push_clone_rules(&mut rules, false);
        } else if threads {
            push_clone_rules(&mut rules, true);
        }
        let families = match self.socket_families {
            Some(families) => families,
            None if service => BTreeSet::from([Family::Unix, Family::Inet, Family::Inet6]),
            None => BTreeSet::new(),
        };
        if !families.is_empty() {
            push_socket_rules(&families, &mut rules);
        }
        if rules.is_empty() {
            return Err("empty seccompPresets".into());
        }
        Ok(LinuxSeccomp {
            default_action: LinuxSeccompAction::ScmpActKillProcess,
            default_errno_ret: None,
            architectures: None,
            flags: None,
            listener_path: None,
            listener_metadata: None,
            syscalls: Some(rules),
        })
    }
}

/// Allow `prctl` only for the given options (its first argument).
fn push_prctl_rules(options: &[libc::c_int], rules: &mut Vec<LinuxSyscall>) {
    for &option in options {
        rules.push(LinuxSyscall {
            names: vec!["prctl".into()],
            action: LinuxSeccompAction::ScmpActAllow,
            errno_ret: None,
            args: Some(vec![LinuxSeccompArg {
                index: 0,
                value: u64::from(option.cast_unsigned()),
                value_two: None,
                op: LinuxSeccompOperator::ScmpCmpEq,
            }]),
        });
    }
}

/// Allow `clone` without namespace creation (`CLONE_NEW*` clear), optionally
/// requiring `CLONE_THREAD`, and return `ENOSYS` for `clone3` so glibc/musl
/// fall back to `clone`.
fn push_clone_rules(rules: &mut Vec<LinuxSyscall>, require_thread: bool) {
    let ns_flags = libc::CLONE_NEWNS
        | libc::CLONE_NEWUTS
        | libc::CLONE_NEWIPC
        | libc::CLONE_NEWUSER
        | libc::CLONE_NEWPID
        | libc::CLONE_NEWNET
        | libc::CLONE_NEWCGROUP
        | libc::CLONE_NEWTIME;
    let (mask, expected) = if require_thread {
        (
            u64::from((libc::CLONE_THREAD | ns_flags).cast_unsigned()),
            u64::from(libc::CLONE_THREAD.cast_unsigned()),
        )
    } else {
        (u64::from(ns_flags.cast_unsigned()), 0)
    };
    rules.push(LinuxSyscall {
        names: vec!["clone".into()],
        action: LinuxSeccompAction::ScmpActAllow,
        errno_ret: None,
        args: Some(vec![LinuxSeccompArg {
            index: 0,
            value: mask,
            value_two: Some(expected),
            op: LinuxSeccompOperator::ScmpCmpMaskedEq,
        }]),
    });
    rules.push(LinuxSyscall {
        names: vec!["clone3".into()],
        action: LinuxSeccompAction::ScmpActErrno,
        errno_ret: Some(libc::ENOSYS.cast_unsigned()),
        args: None,
    });
}

fn push_socket_rules(families: &BTreeSet<Family>, rules: &mut Vec<LinuxSyscall>) {
    const LEGACY_SOCK_PACKET: u64 = 10;
    // Linux also accepts the legacy SOCK_PACKET type via AF_INET.
    if families.contains(&Family::Inet) && !families.contains(&Family::Packet) {
        rules.push(LinuxSyscall {
            names: vec!["socket".into()],
            action: LinuxSeccompAction::ScmpActErrno,
            errno_ret: Some(libc::EAFNOSUPPORT.cast_unsigned()),
            args: Some(vec![
                LinuxSeccompArg {
                    index: 0,
                    value: u64::from(libc::AF_INET.cast_unsigned()),
                    value_two: None,
                    op: LinuxSeccompOperator::ScmpCmpEq,
                },
                LinuxSeccompArg {
                    index: 1,
                    value: 15,
                    value_two: Some(LEGACY_SOCK_PACKET),
                    op: LinuxSeccompOperator::ScmpCmpMaskedEq,
                },
            ]),
        });
    }
    let mut others = Vec::new();
    for &family in families {
        let value = u64::from(family as u32);
        rules.push(LinuxSyscall {
            names: vec!["socket".into()],
            action: LinuxSeccompAction::ScmpActAllow,
            errno_ret: None,
            args: Some(vec![LinuxSeccompArg {
                index: 0,
                value,
                value_two: None,
                op: LinuxSeccompOperator::ScmpCmpEq,
            }]),
        });
        others.push(LinuxSeccompArg {
            index: 0,
            value,
            value_two: None,
            op: LinuxSeccompOperator::ScmpCmpNe,
        });
    }
    rules.push(LinuxSyscall {
        names: vec!["socket".into()],
        action: LinuxSeccompAction::ScmpActErrno,
        errno_ret: Some(libc::EAFNOSUPPORT.cast_unsigned()),
        args: Some(others),
    });
}

const CORE: &str =
    "access arch_prctl brk clock_getres clock_gettime clock_nanosleep close dup dup2 dup3
epoll_create epoll_create1 epoll_ctl epoll_pwait epoll_pwait2 epoll_wait eventfd eventfd2
execve exit exit_group faccessat faccessat2 fcntl fstat fstatat futex getcwd getdents
getdents64 getegid geteuid getgid getpid getppid getrandom getresgid getresuid getrlimit
gettid gettimeofday getuid lseek lstat madvise mmap mprotect mremap munmap nanosleep
newfstatat open openat pipe pipe2 poll ppoll pread64 prlimit64 pselect6 pwrite64 read readlink
readlinkat readv restart_syscall rseq rt_sigaction rt_sigprocmask rt_sigreturn
sched_getaffinity sched_yield select set_robust_list set_tid_address sigaltstack stat statx
tgkill time tkill uname write writev";

/// Calls that can only narrow what the caller may do, so that a daemon that
/// restricts itself further (its own seccomp filter or Landlock ruleset) is not
/// killed for trying. `core` also allows setting and reading `no_new_privs`,
/// which billet has already set and nothing can clear.
const SANDBOX: &str = "landlock_add_rule landlock_create_ruleset landlock_restrict_self seccomp";

const NET: &str =
    "accept accept4 bind connect getpeername getsockname getsockopt listen recvfrom recvmmsg
recvmsg sendmmsg sendmsg sendto setsockopt shutdown";

const FS_WRITE: &str =
    "chmod fchmod fchmodat fdatasync fsync ftruncate mkdir mkdirat rename renameat renameat2 rmdir
umask unlink unlinkat utimensat";

const THREADS: &str = "membarrier get_robust_list";

const TIMERS: &str = "alarm getitimer setitimer timerfd_create timerfd_gettime timerfd_settime";

const SPAWN: &str = "chdir fchdir fork getpgid kill setpgid setsid vfork wait4 waitid";

const CLOCK: &str = "adjtimex clock_adjtime clock_settime settimeofday";

/// What `service` adds to the other sets except `clock`: the rest of what a
/// typical daemon calls. Every name is also in systemd's `@system-service`, and
/// none is in a group a unit commonly denies (`@privileged`, `@resources`,
/// `@setuid`, `@chown`, `@memlock`, `@aio`, ...), so `billet import` can treat
/// such a deny-list as already enforced.
const SERVICE: &str =
    "capget close_range copy_file_range execveat fadvise64 fallocate fgetxattr flistxattr flock
fstatfs futex_waitv getcpu getgroups getpgrp getpriority getrusage getsid getxattr
inotify_add_watch inotify_init inotify_init1 inotify_rm_watch ioctl ioprio_get lgetxattr link
linkat listxattr llistxattr memfd_create msync openat2 pause pidfd_open pidfd_send_signal preadv
preadv2 pwritev pwritev2 readahead rt_sigpending rt_sigsuspend rt_sigtimedwait
sched_get_priority_max sched_get_priority_min sched_getattr sched_getparam sched_getscheduler
sendfile signalfd signalfd4 socketpair splice statfs symlink symlinkat sync_file_range syncfs
sysinfo tee timer_create timer_delete timer_getoverrun timer_gettime timer_settime times
truncate";

/// Everything `service` names outright. Its `clone`, `prctl` and `socket` rules
/// come from `spawn`, `core` and `threads`, and its default socket families.
const SERVICE_GROUPS: [&str; 7] = [CORE, NET, FS_WRITE, THREADS, TIMERS, SPAWN, SERVICE];

/// Each set's name, as a spec spells it, and the syscalls it names outright.
const SETS: [(&str, &str); 7] = [
    ("core", CORE),
    ("net", NET),
    ("fsWrite", FS_WRITE),
    ("threads", THREADS),
    ("timers", TIMERS),
    ("spawn", SPAWN),
    ("clock", CLOCK),
];

fn in_group(group: &str, name: &str) -> bool {
    group.split_ascii_whitespace().any(|n| n == name)
}

/// The preset sets that allow syscall `name` outright, smallest first, for
/// `billet explain` to suggest. Empty for a name only `allow` can add, and for
/// `clone`, `prctl` and `socket`, which presets allow only with conditions.
#[must_use]
pub fn sets_allowing(name: &str) -> Vec<&'static str> {
    let mut sets: Vec<&'static str> = SETS
        .iter()
        .filter(|(_, group)| in_group(group, name))
        .map(|(set, _)| *set)
        .collect();
    if in_group(SANDBOX, name) && !sets.contains(&"core") {
        sets.insert(0, "core");
    }
    if in_group(SANDBOX, name) || SERVICE_GROUPS.iter().any(|group| in_group(group, name)) {
        sets.push("service");
    }
    sets
}

#[cfg(test)]
mod tests;
