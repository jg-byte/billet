// SPDX-License-Identifier: Apache-2.0

//! seccomp: an OCI runtime-spec profile, enforced with seccompiler.
//!
//! * [`profile`]: load an OCI `linux.seccomp` profile (JSON) and resolve it for one
//!   ABI, refusing anything that cannot be enforced exactly as written;
//! * [`filter`]: plan the seccompiler filters that make the kernel do what the
//!   profile means, and install them;
//! * [`Arch`] / [`NEVER`]: syscall names per architecture, and the syscalls no
//!   profile may permit.
//!
//! Which syscalls a daemon needs is not decided here: each service supplies its
//! own OCI `linux.seccomp` profile inside its confinement spec.

pub mod filter;
pub mod presets;
pub mod profile;

pub use filter::{Abi, Filters, NATIVE};
pub use profile::{Checked, load};

/// A kernel syscall table. Syscall numbers differ between architectures.
///
/// Names resolve through the `syscalls` crate's per-architecture tables, so either
/// host can resolve both architectures' profiles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, clap::ValueEnum)]
pub enum Arch {
    /// 64-bit ARM.
    Aarch64,
    /// 64-bit x86.
    #[value(name = "x86_64")]
    X86_64,
}

impl Arch {
    /// Every architecture with syscall tables.
    pub const ALL: [Self; 2] = [Self::Aarch64, Self::X86_64];

    /// The architecture's name, as `--arch` spells it.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Aarch64 => "aarch64",
            Self::X86_64 => "x86_64",
        }
    }

    /// The number of syscall `name` on this architecture, if it has one.
    #[must_use]
    pub fn resolve(self, name: &str) -> Option<i32> {
        match self {
            Self::Aarch64 => name
                .parse::<::syscalls::aarch64::Sysno>()
                .ok()
                .map(|s| s.id()),
            Self::X86_64 => name
                .parse::<::syscalls::x86_64::Sysno>()
                .ok()
                .map(|s| s.id()),
        }
    }

    /// The name of syscall `number` on this architecture, if it has one.
    #[must_use]
    pub fn name_of(self, number: i64) -> Option<&'static str> {
        let id = usize::try_from(number).ok()?;
        match self {
            Self::Aarch64 => ::syscalls::aarch64::Sysno::new(id)
                .as_ref()
                .map(::syscalls::aarch64::Sysno::name),
            Self::X86_64 => ::syscalls::x86_64::Sysno::new(id)
                .as_ref()
                .map(::syscalls::x86_64::Sysno::name),
        }
    }

    /// The architecture an audit record's `arch` field names: the kernel's
    /// `AUDIT_ARCH_*` value in hexadecimal, or its name as `ausearch -i` prints it.
    #[must_use]
    pub fn from_audit(field: &str) -> Option<Self> {
        const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
        const AUDIT_ARCH_AARCH64: u32 = 0xc000_00b7;
        match field {
            "x86_64" => return Some(Self::X86_64),
            "aarch64" => return Some(Self::Aarch64),
            _ => {}
        }
        let hex = field.strip_prefix("0x").unwrap_or(field);
        match u32::from_str_radix(hex, 16).ok()? {
            AUDIT_ARCH_X86_64 => Some(Self::X86_64),
            AUDIT_ARCH_AARCH64 => Some(Self::Aarch64),
            _ => None,
        }
    }
}

/// Syscalls no profile may permit (allow, log, or trace): they bypass or disable
/// the confinement itself, or reach kernel attack surface confined daemons should
/// not access. A profile that permits one is rejected before anything is applied.
pub const NEVER: &[&str] = &[
    "ptrace",
    "process_vm_readv",
    "process_vm_writev",
    "kexec_load",
    "kexec_file_load",
    "init_module",
    "finit_module",
    "delete_module",
    "bpf",
    "mount",
    "umount2",
    "pivot_root",
    "keyctl",
    "add_key",
    "request_key",
    "perf_event_open",
    "userfaultfd",
    "setns",
    "unshare",
    "swapon",
    "swapoff",
    "reboot",
    "fsopen",
    "fsconfig",
    "fsmount",
    "fspick",
    "move_mount",
    "open_tree",
    "mount_setattr",
    "name_to_handle_at",
    "open_by_handle_at",
    "io_uring_setup",
    "io_uring_enter",
    "io_uring_register",
    "quotactl",
    "acct",
    "personality",
    "mknodat",
    "mknod",
    "ioperm",
    "iopl",
    "modify_ldt",
    "process_madvise",
    "pidfd_getfd",
];

/// The numbers of [`NEVER`] on `arch` (a name `arch` lacks has no number to permit).
#[must_use]
pub fn never_on(arch: Arch) -> Vec<i32> {
    NEVER.iter().filter_map(|name| arch.resolve(name)).collect()
}

#[cfg(test)]
mod tests;
