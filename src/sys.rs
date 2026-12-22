// SPDX-License-Identifier: Apache-2.0

//! `unsafe` syscall shims for `billet`.
//!
//! `rustix` marks `unshare_unsafe` and `sigprocmask` as unsafe because calling
//! them carelessly in a multithreaded process violates Rust's thread-safety
//! invariants. Every other module in `billet` keeps `unsafe_code = "deny"`.
#![expect(
    unsafe_code,
    reason = "syscall shims; every other module keeps unsafe_code denied"
)]

use std::io;
use std::marker::PhantomData;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};

use rustix::thread::{UnshareFlags, unshare_unsafe};

/// Fail unless this process has exactly one thread.
///
/// Signal masks and dispositions, descriptor numbers and namespace membership
/// belong to the whole process. With one thread, nothing else can change them
/// between a check and the use that relies on it: only the calling thread
/// could start another, and billet starts none.
///
/// `unshare(CLONE_VM)` is the check. It changes nothing, and the kernel
/// refuses it with `EINVAL` from a process that has another thread or shares
/// its memory. A seccomp filter, as container runtimes install, may refuse
/// `unshare` itself; procfs answers then.
pub(crate) fn single_threaded() -> io::Result<()> {
    // SAFETY: CLONE_VM alone unshares nothing: the call fails or changes nothing.
    if unsafe { libc::unshare(libc::CLONE_VM) } == 0 {
        return Ok(());
    }
    let refused = io::Error::last_os_error();
    let threads = match refused.raw_os_error() {
        Some(libc::EINVAL) => None,
        Some(libc::EPERM | libc::ENOSYS) => {
            let status = std::fs::read_to_string("/proc/self/status")?;
            Some(
                status_field(&status, "Threads:")
                    .ok_or_else(|| io::Error::other("/proc/self/status has no Threads: field"))?,
            )
        }
        _ => return Err(refused),
    };
    match threads {
        Some(1) => Ok(()),
        _ => Err(io::Error::other(
            "billet must be single-threaded to change process-wide state",
        )),
    }
}

/// [`single_threaded`], except in unit tests: libtest runs each test on a
/// thread of its own. The integration tests run the billet binary, where the
/// check applies.
fn require_single_thread() -> io::Result<()> {
    if cfg!(test) {
        Ok(())
    } else {
        single_threaded()
    }
}

/// The unsigned number after `field` (such as `"PPid:"`) in the text of a
/// procfs `status` file.
pub(crate) fn status_field(status: &str, field: &str) -> Option<u32> {
    let value = status
        .lines()
        .find_map(|line| line.strip_prefix(field))?
        .trim_ascii();
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

/// Only the init and payload may share the mount namespace. A `pivot_root`
/// there must leave the supervisor's view of the cgroup mount intact.
pub(crate) fn unshare_init(private_net: bool) -> io::Result<()> {
    let mut flags = UnshareFlags::NEWIPC | UnshareFlags::NEWNS | UnshareFlags::NEWUTS;
    if private_net {
        flags |= UnshareFlags::NEWNET;
    }
    private_mount_namespace(flags)
}

/// Build a root in its own mount namespace even for a spec without PID isolation.
pub(crate) fn unshare_mounts() -> io::Result<()> {
    private_mount_namespace(UnshareFlags::NEWNS)
}

fn private_mount_namespace(flags: UnshareFlags) -> io::Result<()> {
    use rustix::mount::{MountPropagationFlags, mount_change};
    require_single_thread()?;
    // SAFETY: the process has one thread and the flags never include CLONE_FILES.
    unsafe { unshare_unsafe(flags) }?;
    mount_change(
        "/",
        MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
    )?;
    Ok(())
}

/// Bring `lo` up inside the current private network namespace via `SIOCSIFFLAGS`.
pub(crate) fn bring_loopback_up() -> io::Result<()> {
    use rustix::net::{AddressFamily, SocketFlags, SocketType, socket_with};

    let sock = socket_with(
        AddressFamily::INET,
        SocketType::DGRAM,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(io::Error::from)?;
    #[allow(
        clippy::useless_conversion,
        reason = "libc::Ioctl is c_ulong, the SIOC* type, on glibc but c_int on musl"
    )]
    let (get_flags, set_flags) = (
        libc::Ioctl::try_from(libc::SIOCGIFFLAGS).expect("SIOCGIFFLAGS fits"),
        libc::Ioctl::try_from(libc::SIOCSIFFLAGS).expect("SIOCSIFFLAGS fits"),
    );
    let up = libc::c_short::try_from(libc::IFF_UP | libc::IFF_RUNNING)
        .expect("IFF_UP | IFF_RUNNING fits in c_short");
    // SAFETY: `ifreq` holds only integers, byte arrays and unions of them, so
    // all-zero bytes are a valid value.
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    req.ifr_name[0] = libc::c_char::try_from(b'l').expect("ASCII fits in c_char");
    req.ifr_name[1] = libc::c_char::try_from(b'o').expect("ASCII fits in c_char");
    // SAFETY: `sock` is open and `req` is a valid `ifreq` that outlives the call,
    // naming "lo" with the trailing NUL inside `IFNAMSIZ`.
    if unsafe { libc::ioctl(sock.as_raw_fd(), get_flags, &raw mut req) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: every field of the `ifr_ifru` union is plain data and the union is
    // initialized (zeroed, then filled in by SIOCGIFFLAGS).
    unsafe { req.ifr_ifru.ifru_flags |= up };
    // SAFETY: as for SIOCGIFFLAGS above.
    if unsafe { libc::ioctl(sock.as_raw_fd(), set_flags, &raw mut req) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// `NSFS_MAGIC` from `<linux/magic.h>`.
const NSFS_MAGIC: i128 = 0x6e73_6673;

/// Join an existing network namespace at `path` (e.g. `/run/netns/<name>` or `/proc/<pid>/ns/net`).
pub(crate) fn join_netns(path: &std::path::Path) -> io::Result<()> {
    use rustix::fs::{Mode, OFlags, fstatfs, open};

    let fd = open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOCTTY,
        Mode::empty(),
    )?;
    let fs = fstatfs(&fd).map_err(io::Error::from)?;
    if i128::from(fs.f_type) != NSFS_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a Linux namespace file", path.display()),
        ));
    }
    require_single_thread()?;
    // SAFETY: the process has one thread (checked above) and `fd` is a live
    // nsfs descriptor.
    // The kernel enforces that `fd` is specifically a network namespace (`EINVAL` otherwise).
    syscall_status(libc::c_long::from(unsafe {
        libc::setns(fd.as_raw_fd(), libc::CLONE_NEWNET)
    }))
}

pub(crate) fn unshare_pid() -> io::Result<()> {
    require_single_thread()?;
    // SAFETY: the process has one thread (checked above).
    Ok(unsafe { unshare_unsafe(UnshareFlags::NEWPID) }?)
}

/// Whether the real, effective or saved UID is 0. A process with any of them
/// can become root again, so a daemon that keeps them is root.
pub(crate) fn holds_root_uid() -> bool {
    let (mut real, mut effective, mut saved) = (0, 0, 0);
    // SAFETY: the pointers are to live, writable locals. getresuid(2) fails
    // only for an invalid address, so it cannot fail here.
    let ret = unsafe { libc::getresuid(&raw mut real, &raw mut effective, &raw mut saved) };
    // Report root on the impossible failure, which asks for an explicit identity.
    ret != 0 || real == 0 || effective == 0 || saved == 0
}

/// Lowest file descriptor above POSIX stdio (`stdin`, `stdout`, `stderr`).
pub(crate) const FIRST_NON_STDIO_FD: i32 = libc::STDERR_FILENO + 1;

/// Borrow inherited descriptors only during single-threaded startup. Keep
/// this token private so the borrows cannot outlive the validation step.
struct InheritedFds(PhantomData<*const ()>);

impl InheritedFds {
    fn new() -> io::Result<Self> {
        require_single_thread()?;
        Ok(Self(PhantomData))
    }

    #[expect(
        clippy::unused_self,
        reason = "the returned descriptor borrows the single-threaded startup token"
    )]
    fn get(&self, raw: i32) -> io::Result<BorrowedFd<'_>> {
        if raw < FIRST_NON_STDIO_FD {
            return Err(io::Error::from_raw_os_error(libc::EBADF));
        }
        // SAFETY: F_GETFL accepts an unchecked number without any pointer.
        let flags = unsafe { libc::fcntl(raw, libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if flags & libc::O_PATH != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("inherited fd {raw} cannot be O_PATH"),
            ));
        }
        // SAFETY: F_GETFL verified a live fd. No caller closes descriptors
        // during this borrow, and startup has no concurrent fd users.
        Ok(unsafe { BorrowedFd::borrow_raw(raw) })
    }
}

/// Preserve stdio and explicitly allowlisted pipe/socket descriptors (`keep_fds`).
/// All other descriptors above stdio are marked CLOEXEC. Call before installing a seccomp filter.
pub(crate) fn cloexec_inherited(keep_fds: &[i32]) -> io::Result<()> {
    use rustix::fs::{FileType, fstat};
    use rustix::io::{FdFlags, fcntl_setfd};

    let inherited = InheritedFds::new()?;
    // SAFETY: scalar arguments only. CLOEXEC preserves Rust's descriptor ownership.
    syscall_status(unsafe {
        libc::syscall(
            libc::SYS_close_range,
            FIRST_NON_STDIO_FD.cast_unsigned(),
            u32::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        )
    })?;
    // Do not clear CLOEXEC on any descriptor until the entire list passes.
    let mut validated = Vec::with_capacity(keep_fds.len());
    for &fd in keep_fds {
        let bfd = inherited.get(fd)?;
        let stat = fstat(bfd)?;
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::Fifo | FileType::Socket => {}
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("kept fd {fd} must be a pipe or socket"),
                ));
            }
        }
        validated.push(bfd);
    }
    for bfd in validated {
        fcntl_setfd(bfd, FdFlags::empty())?;
    }
    Ok(())
}

/// Set this process's `oom_score_adj`, which its children and `execve` keep.
/// Lowering it below the inherited value needs `CAP_SYS_RESOURCE`.
pub(crate) fn set_oom_score_adj(adj: i16) -> io::Result<()> {
    std::fs::write("/proc/self/oom_score_adj", adj.to_string())
}

/// `struct mount_attr` from `<linux/mount.h>`.
#[derive(Debug)]
#[repr(C)]
struct MountAttr {
    attr_set: u64,
    attr_clr: u64,
    propagation: u64,
    userns_fd: u64,
}

fn mount_attr(attrs: rustix::mount::MountAttrFlags) -> io::Result<MountAttr> {
    use rustix::mount::MountAttrFlags as A;
    let managed =
        A::MOUNT_ATTR_RDONLY | A::MOUNT_ATTR_NOSUID | A::MOUNT_ATTR_NODEV | A::MOUNT_ATTR_NOEXEC;
    if !managed.contains(attrs) {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    Ok(MountAttr {
        attr_set: u64::from(attrs.bits()),
        attr_clr: u64::from(managed.difference(attrs).bits()),
        propagation: 0,
        userns_fd: 0,
    })
}

/// Set exactly `attrs` among read-only, `nosuid`, `nodev` and `noexec` on the
/// mount `fd` refers to (not its submounts), clearing the others of the four,
/// in one `mount_setattr` call. Works on a detached mount before it is attached.
pub(crate) fn set_mount_attrs(
    fd: BorrowedFd<'_>,
    attrs: rustix::mount::MountAttrFlags,
) -> io::Result<()> {
    let attr = mount_attr(attrs)?;
    // SAFETY: `fd` is live; the path is an empty, NUL-terminated string used
    // with AT_EMPTY_PATH; `attr` is a readable `struct mount_attr` whose exact
    // size is passed, and the kernel only reads it.
    syscall_status(unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            fd.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH.cast_unsigned(),
            &raw const attr,
            size_of::<MountAttr>(),
        )
    })
}

/// Close the inherited descriptors in `fds`, which must lie above stdio.
///
/// Only for `sockets::open`, which runs before this process opens any
/// descriptor of its own: whatever is in the range came from the supervisor.
pub(crate) fn close_inherited(fds: std::ops::Range<i32>) -> io::Result<()> {
    let Some(last) = fds.end.checked_sub(1).filter(|_| !fds.is_empty()) else {
        return Ok(());
    };
    if fds.start < FIRST_NON_STDIO_FD {
        return Err(io::Error::from_raw_os_error(libc::EBADF));
    }
    require_single_thread()?;
    // SAFETY: scalar arguments only. Nothing in this process owns a descriptor
    // in the range yet (see above), spec validation keeps keepFds out of it,
    // and with one thread (checked above) nothing opens one meanwhile.
    syscall_status(unsafe {
        libc::syscall(
            libc::SYS_close_range,
            fds.start.cast_unsigned(),
            last.cast_unsigned(),
            0u32,
        )
    })
}

/// Close every descriptor above stdio except `keep`.
///
/// For PID 1 once the daemon runs: inherited sockets, kept descriptors and the
/// spec snapshot belong to the daemon, which has its own copies. The caller
/// must name every descriptor it still owns in `keep`.
pub(crate) fn close_all_except(keep: &[i32]) -> io::Result<()> {
    require_single_thread()?;
    let mut keep: Vec<u32> = keep
        .iter()
        .filter(|&&fd| fd >= FIRST_NON_STDIO_FD)
        .map(|&fd| fd.cast_unsigned())
        .collect();
    keep.sort_unstable();
    keep.dedup();
    let close = |first: u32, last: u32| {
        // SAFETY: scalar arguments only. The caller owns nothing in the range
        // (see above), and with one thread nothing opens a descriptor meanwhile.
        syscall_status(unsafe { libc::syscall(libc::SYS_close_range, first, last, 0u32) })
    };
    let mut first = FIRST_NON_STDIO_FD.cast_unsigned();
    for fd in keep {
        if fd > first {
            close(first, fd - 1)?;
        }
        first = fd + 1;
    }
    close(first, u32::MAX)
}

/// Bind `fd` to the network device `name` (`SO_BINDTODEVICE`).
pub(crate) fn set_bind_device(fd: BorrowedFd<'_>, name: &str) -> io::Result<()> {
    let len = libc::socklen_t::try_from(name.len())
        .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: `fd` is live and `name` is readable for `len` bytes. The kernel
    // copies at most IFNAMSIZ - 1 bytes and terminates its copy itself.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            name.as_ptr().cast(),
            len,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The device `fd` is bound to (`SO_BINDTODEVICE`), empty if none.
pub(crate) fn bound_device(fd: BorrowedFd<'_>) -> io::Result<Vec<u8>> {
    let mut buf = [0u8; libc::IFNAMSIZ];
    let mut len = libc::socklen_t::try_from(buf.len())
        .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: `fd` is live; `buf` is writable for `len` bytes, and the kernel
    // stores the length it wrote back into `len`.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            buf.as_mut_ptr().cast(),
            &raw mut len,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    let name = &buf[..usize::try_from(len).map_or(0, |n| n.min(buf.len()))];
    let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
    Ok(name[..end].to_vec())
}

/// The index of network device `name`.
pub(crate) fn device_index(name: &str) -> io::Result<u32> {
    let name =
        std::ffi::CString::new(name).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: `name` is a NUL-terminated string that outlives the call.
    match unsafe { libc::if_nametoindex(name.as_ptr()) } {
        0 => Err(io::Error::last_os_error()),
        index => Ok(index),
    }
}

/// `SO_LOCK_FILTER`, missing from some libc targets.
const SO_LOCK_FILTER: libc::c_int = 44;

/// Attach the classic BPF program `filter` (`[code, jt, jf, k]` each) to `fd`.
pub(crate) fn attach_filter(fd: BorrowedFd<'_>, filter: &[[u32; 4]]) -> io::Result<()> {
    let invalid = || io::Error::from_raw_os_error(libc::EINVAL);
    let mut program = filter
        .iter()
        .map(|&[code, jt, jf, k]| {
            Ok(libc::sock_filter {
                code: u16::try_from(code).map_err(|_| invalid())?,
                jt: u8::try_from(jt).map_err(|_| invalid())?,
                jf: u8::try_from(jf).map_err(|_| invalid())?,
                k,
            })
        })
        .collect::<io::Result<Vec<_>>>()?;
    let fprog = libc::sock_fprog {
        len: u16::try_from(program.len()).map_err(|_| invalid())?,
        filter: program.as_mut_ptr(),
    };
    let len = libc::socklen_t::try_from(size_of::<libc::sock_fprog>()).map_err(|_| invalid())?;
    // SAFETY: `fd` is live, and `fprog` points to `program`, which outlives
    // the call; the kernel copies the program.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            (&raw const fprog).cast(),
            len,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn int_sockopt(fd: BorrowedFd<'_>, option: libc::c_int) -> io::Result<libc::c_int> {
    let mut value: libc::c_int = 0;
    let mut len = libc::socklen_t::try_from(size_of::<libc::c_int>())
        .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: `fd` is live; `value` is writable for `len` bytes.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            option,
            (&raw mut value).cast(),
            &raw mut len,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(value)
}

/// Lock `fd`'s filter (`SO_LOCK_FILTER`), so that it can be neither removed
/// nor replaced.
pub(crate) fn lock_filter(fd: BorrowedFd<'_>) -> io::Result<()> {
    let one: libc::c_int = 1;
    let len = libc::socklen_t::try_from(size_of::<libc::c_int>())
        .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: `fd` is live; `one` is readable for `len` bytes.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_LOCK_FILTER,
            (&raw const one).cast(),
            len,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Remove `fd`'s filter (`SO_DETACH_FILTER`), which a lock refuses.
#[cfg(test)]
pub(crate) fn detach_filter(fd: BorrowedFd<'_>) -> io::Result<()> {
    // The kernel ignores the value, but refuses one shorter than an int.
    let unused: libc::c_int = 0;
    let len = libc::socklen_t::try_from(size_of::<libc::c_int>())
        .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: `fd` is live; `unused` is readable for `len` bytes.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_DETACH_FILTER,
            (&raw const unused).cast(),
            len,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Whether `fd`'s filter is locked.
pub(crate) fn filter_locked(fd: BorrowedFd<'_>) -> io::Result<bool> {
    Ok(int_sockopt(fd, SO_LOCK_FILTER)? != 0)
}

/// The classic BPF program attached to `fd`, empty if none.
pub(crate) fn socket_filter(fd: BorrowedFd<'_>) -> io::Result<Vec<[u32; 4]>> {
    // SO_GET_FILTER counts in instructions, not bytes: asked with room for
    // none, the kernel answers how many there are.
    let mut count: libc::socklen_t = 0;
    // SAFETY: `fd` is live; with a length of 0 the kernel writes only `count`.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_GET_FILTER,
            std::ptr::null_mut(),
            &raw mut count,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    let wanted = usize::try_from(count).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    if wanted == 0 {
        return Ok(Vec::new());
    }
    let mut program = vec![
        libc::sock_filter {
            code: 0,
            jt: 0,
            jf: 0,
            k: 0
        };
        wanted
    ];
    // SAFETY: `fd` is live; `program` is writable for `count` instructions,
    // and the kernel writes back how many it copied.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_GET_FILTER,
            program.as_mut_ptr().cast(),
            &raw mut count,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    program.truncate(usize::try_from(count).unwrap_or(0));
    Ok(program
        .iter()
        .map(|insn| [insn.code.into(), insn.jt.into(), insn.jf.into(), insn.k])
        .collect())
}

/// Bind the packet socket `fd` to `ethertype` on interface `ifindex`.
pub(crate) fn bind_packet(fd: BorrowedFd<'_>, ethertype: u16, ifindex: u32) -> io::Result<()> {
    let invalid = || io::Error::from_raw_os_error(libc::EINVAL);
    // SAFETY: an all-zero sockaddr_ll is valid.
    let mut address: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    address.sll_family = u16::try_from(libc::AF_PACKET).map_err(|_| invalid())?;
    address.sll_protocol = ethertype.to_be();
    address.sll_ifindex = i32::try_from(ifindex).map_err(|_| invalid())?;
    let len = libc::socklen_t::try_from(size_of::<libc::sockaddr_ll>()).map_err(|_| invalid())?;
    // SAFETY: `fd` is live; `address` is a sockaddr_ll readable for `len` bytes.
    let rc = unsafe { libc::bind(fd.as_raw_fd(), (&raw const address).cast(), len) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The ethertype and interface index the packet socket `fd` is bound to.
pub(crate) fn packet_binding(fd: BorrowedFd<'_>) -> io::Result<(u16, u32)> {
    // SAFETY: an all-zero sockaddr_ll is valid.
    let mut address: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    let mut len = libc::socklen_t::try_from(size_of::<libc::sockaddr_ll>())
        .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: `fd` is live; `address` is writable for `len` bytes, and the
    // kernel stores the length it wrote back into `len`.
    let rc = unsafe { libc::getsockname(fd.as_raw_fd(), (&raw mut address).cast(), &raw mut len) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    if i32::from(address.sll_family) != libc::AF_PACKET {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a packet socket",
        ));
    }
    let ifindex = u32::try_from(address.sll_ifindex)
        .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    Ok((u16::from_be(address.sll_protocol), ifindex))
}

/// Run `f` on the inherited socket at descriptor `raw`.
pub(crate) fn with_inherited_socket<T>(
    raw: i32,
    f: impl FnOnce(BorrowedFd<'_>) -> T,
) -> io::Result<T> {
    use rustix::fs::{FileType, fstat};
    let inherited = InheritedFds::new()?;
    let fd = inherited.get(raw)?;
    if FileType::from_raw_mode(fstat(fd)?.st_mode) != FileType::Socket {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a socket"));
    }
    Ok(f(fd))
}

pub(crate) struct ProcessConfig<'a> {
    pub(crate) mdwe: bool,
    pub(crate) cwd: Option<&'a std::path::Path>,
    pub(crate) umask: Option<u32>,
    pub(crate) rlimits: crate::spec::CompiledRlimits,
}

pub(crate) fn harden_process(cfg: &ProcessConfig<'_>) -> io::Result<()> {
    use rustix::fs::Mode;
    use rustix::process::{
        DumpableBehavior, Resource, Rlimit, chdir, set_dumpable_behavior, setrlimit, umask,
    };
    // A regular exec resets dumpability. The core limit survives the exec.
    set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
    setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )?;
    for (resource, limit) in [
        (Resource::Nofile, cfg.rlimits.nofile),
        (Resource::Nproc, cfg.rlimits.nproc),
        (Resource::Fsize, cfg.rlimits.fsize),
        (Resource::Memlock, cfg.rlimits.memlock),
        (Resource::Cpu, cfg.rlimits.cpu),
        (Resource::As, cfg.rlimits.address_space),
        (Resource::Stack, cfg.rlimits.stack),
        (Resource::Msgqueue, cfg.rlimits.msgqueue),
        // No real-time scheduling unless the spec grants it: cpu.max does not
        // bound SCHED_FIFO/SCHED_RR, so one runaway thread would own its CPU.
        (
            Resource::Rtprio,
            Some(
                cfg.rlimits
                    .rtprio
                    .unwrap_or(crate::spec::RlimitPair { soft: 0, hard: 0 }),
            ),
        ),
    ] {
        if let Some(pair) = limit {
            setrlimit(
                resource,
                Rlimit {
                    current: Some(pair.soft),
                    maximum: Some(pair.hard),
                },
            )?;
        }
    }
    if let Some(mask) = cfg.umask {
        umask(Mode::from_raw_mode(mask));
    }
    if let Some(cwd) = cfg.cwd {
        chdir(cwd)?;
    }
    if cfg.mdwe {
        // SAFETY: scalar arguments only, with all unused arguments zero.
        syscall_status(unsafe {
            libc::syscall(
                libc::SYS_prctl,
                libc::PR_SET_MDWE,
                libc::c_ulong::from(libc::PR_MDWE_REFUSE_EXEC_GAIN),
                0usize,
                0usize,
                0usize,
            )
        })?;
    }
    Ok(())
}

pub(crate) fn readiness_pipe() -> io::Result<(io::PipeReader, OwnedFd)> {
    let (reader, writer) = io::pipe()?;
    let writer = if writer.as_raw_fd() < FIRST_NON_STDIO_FD {
        rustix::io::fcntl_dupfd_cloexec(&writer, FIRST_NON_STDIO_FD)?
    } else {
        OwnedFd::from(writer)
    };
    rustix::io::fcntl_setfd(&writer, rustix::io::FdFlags::empty())?;
    Ok((reader, writer))
}

pub(crate) fn wait_child()
-> rustix::io::Result<Option<(rustix::process::Pid, rustix::process::WaitStatus)>> {
    rustix::process::wait(rustix::process::WaitOptions::NOHANG)
}

/// Signals that can be neither blocked nor caught.
const UNBLOCKABLE: [i32; 2] = [libc::SIGKILL, libc::SIGSTOP];

/// Whether a [`Signals`] exists. Each restores the state it found, so two
/// that overlapped and were dropped out of order would leave the wrong mask.
static SIGNALS_EXIST: AtomicBool = AtomicBool::new(false);

/// Receive a set of signals through a `signalfd` instead of by delivery.
///
/// While it exists the signals are blocked on this thread, the process's only
/// one (checked), so the kernel queues each for the descriptor whatever its
/// disposition: a blocked signal is never discarded as ignored, even by a PID
/// namespace's init. Dispositions stay as they were, except `SIGCHLD`, which
/// is set to the default while it exists: an ignored `SIGCHLD` makes the
/// kernel reap children before they can be waited for.
///
/// Dropping it discards the signals still queued, then restores the mask and
/// `SIGCHLD`'s disposition, so a signal that arrives while it exists is read
/// or discarded, and never delivered later under the restored disposition.
pub(crate) struct Signals {
    fd: OwnedFd,
    // Restore the mask before restoring SIGCHLD and releasing exclusivity.
    _blocked: Blocked,
    _sigchld: Option<Disposition>,
    _exclusive: Exclusive,
}

impl Signals {
    pub(crate) fn new(signals: &[i32]) -> io::Result<Self> {
        require_single_thread()?;
        let exclusive = Exclusive::claim()?;
        let mut signals = signals.to_vec();
        signals.sort_unstable();
        signals.dedup();
        // Checks every number before anything changes.
        let set = sigset(&signals)?;
        let sigchld = signals
            .contains(&libc::SIGCHLD)
            .then(|| Disposition::set(libc::SIGCHLD, libc::SIG_DFL))
            .transpose()?;
        let blocked = Blocked::new(set, signals)?;
        // SAFETY: `blocked.set` is an initialized set; -1 asks for a new descriptor.
        let raw = unsafe {
            libc::signalfd(
                -1,
                &raw const blocked.set,
                libc::SFD_CLOEXEC | libc::SFD_NONBLOCK,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: signalfd(-1, ...) returned a new descriptor that nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        Ok(Self {
            fd,
            _blocked: blocked,
            _sigchld: sigchld,
            _exclusive: exclusive,
        })
    }

    /// The next queued signal, or `None` if there is none.
    pub(crate) fn read(&self) -> io::Result<Option<i32>> {
        // ssi_signo is the first native-endian u32 in each signalfd record.
        let mut data = [0; size_of::<libc::signalfd_siginfo>()];
        match rustix::io::read(&self.fd, &mut data) {
            Ok(n) if n == data.len() => Ok(Some(i32::from_ne_bytes([
                data[0], data[1], data[2], data[3],
            ]))),
            Ok(_) => Err(io::Error::other("short signalfd record")),
            Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
}

impl AsFd for Signals {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

/// Join the configured cgroup in the child, before executing PID 1. The
/// supervisor opened this close-on-exec file relative to the pinned cgroup.
pub(crate) fn spawn_init(
    mut cmd: std::process::Command,
    membership: Option<OwnedFd>,
) -> io::Result<std::process::Child> {
    use std::os::unix::process::CommandExt;
    if let Some(fd) = membership {
        // SAFETY: the closure owns the descriptor and the only operation after
        // fork is a single async-signal-safe write of a static byte.
        unsafe {
            cmd.pre_exec(move || match rustix::io::write(&fd, b"0") {
                Ok(1) => Ok(()),
                Ok(_) => Err(io::Error::from_raw_os_error(libc::EIO)),
                Err(e) => Err(e.into()),
            });
        }
    }
    cmd.spawn()
}

/// Linux numbers its signals from 1 to this.
const KERNEL_SIGNALS: i32 = 64;

/// The kernel's `struct sigaction`, which differs from libc's.
#[repr(C)]
struct KernelSigaction {
    handler: libc::sighandler_t,
    flags: u64,
    restorer: u64,
    mask: u64,
}

const _: () = assert!(size_of::<KernelSigaction>() == 32);

/// Set `signal` to `handler`, which is `SIG_DFL` or `SIG_IGN`, by system call:
/// libc's `sigaction` refuses the signals libc reserves for itself.
/// Async-signal-safe.
fn kernel_disposition(signal: i32, handler: libc::sighandler_t) -> io::Result<()> {
    debug_assert!(handler == libc::SIG_DFL || handler == libc::SIG_IGN);
    let action = KernelSigaction {
        handler,
        flags: 0,
        restorer: 0,
        mask: 0,
    };
    // SAFETY: `action` has the kernel's layout and is valid for the call, no old
    // action is asked for, and SIG_DFL and SIG_IGN run no handler code.
    syscall_status(unsafe {
        libc::syscall(
            libc::SYS_rt_sigaction,
            signal,
            &raw const action,
            ptr::null_mut::<KernelSigaction>(),
            size_of::<u64>(),
        )
    })
}

/// Give this process the signal state a service starts with, whatever it
/// inherited: every signal at its default disposition, and nothing blocked.
/// Both last across `execve`. (`std` resets only `SIGPIPE`.)
///
/// Async-signal-safe: it makes only `rt_sigaction` system calls and calls
/// `sigemptyset` and `pthread_sigmask`.
pub(crate) fn reset_signals() -> io::Result<()> {
    for signal in (1..=KERNEL_SIGNALS).filter(|s| !UNBLOCKABLE.contains(s)) {
        kernel_disposition(signal, libc::SIG_DFL)?;
    }
    thread_mask(libc::SIG_SETMASK, &sigset(&[])?, None)
}

/// Spawn `cmd` with the signal state [`reset_signals`] gives. This process
/// keeps its own.
pub(crate) fn spawn_service(cmd: &mut std::process::Command) -> io::Result<std::process::Child> {
    use std::os::unix::process::CommandExt;
    // SAFETY: `reset_signals` is async-signal-safe.
    unsafe { cmd.pre_exec(reset_signals) };
    cmd.spawn()
}

/// The set of `signals`, refusing any that cannot be blocked.
fn sigset(signals: &[i32]) -> io::Result<libc::sigset_t> {
    // SAFETY: `sigset_t` is plain data; sigemptyset initializes it below.
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    // SAFETY: `set` is valid and writable for the call.
    if unsafe { libc::sigemptyset(&raw mut set) } < 0 {
        return Err(io::Error::last_os_error());
    }
    for &signal in signals {
        if UNBLOCKABLE.contains(&signal) {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        // SAFETY: `set` was initialized by sigemptyset.
        if unsafe { libc::sigaddset(&raw mut set, signal) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(set)
}

/// Change this thread's signal mask, as `how` says, to or by `set`.
fn thread_mask(
    how: libc::c_int,
    set: &libc::sigset_t,
    previous: Option<&mut libc::sigset_t>,
) -> io::Result<()> {
    let previous = previous.map_or(ptr::null_mut(), ptr::from_mut);
    // SAFETY: `set` is an initialized set and `previous` is null or writable.
    match unsafe { libc::pthread_sigmask(how, ptr::from_ref(set), previous) } {
        0 => Ok(()),
        errno => Err(io::Error::from_raw_os_error(errno)),
    }
}

/// Ownership of the one [`Signals`] a process may have.
struct Exclusive;

impl Exclusive {
    fn claim() -> io::Result<Self> {
        SIGNALS_EXIST
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .map(|_| Self)
            .map_err(|_| io::Error::from_raw_os_error(libc::EBUSY))
    }
}

impl Drop for Exclusive {
    fn drop(&mut self) {
        SIGNALS_EXIST.store(false, Ordering::Release);
    }
}

/// A signal's disposition before [`Disposition::set`], restored when dropped.
struct Disposition {
    signal: i32,
    previous: libc::sigaction,
}

impl Disposition {
    /// Set `signal` to `handler`, which is `SIG_DFL` or `SIG_IGN`, with no flags.
    fn set(signal: i32, handler: libc::sighandler_t) -> io::Result<Self> {
        debug_assert!(handler == libc::SIG_DFL || handler == libc::SIG_IGN);
        // SAFETY: all-zero bytes are a valid `sigaction`: no flags and an empty mask.
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = handler;
        // SAFETY: as for `action`; the kernel fills it in.
        let mut previous: libc::sigaction = unsafe { std::mem::zeroed() };
        // SAFETY: both are valid for the call, and SIG_DFL and SIG_IGN run no
        // code in this process.
        if unsafe { libc::sigaction(signal, &raw const action, &raw mut previous) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { signal, previous })
    }
}

impl Drop for Disposition {
    fn drop(&mut self) {
        // SAFETY: `previous` is what the kernel reported for this signal, so
        // this reinstalls the disposition the process had.
        unsafe { libc::sigaction(self.signal, &raw const self.previous, ptr::null_mut()) };
    }
}

/// Signals blocked on this thread, which the previous mask replaces when
/// dropped, after the ones still queued are discarded.
struct Blocked {
    set: libc::sigset_t,
    previous: libc::sigset_t,
    signals: Vec<i32>,
    /// The mask belongs to the thread that set it.
    _thread: PhantomData<*const ()>,
}

impl Blocked {
    fn new(set: libc::sigset_t, signals: Vec<i32>) -> io::Result<Self> {
        let mut previous = sigset(&[])?;
        thread_mask(libc::SIG_BLOCK, &set, Some(&mut previous))?;
        Ok(Self {
            set,
            previous,
            signals,
            _thread: PhantomData,
        })
    }
}

impl Drop for Blocked {
    fn drop(&mut self) {
        // Setting SIG_IGN discards a queued signal, and one that arrives before
        // the previous disposition is back is discarded too. SIGCHLD is left
        // out: ignoring it would have the kernel reap children unwaited.
        let mut ignored: Vec<Disposition> = self
            .signals
            .iter()
            .filter(|&&signal| signal != libc::SIGCHLD)
            .filter_map(|&signal| Disposition::set(signal, libc::SIG_IGN).ok())
            .collect();
        let restored = thread_mask(libc::SIG_SETMASK, &self.previous, None);
        debug_assert!(restored.is_ok(), "{restored:?}");
        while let Some(disposition) = ignored.pop() {
            drop(disposition);
        }
    }
}

/// Recover the single inherited readiness writer before opening any other fds.
pub(crate) fn readiness_writer(fd: i32) -> io::Result<std::fs::File> {
    use rustix::fs::{FileType, OFlags, fcntl_getfl, fstat};
    let inherited = InheritedFds::new()?;
    let borrowed = inherited.get(fd)?;
    let pipe = FileType::from_raw_mode(fstat(borrowed)?.st_mode) == FileType::Fifo;
    if !pipe || fcntl_getfl(borrowed)? & OFlags::ACCMODE != OFlags::WRONLY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("readiness descriptor {fd} is not the write end of a pipe"),
        ));
    }
    rustix::io::fcntl_setfd(borrowed, rustix::io::FdFlags::CLOEXEC)?;
    // SAFETY: an inherited descriptor, checked above, that nothing in this
    // process owns: init takes it before opening any descriptor of its own.
    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}

/// Query `LANDLOCK_CREATE_RULESET_VERSION` without creating a ruleset.
pub(crate) fn landlock_version() -> io::Result<i64> {
    // SAFETY: the version query requires a null attribute pointer and size zero.
    let version = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            ptr::null::<u8>(),
            0usize,
            1u32,
        )
    };
    if version < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(version)
    }
}

// Linux v7.4-rc6 include/uapi/linux/landlock.h. Pass only the prefix
// corresponding to the supported ABI. Quiet masks stay zero.
#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
    quiet_access_fs: u64,
    quiet_access_net: u64,
    quiet_scoped: u64,
    handled_permissions: u64,
}

// Namespace and capability rules have identical UAPI layouts.
#[repr(C)]
struct PermissionAttr {
    permissions: u64,
    allowed: u64,
    quiet: u64,
}

#[derive(Clone, Copy)]
pub(crate) enum Permission {
    Namespace,
    Capability,
}

impl Permission {
    pub(crate) const fn mask(self) -> u64 {
        match self {
            Self::Namespace => 1,
            Self::Capability => 2,
        }
    }
}

const fn ruleset_len(version: i64) -> usize {
    match version {
        ..=5 => std::mem::offset_of!(RulesetAttr, scoped),
        6..=9 => std::mem::offset_of!(RulesetAttr, quiet_access_fs),
        10..=11 => std::mem::offset_of!(RulesetAttr, handled_permissions),
        _ => size_of::<RulesetAttr>(),
    }
}

#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[repr(C)]
struct NetPortAttr {
    allowed_access: u64,
    port: u64,
}

const _: () = {
    assert!(ruleset_len(4) == 16 && ruleset_len(6) == 24);
    assert!(ruleset_len(10) == 48 && ruleset_len(12) == 56);
    assert!(size_of::<PermissionAttr>() == 24);
    assert!(size_of::<PathBeneathAttr>() == 12);
    assert!(size_of::<NetPortAttr>() == 16);
    assert!(std::mem::offset_of!(PathBeneathAttr, parent_fd) == 8);
};

pub(crate) struct Ruleset {
    fd: OwnedFd,
    fs: u64,
    net: u64,
    permissions: u64,
}

fn validate_rule(allowed: u64, handled: u64) -> io::Result<()> {
    if allowed == 0 || allowed & !handled != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty or unhandled Landlock access",
        ));
    }
    Ok(())
}

impl Ruleset {
    pub(crate) fn create(
        version: i64,
        fs: u64,
        net: u64,
        scoped: u64,
        handled_permissions: u64,
    ) -> io::Result<Self> {
        let attr = RulesetAttr {
            handled_access_fs: fs,
            handled_access_net: net,
            scoped,
            quiet_access_fs: 0,
            quiet_access_net: 0,
            quiet_scoped: 0,
            handled_permissions,
        };
        let len = ruleset_len(version);
        // SAFETY: len covers an initialized UAPI prefix, read only during this call.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                &raw const attr,
                len,
                0u32,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = i32::try_from(fd).map_err(io::Error::other)?;
        // SAFETY: successful creation returns a fresh descriptor owned by us.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        Ok(Self {
            fd,
            fs,
            net,
            permissions: handled_permissions,
        })
    }

    pub(crate) fn path(&self, file: BorrowedFd<'_>, allowed_access: u64) -> io::Result<()> {
        const PATH_BENEATH: u32 = 1;
        validate_rule(allowed_access, self.fs)?;
        let attr = PathBeneathAttr {
            allowed_access,
            parent_fd: file.as_raw_fd(),
        };
        // SAFETY: PATH_BENEATH matches the packed layout. Both fds remain live.
        let ret = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                self.fd.as_raw_fd(),
                PATH_BENEATH,
                &raw const attr,
                0u32,
            )
        };
        syscall_status(ret)
    }

    pub(crate) fn port(&self, port: u16, allowed_access: u64) -> io::Result<()> {
        const NET_PORT: u32 = 2;
        validate_rule(allowed_access, self.net)?;
        let attr = NetPortAttr {
            allowed_access,
            port: u64::from(port),
        };
        // SAFETY: NET_PORT matches the initialized attribute and the fd remains live.
        let ret = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                self.fd.as_raw_fd(),
                NET_PORT,
                &raw const attr,
                0u32,
            )
        };
        syscall_status(ret)
    }

    pub(crate) fn permission(&self, permission: Permission, allowed: u64) -> io::Result<()> {
        validate_rule(permission.mask(), self.permissions)?;
        // A handled category with no rules denies every member. Empty rules
        // themselves are rejected with ENOMSG.
        if allowed == 0 {
            return Ok(());
        }
        let kind: u32 = match permission {
            Permission::Namespace => 3,
            Permission::Capability => 4,
        };
        let attr = PermissionAttr {
            permissions: permission.mask(),
            allowed,
            quiet: 0,
        };
        // SAFETY: both rule kinds consume the same initialized 24-byte layout.
        let ret = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                self.fd.as_raw_fd(),
                kind,
                &raw const attr,
                0u32,
            )
        };
        syscall_status(ret)
    }

    pub(crate) fn restrict(self, version: i64) -> io::Result<()> {
        if version < 11 {
            rustix::thread::set_no_new_privs(true)?;
        }
        let flags = restrict_flags(version);
        // SAFETY: the ruleset is live for the syscall. No pointers are passed.
        let ret =
            unsafe { libc::syscall(libc::SYS_landlock_restrict_self, self.fd.as_raw_fd(), flags) };
        syscall_status(ret)?;
        if !rustix::thread::no_new_privs()? {
            return Err(io::Error::other("no_new_privs was not set"));
        }
        Ok(())
    }
}

fn syscall_status(ret: libc::c_long) -> io::Result<()> {
    if ret == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

// Enable optional hardening only where the kernel supports it. Policy rights
// requested explicitly are checked separately and always fail closed.
const fn restrict_flags(version: i64) -> u32 {
    const LOG_NEW_EXEC_ON: u32 = 1 << 1;
    const TSYNC: u32 = 1 << 3;
    const NO_NEW_PRIVS: u32 = 1 << 4;
    match version {
        ..=6 => 0,
        7 => LOG_NEW_EXEC_ON,
        8..=10 => LOG_NEW_EXEC_ON | TSYNC,
        _ => LOG_NEW_EXEC_ON | TSYNC | NO_NEW_PRIVS,
    }
}

#[cfg(test)]
mod tests;
