// SPDX-License-Identifier: Apache-2.0

//! PID 1 of the disposable initramfs that kernel-vm.py builds: mounts
//! the kernel file systems, then runs every test suite with privileged tests
//! required, and powers off.

use rustix::mount::{MountFlags, mount};
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketType, netlink::SocketAddrNetlink, recv, sendto,
    socket,
};
use std::{fs, process::Command};

fn loopback_up() {
    // RTM_NEWLINK (NLM_F_REQUEST | NLM_F_ACK) for ifindex 1, changing only IFF_UP.
    let words = [32_u32, 16 | (5 << 16), 1, 0, 0, 1, 1, 1];
    let message = words
        .into_iter()
        .flat_map(u32::to_ne_bytes)
        .collect::<Vec<_>>();
    let netlink = socket(AddressFamily::NETLINK, SocketType::DGRAM, None).unwrap();
    sendto(
        &netlink,
        &message,
        SendFlags::empty(),
        &SocketAddrNetlink::new(0, 0),
    )
    .unwrap();
    let mut buf = [0; 4096];
    let (len, _) = recv(&netlink, &mut buf, RecvFlags::empty()).unwrap();
    assert!(
        len >= 20 && buf[4] == 2 && buf[16..20] == [0; 4],
        "loopback setup failed"
    );
}

fn main() {
    assert_eq!(std::process::id(), 1, "only for use as VM init");
    assert!(std::path::Path::new("/billet-vm-tests").is_file());
    for (kind, path) in [
        ("proc", "/proc"),
        ("sysfs", "/sys"),
        ("devtmpfs", "/dev"),
        ("devpts", "/dev/pts"),
        ("tmpfs", "/tmp"),
        ("cgroup2", "/sys/fs/cgroup"),
    ] {
        fs::create_dir_all(path).unwrap();
        mount(kind, path, kind, MountFlags::empty(), None).unwrap();
    }
    let abi = billet::landlock::kernel_abi().unwrap();
    println!(
        "Linux {} | Landlock ABI {abi}",
        fs::read_to_string("/proc/sys/kernel/osrelease")
            .unwrap()
            .trim()
    );
    let minimum: i64 = fs::read_to_string("/minimum-abi").unwrap().parse().unwrap();
    assert!(abi >= minimum, "this run requires Landlock ABI {minimum}");
    fs::write(
        "/sys/fs/cgroup/cgroup.subtree_control",
        "+memory +pids +cpu",
    )
    .unwrap();
    loopback_up();
    let mut ok = true;
    for suite in fs::read_to_string("/billet-vm-tests").unwrap().lines() {
        println!("Running {suite}");
        ok &= Command::new(suite)
            .env("BILLET_REQUIRE_PRIVILEGED_TESTS", "1")
            .env("RUST_TEST_THREADS", "1")
            .status()
            .unwrap()
            .success();
    }
    if ok {
        println!("BILLET_VM_PASSED");
    }
    rustix::system::reboot(rustix::system::RebootCommand::PowerOff).unwrap();
}
