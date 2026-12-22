// SPDX-License-Identifier: Apache-2.0

use std::io::Read;

use super::*;

#[test]
#[cfg_attr(miri, ignore = "requires Linux O_PATH syscall")]
fn path_fd_is_metadata_only_and_close_on_exec() {
    let mut path = pin(Path::new("/dev/null")).unwrap();
    assert!(!path.metadata().unwrap().is_dir());
    assert!(
        rustix::io::fcntl_getfd(&path)
            .unwrap()
            .contains(rustix::io::FdFlags::CLOEXEC)
    );
    assert_eq!(
        path.read(&mut [0]).unwrap_err().raw_os_error(),
        Some(libc::EBADF)
    );
    assert!(pin(Path::new("/")).unwrap().metadata().unwrap().is_dir());
}

#[test]
#[cfg_attr(miri, ignore = "requires Linux openat2")]
fn pinned_paths_refuse_links_in_every_component() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    std::fs::create_dir(root.join("real")).unwrap();
    std::fs::write(root.join("real/file"), b"").unwrap();
    std::os::unix::fs::symlink("real", root.join("link")).unwrap();
    for path in [
        root.join("link"),
        root.join("link/file"),
        "/proc/self/exe".into(),
    ] {
        assert_eq!(pin(&path).unwrap_err(), rustix::io::Errno::LOOP);
    }
}
