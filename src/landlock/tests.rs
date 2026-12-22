// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn fallback_is_explicit_and_keeps_all_supported_controls() {
    for version in 0..=7 {
        assert_eq!(select_abi(version, false).is_some(), version >= 6);
        assert_eq!(
            select_abi(version, true),
            match version {
                4 => Some(4),
                5 => Some(5),
                6.. => Some(6),
                _ => None,
            }
        );
    }
}

#[test]
fn abi_masks_require_every_requested_feature() {
    assert_eq!(handled_rights(4, 4, false, false).unwrap(), (0x7fff, 3, 0));
    assert_eq!(handled_rights(5, 5, false, false).unwrap(), (0xffff, 3, 0));
    assert_eq!(handled_rights(6, 10, false, false).unwrap(), (0xffff, 3, 3));
    assert_eq!(handled_rights(6, 10, true, true).unwrap(), (0x1ffff, 15, 3));
    assert!(handled_rights(6, 8, true, false).is_err());
    assert!(handled_rights(6, 9, false, true).is_err());
}

#[test]
fn handled_masks_and_grants_are_consistent_across_abis() {
    for version in 4..=13 {
        let abi = select_abi(version, true).unwrap();
        for unix in [false, true] {
            for udp in [false, true] {
                let result = handled_rights(abi, version, unix, udp);
                if (unix && version < 9) || (udp && version < 10) {
                    assert!(result.is_err());
                    continue;
                }
                let (fs, net, scopes) = result.unwrap();
                assert_eq!(
                    fs,
                    if unix {
                        0x1ffff
                    } else if version == 4 {
                        0x7fff
                    } else {
                        0xffff
                    }
                );
                assert_eq!(net, if udp { 15 } else { 3 });
                assert_eq!(scopes, if version < 6 { 0 } else { 3 });
                for access in [Access::ReadOnly, Access::ReadExecute, Access::ReadWrite] {
                    for ioctl in [false, true] {
                        let grant = Grant {
                            path: "/".into(),
                            access,
                            ioctl,
                        };
                        let dir = grant.rights(true, abi);
                        let file = grant.rights(false, abi);
                        assert_eq!(dir & !fs, 0);
                        assert_eq!(
                            file,
                            dir & (READ_FILE | WRITE_FILE | TRUNCATE | EXECUTE | IOCTL_DEV)
                        );
                        assert_eq!(file & IOCTL_DEV != 0, ioctl && version >= 5);
                        assert_eq!(dir & RESOLVE_UNIX, 0);
                        assert_eq!(dir & REFER != 0, access == Access::ReadWrite);
                        assert_ne!(dir & READ_DIR, 0);
                    }
                }
            }
        }
    }
}

#[test]
fn files_only_get_file_rights() {
    assert_eq!(Access::ReadOnly.rights(false), READ_FILE);
    assert_eq!(Access::ReadExecute.rights(false), READ_FILE | EXECUTE);
    assert_eq!(
        Access::ReadWrite.rights(false),
        READ_FILE | WRITE_FILE | TRUNCATE
    );
}

#[test]
fn only_code_directories_get_execute() {
    assert_eq!(Access::ReadOnly.rights(true), READ_FILE | READ_DIR);
    assert_eq!(
        Access::ReadExecute.rights(true),
        READ_FILE | READ_DIR | EXECUTE
    );
    assert_eq!(
        Access::ReadWrite.rights(true),
        READ_FILE
            | READ_DIR
            | WRITE_FILE
            | TRUNCATE
            | MAKE_REG
            | MAKE_DIR
            | MAKE_SOCK
            | REMOVE_FILE
            | REMOVE_DIR
            | REFER
    );
}

/// Every ABI version class (each threshold, its neighbours and both
/// extremes), with and without the ABI 4 fallback and each optional network
/// control, against the selection rule written out independently.
#[test]
fn abi_selection_and_handled_rights_fail_closed_for_every_version() {
    const FS_RIGHTS_ABI4: u32 = 15;
    const FS_RIGHTS_ABI5: u32 = 16;
    const FS_RIGHTS_WITH_UNIX: u32 = 17;
    const TCP_RIGHTS: u64 = 0b0011;
    const TCP_AND_UDP_RIGHTS: u64 = 0b1111;
    const SCOPES: u64 = 0b11;
    let versions = [i64::MIN, -1].into_iter().chain(0..=14).chain([i64::MAX]);
    for version in versions {
        for fallback in [false, true] {
            let selected = select_abi(version, fallback);
            assert_eq!(
                selected.is_some(),
                version >= 6 || (fallback && version >= 4),
                "{version}"
            );
            let Some(abi) = selected else { continue };
            assert_eq!(abi, version.min(6));
            for unix in [false, true] {
                for udp in [false, true] {
                    let result = handled_rights(abi, version, unix, udp);
                    assert_eq!(
                        result.is_ok(),
                        (!unix || version >= 9) && (!udp || version >= 10),
                        "{version} {unix} {udp}"
                    );
                    let Ok((fs, net, scopes)) = result else {
                        continue;
                    };
                    let fs_rights = if unix {
                        FS_RIGHTS_WITH_UNIX
                    } else if version == 4 {
                        FS_RIGHTS_ABI4
                    } else {
                        FS_RIGHTS_ABI5
                    };
                    assert_eq!(fs, (1 << fs_rights) - 1, "{version} {unix} {udp}");
                    assert_eq!(net, if udp { TCP_AND_UDP_RIGHTS } else { TCP_RIGHTS });
                    assert_eq!(scopes, if version >= 6 { SCOPES } else { 0 });
                }
            }
        }
    }
}

/// Requesting a permission category needs ABI 12 even when its list is
/// empty, in either order, for every version class and list value.
#[test]
fn permission_categories_require_support_even_for_empty_lists() {
    let versions = [i64::MIN, -1, 0, 11, 12, 13, i64::MAX];
    let lists = [None, Some(0), Some(1), Some(u64::MAX)];
    for version in versions {
        for namespaces in lists {
            for capabilities in lists {
                let ns = (sys::Permission::Namespace, namespaces);
                let caps = (sys::Permission::Capability, capabilities);
                let mask =
                    u64::from(namespaces.is_some()) | (u64::from(capabilities.is_some()) << 1);
                let expected = (version >= 12 || mask == 0).then_some(mask);
                assert_eq!(handled_permissions(version, &[ns, caps]).ok(), expected);
                assert_eq!(handled_permissions(version, &[caps, ns]).ok(), expected);
            }
        }
    }
}
