// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn exit_codes_follow_sh() {
    let exec = |kind| Error::Exec {
        program: "/x".into(),
        source: io::Error::from(kind),
    };
    assert_eq!(Error::LandlockPartial("x".into()).exit_code(), 1);
    assert_eq!(exec(io::ErrorKind::NotFound).exit_code(), 127);
    assert_eq!(exec(io::ErrorKind::PermissionDenied).exit_code(), 126);
}
