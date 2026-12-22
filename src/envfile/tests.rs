// SPDX-License-Identifier: Apache-2.0

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use super::*;

fn vars(text: &str) -> Vec<(String, String)> {
    parse(text).unwrap()
}

fn pair(key: &str, value: &str) -> (String, String) {
    (key.to_owned(), value.to_owned())
}

#[test]
fn parses_systemd_environment_files() {
    let text = "\
# comment
; another

DAEMON_ARGS=-c /etc/foo.conf --verbose
  SPACED = value with spaces   \n\
EMPTY=
QUOTED=\"a \\\"b\\\" $c \\$d\"
SINGLE='no \\escapes \"here\"'
MIXED=pre\"fix\"' 'post
CONT=one \\
two
MULTI=\"line one
line two\"
ESCAPED=a\\ b\\\\c
";
    assert_eq!(
        vars(text),
        [
            pair("DAEMON_ARGS", "-c /etc/foo.conf --verbose"),
            pair("SPACED", "value with spaces"),
            pair("EMPTY", ""),
            pair("QUOTED", "a \"b\" $c $d"),
            pair("SINGLE", "no \\escapes \"here\""),
            pair("MIXED", "prefix post"),
            pair("CONT", "one two"),
            pair("MULTI", "line one\nline two"),
            pair("ESCAPED", "a b\\c"),
        ]
    );
}

#[test]
fn keeps_quoted_trailing_whitespace() {
    assert_eq!(
        vars("A=\"x \"  \nB='y '\n"),
        [pair("A", "x "), pair("B", "y ")]
    );
}

#[test]
fn later_assignments_win() {
    assert_eq!(vars("A=1\nA=2\n"), [pair("A", "1"), pair("A", "2")]);
}

#[test]
fn refuses_malformed_files_naming_the_line() {
    for (text, line) in [
        ("A=1\nnot an assignment\n", "line 2:"),
        ("A=1\n\n1A=2\n", "line 3:"),
        ("export A=1\n", "line 1:"),
        ("A=\"open\nB=2\n", "line 1:"),
        ("A='open\n", "line 1:"),
        ("=value\n", "line 1:"),
    ] {
        let err = parse(text).expect_err(text);
        assert!(err.starts_with(line), "{text:?}: {err}");
    }
}

#[test]
fn names_follow_systemds_rule() {
    for good in ["A", "_x", "PATH", "a1_B2"] {
        assert!(valid_key(good), "{good}");
    }
    for bad in ["", "1A", "A-B", "A B", "A.B", "Ä"] {
        assert!(!valid_key(bad), "{bad}");
    }
}

#[test]
fn spec_entries_are_absolute_paths_optionally_prefixed_with_dash() {
    assert_eq!(
        EnvFile::parse("/etc/default/foo"),
        Ok(EnvFile {
            path: "/etc/default/foo".into(),
            optional: false
        })
    );
    assert_eq!(
        EnvFile::parse("-/etc/default/foo"),
        Ok(EnvFile {
            path: "/etc/default/foo".into(),
            optional: true
        })
    );
    for bad in ["etc/default/foo", "-etc", "", "-", "/a\0b"] {
        assert!(EnvFile::parse(bad).is_err(), "{bad:?}");
    }
}

/// A fresh private directory for test files.
fn dir(test: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(&format!("billet-envfile-{test}-"))
        .tempdir()
        .unwrap()
}

fn file(path: &Path, optional: bool) -> EnvFile {
    EnvFile {
        path: path.to_owned(),
        optional,
    }
}

#[test]
#[cfg_attr(miri, ignore = "requires Linux file APIs")]
fn reads_only_files_root_owns_and_no_one_else_can_write() {
    let scratch = dir("trust");
    let dir = scratch.path();
    let path = dir.join("env");
    std::fs::write(&path, "A=1\n").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let root = rustix::process::geteuid().is_root();
    let result = load(&[file(&path, false)]);
    if root {
        assert_eq!(result.unwrap(), BTreeMap::from([pair("A", "1")]));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o620)).unwrap();
        let err = load(&[file(&path, false)]).unwrap_err().to_string();
        assert!(err.contains("writable by no one else"), "{err}");
    } else {
        let err = result.unwrap_err().to_string();
        assert!(err.contains("must belong to root"), "{err}");
    }

    let link = dir.join("link");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    let err = load(&[file(&link, false)]).unwrap_err().to_string();
    assert!(err.contains("is a symlink"), "{err}");
    let err = load(&[file(dir, false)]).unwrap_err().to_string();
    assert!(
        err.contains("is not a regular file") || err.contains("belong to root"),
        "{err}"
    );

    let missing = dir.join("missing");
    assert_eq!(load(&[file(&missing, true)]).unwrap(), BTreeMap::new());
    assert!(load(&[file(&missing, false)]).is_err());
    scratch.close().unwrap();
}

#[test]
#[cfg_attr(miri, ignore = "requires Linux file APIs")]
fn later_files_override_earlier_ones() {
    if !rustix::process::geteuid().is_root() {
        return;
    }
    let scratch = dir("order");
    let dir = scratch.path();
    let (first, second) = (dir.join("first"), dir.join("second"));
    std::fs::write(&first, "A=1\nB=1\n").unwrap();
    std::fs::write(&second, "B=2\n").unwrap();
    for path in [&first, &second] {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    assert_eq!(
        load(&[file(&first, false), file(&second, false)]).unwrap(),
        BTreeMap::from([pair("A", "1"), pair("B", "2")])
    );
    scratch.close().unwrap();
}
