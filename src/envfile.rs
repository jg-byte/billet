// SPDX-License-Identifier: Apache-2.0

//! Environment files (`envFiles`): `KEY=VALUE` lines in the format of systemd's
//! `EnvironmentFile=`, read when billet starts, before it drops privileges.
//!
//! A file sets the daemon's environment, and through it can change what the
//! daemon does, so billet reads only a regular file that belongs to root and
//! that no one else can write, opened without following a symlink.

use std::collections::BTreeMap;
use std::io::Read;
use std::iter::Peekable;
use std::path::PathBuf;
use std::str::Chars;

use rustix::fs::{FileType, Mode, OFlags, fstat, open};
use rustix::io::Errno;

use crate::error::{Error, Result};

/// The largest environment file billet reads.
pub const MAX_SIZE: u64 = 1 << 20;

/// One `envFiles` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvFile {
    /// Absolute path of the file.
    pub path: PathBuf,
    /// Written with a leading `-`: a missing file is skipped.
    pub optional: bool,
}

impl EnvFile {
    /// Parse a spec entry: an absolute path, optionally preceded by `-`.
    ///
    /// # Errors
    ///
    /// A message if the path is not absolute or contains NUL.
    pub fn parse(entry: &str) -> std::result::Result<Self, String> {
        let (optional, path) = match entry.strip_prefix('-') {
            Some(path) => (true, path),
            None => (false, entry),
        };
        if !path.starts_with('/') || path.contains('\0') {
            return Err(format!(
                "envFiles entry must be an absolute path, optionally preceded by -: {entry:?}"
            ));
        }
        Ok(Self {
            path: PathBuf::from(path),
            optional,
        })
    }
}

/// Whether systemd accepts `key` as a variable name: letters, digits and `_`,
/// not starting with a digit.
#[must_use]
pub fn valid_key(key: &str) -> bool {
    let mut bytes = key.bytes();
    bytes
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Parse an environment file's `text`, in order.
///
/// Blank lines and lines starting with `#` or `;` are skipped. Whitespace
/// around the key and an unquoted value is dropped. In a value, `'...'` is
/// literal, `"..."` takes the escapes `\"`, `\\`, `` \` `` and `\$`, a
/// backslash outside quotes escapes the next character, and a backslash at the
/// end of a line continues the value on the next.
///
/// # Errors
///
/// A message naming the line of the first malformed assignment.
pub fn parse(text: &str) -> std::result::Result<Vec<(String, String)>, String> {
    let mut vars = Vec::new();
    let mut chars = text.chars().peekable();
    let mut line = 1;
    loop {
        // Skip blank lines and comments.
        match chars.peek() {
            None => break,
            Some('\n') => {
                chars.next();
                line += 1;
                continue;
            }
            Some(c) if c.is_whitespace() => {
                chars.next();
                continue;
            }
            Some('#' | ';') => {
                for c in chars.by_ref() {
                    if c == '\n' {
                        line += 1;
                        break;
                    }
                }
                continue;
            }
            Some(_) => {}
        }
        let start = line;
        let mut key = String::new();
        loop {
            match chars.next() {
                Some('=') => break,
                Some('\n') | None => {
                    return Err(format!("line {start}: expected KEY=VALUE"));
                }
                Some(c) => key.push(c),
            }
        }
        let key = key.trim().to_owned();
        if !valid_key(&key) {
            return Err(format!("line {start}: invalid variable name {key:?}"));
        }
        while chars.next_if(|&c| c == ' ' || c == '\t').is_some() {}
        let value = read_value(&mut chars, &mut line)
            .map_err(|reason| format!("line {start}: {reason}"))?;
        if value.contains('\0') {
            return Err(format!("line {start}: value of {key} contains NUL"));
        }
        vars.push((key, value));
    }
    Ok(vars)
}

/// The value after `KEY=`, up to the end of its line (or lines, when
/// continued or quoted), counting the newlines it consumes in `line`.
fn read_value(
    chars: &mut Peekable<Chars<'_>>,
    line: &mut usize,
) -> std::result::Result<String, String> {
    let mut value = String::new();
    // Unquoted trailing whitespace is dropped, quoted is kept.
    let mut kept = 0;
    loop {
        match chars.next() {
            None => break,
            Some('\n') => {
                *line += 1;
                break;
            }
            Some('\\') => match chars.next() {
                Some('\n') => *line += 1,
                Some(c) => {
                    value.push(c);
                    kept = value.len();
                }
                None => {}
            },
            Some(quote @ ('\'' | '"')) => {
                loop {
                    match chars.next() {
                        Some(c) if c == quote => break,
                        Some('\\') if quote == '"' => match chars.next() {
                            Some(c @ ('"' | '\\' | '`' | '$')) => value.push(c),
                            Some('\n') => *line += 1,
                            Some(c) => {
                                value.push('\\');
                                value.push(c);
                            }
                            None => return Err("unterminated \"".to_owned()),
                        },
                        Some(c) => {
                            *line += usize::from(c == '\n');
                            value.push(c);
                        }
                        None => return Err(format!("unterminated {quote}")),
                    }
                }
                kept = value.len();
            }
            Some(c) => {
                value.push(c);
                if !c.is_whitespace() {
                    kept = value.len();
                }
            }
        }
    }
    value.truncate(kept);
    Ok(value)
}

/// Read one file as billet trusts it: a regular file, not a symlink, owned by
/// root and writable by no one else, and at most [`MAX_SIZE`] bytes. `None`
/// for a missing optional file.
fn read(file: &EnvFile) -> std::result::Result<Option<String>, String> {
    let fd = match open(
        &file.path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) if file.optional => return Ok(None),
        Err(Errno::LOOP) => return Err("is a symlink".to_owned()),
        Err(e) => return Err(std::io::Error::from(e).to_string()),
    };
    let stat = fstat(&fd).map_err(|e| std::io::Error::from(e).to_string())?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err("is not a regular file".to_owned());
    }
    if stat.st_uid != 0 || stat.st_mode & 0o022 != 0 {
        return Err("must belong to root and be writable by no one else".to_owned());
    }
    let mut text = String::new();
    std::fs::File::from(fd)
        .take(MAX_SIZE + 1)
        .read_to_string(&mut text)
        .map_err(|e| e.to_string())?;
    if u64::try_from(text.len()).unwrap_or(u64::MAX) > MAX_SIZE {
        return Err(format!("is larger than {MAX_SIZE} bytes"));
    }
    Ok(Some(text))
}

/// The variables `files` set, later files overriding earlier ones.
///
/// # Errors
///
/// [`Error::EnvFile`] for a file that is missing (unless optional), not
/// trusted, or malformed.
pub fn load(files: &[EnvFile]) -> Result<BTreeMap<String, String>> {
    let mut env = BTreeMap::new();
    for file in files {
        let fail = |reason: String| Error::EnvFile {
            path: file.path.clone(),
            reason,
        };
        if let Some(text) = read(file).map_err(fail)? {
            env.extend(parse(&text).map_err(fail)?);
        }
    }
    Ok(env)
}

#[cfg(test)]
mod tests;
