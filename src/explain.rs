// SPDX-License-Identifier: Apache-2.0

//! `billet explain`: read the kernel's audit records of seccomp kills and
//! Landlock denials (from `dmesg` or the audit log) and say what the daemon was
//! refused and which spec field would allow it.

use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};
use crate::seccomp::{Arch, NEVER, presets};

/// What a seccomp filter did to a call, from the `code` of its audit record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The process was killed.
    KilledProcess,
    /// Only the calling thread was killed.
    KilledThread,
    /// The thread was sent `SIGSYS`.
    Trapped,
    /// The call failed with an error number.
    Errno,
}

impl Verdict {
    /// The verdict in a record's `code`: the `SECCOMP_RET_*` value in
    /// hexadecimal, or its name as `ausearch -i` prints it. `None` for actions
    /// that let the call proceed (`LOG`, `TRACE`, `USER_NOTIF`, `ALLOW`).
    fn from_code(code: &str) -> Option<Self> {
        match code {
            "kill" | "kill_process" | "kill-process" => return Some(Self::KilledProcess),
            "kill_thread" | "kill-thread" => return Some(Self::KilledThread),
            "trap" => return Some(Self::Trapped),
            "errno" => return Some(Self::Errno),
            _ => {}
        }
        let code = u32::from_str_radix(code.strip_prefix("0x").unwrap_or(code), 16).ok()?;
        match code & 0xffff_0000 {
            0x8000_0000 => Some(Self::KilledProcess),
            0x0000_0000 => Some(Self::KilledThread),
            0x0003_0000 => Some(Self::Trapped),
            0x0005_0000 => Some(Self::Errno),
            _ => None,
        }
    }

    const fn describe(self) -> &'static str {
        match self {
            Self::KilledProcess => "killed for calling",
            Self::KilledThread => "had a thread killed for calling",
            Self::Trapped => "was sent SIGSYS for calling",
            Self::Errno => "was refused",
        }
    }
}

/// One denial found in the input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Denial {
    /// A seccomp filter refused a syscall (`AUDIT_SECCOMP`, type 1326).
    Syscall {
        /// `comm`, the process name, if the record had one.
        process: Option<String>,
        /// The process ID, if the record had one.
        pid: Option<String>,
        /// The architecture of the call, if Billet supports it.
        arch: Option<Arch>,
        /// The syscall's name, or its number when the name is unknown.
        call: String,
        /// What the filter did.
        verdict: Verdict,
    },
    /// Landlock refused an access (`AUDIT_LANDLOCK_ACCESS`, type 1423).
    Access {
        /// The refused rights, such as `fs.write_file` or `net.bind_tcp`.
        blockers: Vec<String>,
        /// What was accessed: `path=...`, `lport=...` and the like.
        object: Vec<(String, String)>,
    },
}

/// Split an audit record into its `key=value` fields, unquoting values and
/// decoding the hex form auditd uses for values with spaces or odd bytes.
fn fields(line: &str) -> Vec<(String, String)> {
    fn flush(token: &mut String, out: &mut Vec<(String, String)>) {
        if let Some((key, value)) = token.split_once('=') {
            out.push((key.to_owned(), field_value(key, value)));
        }
        token.clear();
    }
    let mut out = Vec::new();
    let mut token = String::new();
    let mut quoted = false;
    for c in line.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                token.push(c);
            }
            c if c.is_whitespace() && !quoted => flush(&mut token, &mut out),
            c => token.push(c),
        }
    }
    flush(&mut token, &mut out);
    out
}

fn field_value(key: &str, value: &str) -> String {
    if let Some(inner) = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
        return inner.to_owned();
    }
    // auditd writes a value with special bytes as unquoted hex.
    let encoded = matches!(key, "comm" | "exe" | "path" | "name")
        && value.len() >= 2
        && value.len().is_multiple_of(2)
        && value.bytes().all(|b| b.is_ascii_hexdigit());
    if encoded
        && let Some(bytes) = (0..value.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&value[i..i + 2], 16).ok())
            .collect::<Option<Vec<u8>>>()
    {
        return String::from_utf8_lossy(&bytes).into_owned();
    }
    value.to_owned()
}

fn get<'a>(fields: &'a [(String, String)], key: &str) -> Option<&'a str> {
    fields
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

/// The denial `line` records, if it is a seccomp or Landlock audit record.
#[must_use]
pub fn parse(line: &str) -> Option<Denial> {
    let fields = fields(line);
    match get(&fields, "type")? {
        "1326" | "SECCOMP" => {
            let verdict = Verdict::from_code(get(&fields, "code")?)?;
            let arch = get(&fields, "arch").and_then(Arch::from_audit);
            let syscall = get(&fields, "syscall")?;
            let call = match (syscall.parse::<i64>(), arch) {
                (Ok(number), Some(arch)) => arch
                    .name_of(number)
                    .map_or_else(|| format!("syscall {number}"), str::to_owned),
                (Ok(number), None) => format!("syscall {number}"),
                // `ausearch -i` already prints the name.
                (Err(_), _) => syscall.to_owned(),
            };
            Some(Denial::Syscall {
                process: get(&fields, "comm").map(str::to_owned),
                pid: get(&fields, "pid").map(str::to_owned),
                arch,
                call,
                verdict,
            })
        }
        "1423" | "LANDLOCK_ACCESS" => {
            let blockers = get(&fields, "blockers")?
                .split(',')
                .map(str::to_owned)
                .collect();
            let object = fields
                .into_iter()
                .filter(|(key, _)| !matches!(key.as_str(), "type" | "msg" | "domain" | "blockers"))
                .filter(|(key, _)| !key.starts_with("audit("))
                .collect();
            Some(Denial::Access { blockers, object })
        }
        _ => None,
    }
}

/// How a spec could allow syscall `name`.
fn syscall_advice(name: &str) -> String {
    if NEVER.contains(&name) {
        return format!(
            "Billet never allows {name}: it can undo the confinement or reach kernel \
             code a confined daemon should not. Configure the daemon not to use it."
        );
    }
    match name {
        "socket" => {
            return "Presets allow socket only for the address families in \
                    seccompPresets.socketFamilies: add the one the daemon needs."
                .to_owned();
        }
        "prctl" => {
            return "Presets allow prctl only for no_new_privs and thread names \
                    (docs/SPEC.md): the daemon used another option."
                .to_owned();
        }
        "clone" | "clone3" => {
            return "The threads, spawn and service sets allow clone without namespace \
                    flags; billet never lets a daemon create namespaces."
                .to_owned();
        }
        _ => {}
    }
    let sets = presets::sets_allowing(name);
    if sets.is_empty() {
        format!("To allow it, add \"{name}\" to seccompPresets.allow.")
    } else {
        let sets = sets
            .iter()
            .map(|set| format!("\"{set}\""))
            .collect::<Vec<_>>()
            .join(" or ");
        format!(
            "To allow it, add {sets} to seccompPresets.sets, or \"{name}\" to seccompPresets.allow."
        )
    }
}

/// How a spec could allow Landlock right `blocker` on `path` (if any).
fn access_advice(blocker: &str, path: Option<&str>) -> String {
    let target = path.unwrap_or("the path");
    let grant = |access: &str| {
        format!(
            "grant {target} (or a directory above it) with \"access\": \"{access}\" in landlock.grants."
        )
    };
    match blocker {
        "fs.execute" => grant("rx"),
        "fs.read_file" | "fs.read_dir" => grant("ro"),
        "fs.ioctl_dev" => format!("set \"ioctl\": true on the landlock.grants entry for {target}."),
        b if b.starts_with("fs.") => grant("rw"),
        "net.bind_tcp" => "add the port to landlock.bindTcp.".to_owned(),
        "net.connect_tcp" => "add the port to landlock.connectTcp.".to_owned(),
        "net.bind_udp" => "add the port to landlock.bindUdp.".to_owned(),
        "net.connect_send_udp" => "add the port to landlock.connectSendUdp.".to_owned(),
        "perm.capability" | "perm.capabilities" => {
            "add the capability to landlock.allowedCapabilities.".to_owned()
        }
        "perm.namespace" | "perm.namespaces" => {
            "add the namespace type to landlock.allowedNamespaces.".to_owned()
        }
        b if b.starts_with("scope.") => format!(
            "billet's Landlock scope blocks {b} outside the daemon's own domain; \
             no spec field lifts it."
        ),
        b => format!("no advice for {b}: see docs/SPEC.md#landlock."),
    }
}

impl fmt::Display for Denial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syscall {
                process,
                pid,
                arch,
                call,
                verdict,
            } => {
                let who = match (process, pid) {
                    (Some(process), Some(pid)) => format!("{process} (pid {pid})"),
                    (Some(process), None) => process.clone(),
                    (None, Some(pid)) => format!("pid {pid}"),
                    (None, None) => "a process".to_owned(),
                };
                let on = arch.map_or_else(String::new, |arch| format!(" on {}", arch.name()));
                writeln!(f, "seccomp: {who} {} {call}{on}", verdict.describe())?;
                let advice = if call.starts_with("syscall ") {
                    "Billet does not know this syscall number on this architecture.".to_owned()
                } else {
                    syscall_advice(call)
                };
                write!(f, "  {advice}")
            }
            Self::Access { blockers, object } => {
                let path = get(object, "path");
                let what = object
                    .iter()
                    .filter(|(key, _)| !matches!(key.as_str(), "dev" | "ino"))
                    .map(|(key, value)| format!("{key}={value}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                write!(f, "landlock: refused {}", blockers.join(", "))?;
                if !what.is_empty() {
                    write!(f, " ({what})")?;
                }
                for blocker in blockers {
                    write!(
                        f,
                        "\n  To allow {blocker}, {}",
                        access_advice(blocker, path)
                    )?;
                }
                Ok(())
            }
        }
    }
}

/// Every distinct denial in `input`, in the order first seen.
#[must_use]
pub fn denials(input: &str) -> Vec<Denial> {
    let mut found: Vec<Denial> = Vec::new();
    for denial in input.lines().filter_map(parse) {
        if !found.contains(&denial) {
            found.push(denial);
        }
    }
    found
}

/// `billet explain [FILE]`: print each denial in FILE (or standard input).
/// Exits 1 if there were none, so a script can tell.
///
/// # Errors
///
/// [`Error::Read`] if the input cannot be read.
pub fn run(input: Option<&Path>) -> Result<u8> {
    let mut bytes = Vec::new();
    match input {
        Some(path) => std::fs::File::open(path).and_then(|mut file| file.read_to_end(&mut bytes)),
        None => std::io::stdin().lock().read_to_end(&mut bytes),
    }
    .map_err(|source| Error::Read {
        path: input.map_or_else(|| PathBuf::from("standard input"), Path::to_path_buf),
        source,
    })?;
    let found = denials(&String::from_utf8_lossy(&bytes));
    if found.is_empty() {
        eprintln!(
            "billet: no seccomp (type=1326) or Landlock (type=1423) denials in the input. \
             The kernel logs them only with audit support; Landlock denials need Linux 6.15 or later."
        );
        return Ok(1);
    }
    for denial in found {
        println!("{denial}");
    }
    Ok(0)
}

#[cfg(test)]
mod tests;
