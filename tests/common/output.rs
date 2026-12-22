// SPDX-License-Identifier: Apache-2.0

use std::fmt;
use std::process::Output;

/// Shows a finished program's status, standard output and standard error, each
/// line indented, for a failed assertion's message.
pub struct Shown<'a>(&'a Output);

pub fn show(output: &Output) -> Shown<'_> {
    Shown(output)
}

impl fmt::Display for Shown<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.status)?;
        for (name, bytes) in [("stdout", &self.0.stdout), ("stderr", &self.0.stderr)] {
            if bytes.is_empty() {
                write!(f, "\n  {name}: empty")?;
                continue;
            }
            write!(f, "\n  {name}:")?;
            for line in String::from_utf8_lossy(bytes).lines() {
                write!(f, "\n    {line}")?;
            }
        }
        Ok(())
    }
}
