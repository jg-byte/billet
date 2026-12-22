// SPDX-License-Identifier: Apache-2.0

//! Reading systemd unit files: sections, settings, and how their values are
//! quoted (systemd.unit(5) and systemd.syntax(7)).

/// One `Key=Value` line of a unit file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Setting {
    pub section: String,
    pub key: String,
    pub value: String,
}

/// A parsed unit file: its settings in file order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Unit {
    pub settings: Vec<Setting>,
}

/// The file's lines with comments removed and continuations (a line ending in
/// `\`) joined, each with the number of its first line.
fn logical_lines(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut pending: Option<(usize, String)> = None;
    for (index, raw) in text.lines().enumerate() {
        // Comment lines are dropped, even inside a continuation.
        if raw.trim_start().starts_with(['#', ';']) {
            continue;
        }
        let (start, mut line) = pending.take().unwrap_or((index + 1, String::new()));
        if let Some(head) = raw.strip_suffix('\\') {
            line.push_str(head);
            line.push(' ');
            pending = Some((start, line));
        } else {
            line.push_str(raw);
            out.push((start, line));
        }
    }
    out.extend(pending);
    out
}

impl Unit {
    /// Parse unit file `text`.
    pub(crate) fn parse(text: &str) -> Result<Self, String> {
        let mut settings = Vec::new();
        let mut section: Option<String> = None;
        for (number, line) in logical_lines(text) {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                section = Some(name.to_owned());
                continue;
            }
            let Some(current) = &section else {
                return Err(format!("line {number}: setting outside a section"));
            };
            let Some((key, value)) = line.split_once('=') else {
                return Err(format!("line {number}: expected Key=Value, found {line:?}"));
            };
            settings.push(Setting {
                section: current.clone(),
                key: key.trim().to_owned(),
                value: value.trim().to_owned(),
            });
        }
        Ok(Self { settings })
    }

    /// Every value assigned to `key` in `section`, in file order.
    pub(crate) fn values<'a>(
        &'a self,
        section: &'a str,
        key: &'a str,
    ) -> impl Iterator<Item = &'a str> + 'a {
        self.settings
            .iter()
            .filter(move |s| s.section == section && s.key == key)
            .map(|s| s.value.as_str())
    }

    /// A single-valued setting: the last assignment wins, and an empty one
    /// resets it to its default (`None`).
    pub(crate) fn last(&self, section: &str, key: &str) -> Option<&str> {
        self.settings
            .iter()
            .rev()
            .find(|s| s.section == section && s.key == key)
            .map(|s| s.value.as_str())
            .filter(|value| !value.is_empty())
    }

    /// A list setting: each assignment adds its words, and an empty one clears
    /// what came before.
    pub(crate) fn list(&self, section: &str, key: &str) -> Result<Vec<String>, String> {
        let mut items = Vec::new();
        for value in self.values(section, key) {
            if value.is_empty() {
                items.clear();
            } else {
                items.extend(words(value)?);
            }
        }
        Ok(items)
    }

    /// A boolean setting, as systemd spells booleans; `None` when unset.
    pub(crate) fn flag(&self, section: &str, key: &str) -> Result<Option<bool>, String> {
        self.last(section, key).map_or(Ok(None), |value| {
            boolean(value)
                .map(Some)
                .ok_or_else(|| format!("{key}={value}: expected a boolean"))
        })
    }
}

/// A systemd boolean.
pub(crate) fn boolean(value: &str) -> Option<bool> {
    match value.to_ascii_lowercase().as_str() {
        "1" | "yes" | "y" | "true" | "t" | "on" => Some(true),
        "0" | "no" | "n" | "false" | "f" | "off" => Some(false),
        _ => None,
    }
}

/// Split a value into words as systemd does: on whitespace, with `"..."` and
/// `'...'` quoting and backslash escapes.
pub(crate) fn words(value: &str) -> Result<Vec<String>, String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut in_word = false;
    let mut quote: Option<char> = None;
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (_, '\\') => {
                let escaped = chars
                    .next()
                    .ok_or_else(|| format!("trailing backslash in {value:?}"))?;
                word.push(match escaped {
                    'n' => '\n',
                    't' => '\t',
                    other => other,
                });
                in_word = true;
            }
            (Some(open), c) if c == open => quote = None,
            (Some(_), c) => word.push(c),
            (None, '"' | '\'') => {
                quote = Some(c);
                in_word = true;
            }
            (None, c) if c.is_whitespace() => {
                if in_word {
                    words.push(std::mem::take(&mut word));
                    in_word = false;
                }
            }
            (None, c) => {
                word.push(c);
                in_word = true;
            }
        }
    }
    if quote.is_some() {
        return Err(format!("unterminated quote in {value:?}"));
    }
    if in_word {
        words.push(word);
    }
    Ok(words)
}
