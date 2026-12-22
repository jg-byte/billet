// SPDX-License-Identifier: Apache-2.0

//! Turning systemd's file-system settings into Landlock grants.
//!
//! systemd starts from the whole tree and takes access away (`ProtectSystem=`,
//! `InaccessiblePaths=`). Landlock only grants, and a grant covers everything
//! beneath its path. So a path that must get less than its parent is reached by
//! granting the parent's other entries one by one, instead of the parent.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// No access.
pub(crate) const NONE: u8 = 0;
/// Read and execute: a `"rx"` grant.
pub(crate) const READ: u8 = 1;
/// Read and write: a `"rw"` grant. With [`READ`], everything.
pub(crate) const WRITE: u8 = 2;
/// Read, write and execute: both grants.
pub(crate) const ALL: u8 = READ | WRITE;

/// The host's file system, as far as a conversion needs it.
pub(crate) trait Host {
    /// The entries of directory `dir` that are not symlinks (a symlink's
    /// target is granted under its own path).
    fn entries(&self, dir: &Path) -> Vec<PathBuf>;
    /// `path` with symlinks resolved, if it exists.
    fn canonical(&self, path: &Path) -> Option<PathBuf>;
    /// A host file's contents, such as `/etc/passwd`.
    fn read(&self, path: &Path) -> Option<String>;
}

/// The real file system.
pub(crate) struct System;

impl Host for System {
    fn entries(&self, dir: &Path) -> Vec<PathBuf> {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut paths: Vec<PathBuf> = entries
            .flatten()
            .filter(|entry| entry.file_type().is_ok_and(|kind| !kind.is_symlink()))
            .map(|entry| std::fs::DirEntry::path(&entry))
            .collect();
        paths.sort();
        paths
    }

    fn canonical(&self, path: &Path) -> Option<PathBuf> {
        std::fs::canonicalize(path).ok()
    }

    fn read(&self, path: &Path) -> Option<String> {
        std::fs::read_to_string(path).ok()
    }
}

/// The access each path should have: `base` for the whole tree, and
/// `overrides` for paths beneath, the nearest of which applies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Tree {
    pub base: u8,
    pub overrides: BTreeMap<PathBuf, u8>,
}

impl Tree {
    pub(crate) fn new(base: u8) -> Self {
        Self {
            base,
            overrides: BTreeMap::new(),
        }
    }

    /// Whether the tree takes anything away: if not, Landlock adds nothing.
    pub(crate) fn restricts(&self) -> bool {
        self.base != ALL || self.overrides.values().any(|&access| access != ALL)
    }

    fn desired(&self, path: &Path) -> u8 {
        path.ancestors()
            .find_map(|ancestor| self.overrides.get(ancestor).copied())
            .unwrap_or(self.base)
    }

    /// The overrides strictly beneath `dir`.
    fn below<'a>(&'a self, dir: &'a Path) -> impl Iterator<Item = (&'a Path, u8)> + 'a {
        self.overrides
            .iter()
            .filter(move |(path, _)| path.as_path() != dir && path.starts_with(dir))
            .map(|(path, &access)| (path.as_path(), access))
    }

    /// The overrides beneath `dir` with no other override between.
    fn topmost_below(&self, dir: &Path) -> Vec<PathBuf> {
        let below: Vec<&Path> = self.below(dir).map(|(path, _)| path).collect();
        below
            .iter()
            .copied()
            .filter(|path| {
                !below
                    .iter()
                    .any(|other| other != path && path.starts_with(other))
            })
            .map(Path::to_path_buf)
            .collect()
    }

    /// Give `paths` that exist on `host` the access `access`.
    pub(crate) fn set(&mut self, host: &dyn Host, paths: &[&str], access: u8) {
        for path in paths {
            if let Some(real) = host.canonical(Path::new(path)) {
                self.overrides.insert(real, access);
            }
        }
    }

    /// Landlock grants as `(path, READ or WRITE)`, sorted, and notes on where
    /// they give more or less than desired.
    ///
    /// Every path gets exactly its desired access, except beneath a
    /// [`VOLATILE`] directory, whose entries come and go: it is never split, so
    /// keeps read access and loses write access if anything beneath it must.
    pub(crate) fn grants(&self, host: &dyn Host) -> (Vec<(PathBuf, u8)>, Vec<String>) {
        let mut walk = Walk {
            tree: self,
            host,
            grants: Vec::new(),
            notes: Vec::new(),
        };
        walk.emit(Path::new("/"), NONE);
        walk.grants.sort();
        walk.grants.dedup();
        (walk.grants, walk.notes)
    }
}

/// Directories whose entries change while the system runs, so a grant for one
/// of them at conversion time could be missing when the daemon starts.
pub(crate) const VOLATILE: [&str; 6] = ["/dev", "/proc", "/run", "/sys", "/tmp", "/var/tmp"];

struct Walk<'a> {
    tree: &'a Tree,
    host: &'a dyn Host,
    grants: Vec<(PathBuf, u8)>,
    notes: Vec<String>,
}

impl Walk<'_> {
    /// Grant `dir` what all of its subtree may have, given the access `covered`
    /// by grants above it, then descend where something beneath differs.
    fn emit(&mut self, dir: &Path, covered: u8) {
        let tree = self.tree;
        let want = tree.desired(dir);
        let floor = tree.below(dir).fold(want, |acc, (_, access)| acc & access);
        push(&mut self.grants, dir, floor & !covered);
        let mut covered = covered | floor;
        let withheld = want & !covered;
        if withheld != NONE && VOLATILE.iter().any(|volatile| dir.starts_with(volatile)) {
            push(&mut self.grants, dir, withheld & READ);
            covered |= withheld & READ;
            if withheld & WRITE != NONE {
                self.notes.push(format!(
                    "{} is read-only, as Landlock cannot leave only some of it writable",
                    dir.display()
                ));
            }
            for (path, access) in tree.below(dir) {
                if access & READ == NONE {
                    self.notes.push(format!(
                        "{} stays readable, as Landlock cannot hide it within {}",
                        path.display(),
                        dir.display()
                    ));
                }
            }
        } else if withheld != NONE {
            // Give the withheld access to every entry except those on the way
            // to a path that must not have it.
            let entries = self.host.entries(dir);
            for entry in &entries {
                if tree.below(dir).any(|(path, _)| path.starts_with(entry)) {
                    self.emit(entry, covered);
                } else {
                    push(&mut self.grants, entry, withheld);
                }
            }
            // Overrides under entries this host lacks still get their grants.
            for path in tree.topmost_below(dir) {
                if !entries.iter().any(|entry| path.starts_with(entry)) {
                    self.emit(&path, covered);
                }
            }
            return;
        }
        // Nothing beneath needs less: only overrides that add access remain.
        for path in tree.topmost_below(dir) {
            self.emit(&path, covered);
        }
    }
}

fn push(out: &mut Vec<(PathBuf, u8)>, path: &Path, access: u8) {
    for bit in [READ, WRITE] {
        if access & bit != NONE {
            out.push((path.to_path_buf(), bit));
        }
    }
}
