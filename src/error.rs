// SPDX-License-Identifier: Apache-2.0

//! The single error type for `billet`, and its mapping to exit statuses.

use std::io;
use std::path::PathBuf;

/// Everything that can stop a daemon from being started.
///
/// Exit statuses follow `sh`: 1 when a restriction cannot be applied, 126 when the
/// daemon cannot be executed, and 127 when it is not found. (A bad command line is
/// clap's to report, with status 2.)
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Setting process-wide protections failed.
    #[error("hardening process: {0}")]
    Hardening(#[source] io::Error),

    /// A Landlock grant could not be used.
    #[error("applying Landlock policy: path {}: {source}", path.display())]
    LandlockPath {
        /// The path granted.
        path: PathBuf,
        /// Why it could not be opened or added.
        source: io::Error,
    },

    /// A Landlock call failed.
    #[error("applying Landlock policy: {0}")]
    Landlock(#[source] io::Error),

    /// The kernel lacks a Landlock feature the policy needs.
    #[error("applying Landlock policy: not fully enforced by this kernel ({0})")]
    LandlockPartial(String),

    /// A seccomp profile is invalid.
    #[error("seccomp profile {}: {reason}", path.display())]
    SeccompProfile {
        /// File the profile came from.
        path: PathBuf,
        /// What is wrong with it.
        reason: String,
    },

    /// A spec is invalid.
    #[error("confinement spec {}: {reason}", path.display())]
    Spec {
        /// The spec file.
        path: PathBuf,
        /// What is wrong with it.
        reason: String,
    },

    /// Changing users, groups or capabilities failed.
    #[error("applying credentials: {0}")]
    Creds(String),

    /// A seccomp profile cannot be turned into filters that work together.
    #[error("planning seccomp filters: {0}")]
    SeccompPlan(String),

    /// A seccomp filter could not be compiled.
    #[error("compiling seccomp filter: {0}")]
    SeccompCompile(#[from] seccompiler::BackendError),

    /// The kernel did not accept a seccomp filter.
    #[error("installing seccomp filter: {0}")]
    SeccompInstall(#[source] seccompiler::Error),

    /// Creating namespaces or supervising the service failed.
    #[error("namespaces: {0}")]
    Namespaces(String),

    /// Setting up a cgroup failed.
    #[error("cgroup {}: {reason}", path.display())]
    Cgroup {
        /// The cgroup's directory.
        path: PathBuf,
        /// What went wrong.
        reason: String,
    },

    /// Building or entering the root directory failed.
    #[error("chroot {}: {reason}", path.display())]
    Chroot {
        /// The path involved.
        path: PathBuf,
        /// What went wrong.
        reason: String,
    },

    /// Opening or passing on a socket failed.
    #[error("sockets: {0}")]
    Sockets(String),

    /// The command could not be executed.
    #[error("executing {}: {source}", program.display())]
    Exec {
        /// The command's program.
        program: PathBuf,
        /// Why the kernel refused.
        source: io::Error,
    },

    /// A file could not be read.
    #[error("reading {}: {source}", path.display())]
    Read {
        /// The file.
        path: PathBuf,
        /// Why it could not be read.
        source: io::Error,
    },

    /// An environment file was refused.
    #[error("environment file {}: {reason}", path.display())]
    EnvFile {
        /// The file.
        path: PathBuf,
        /// What is wrong with it.
        reason: String,
    },

    /// A systemd unit cannot be converted.
    #[error("importing {}: {reason}", path.display())]
    Import {
        /// The unit file.
        path: PathBuf,
        /// Which setting prevents it, and why.
        reason: String,
    },
}

impl Error {
    pub(crate) fn cgroup(path: impl Into<PathBuf>, reason: impl Into<String>) -> Self {
        Self::Cgroup {
            path: path.into(),
            reason: reason.into(),
        }
    }

    pub(crate) fn chroot(path: impl Into<PathBuf>, reason: impl Into<String>) -> Self {
        Self::Chroot {
            path: path.into(),
            reason: reason.into(),
        }
    }

    pub(crate) fn spec(path: impl Into<PathBuf>, reason: impl Into<String>) -> Self {
        Self::Spec {
            path: path.into(),
            reason: reason.into(),
        }
    }

    pub(crate) fn creds(reason: impl Into<String>) -> Self {
        Self::Creds(reason.into())
    }

    /// The process exit status that reports this error.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Exec { source, .. } if source.kind() == io::ErrorKind::NotFound => 127,
            Self::Exec { .. } => 126,
            _ => 1,
        }
    }
}

/// A result whose error is an [`Error`] unless stated otherwise.
pub type Result<T, E = Error> = std::result::Result<T, E>;

#[cfg(test)]
mod tests;
