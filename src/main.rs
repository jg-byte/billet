// SPDX-License-Identifier: Apache-2.0

//! `billet`: validate and enforce a declarative confinement spec (optionally
//! wrapping the service in namespaces/cgroups), or run `billet ns` directly.

use std::io::Write;

use billet::Report;
use billet::cli::{Action, ConfineArgs};
use billet::seccomp::{self, Abi};
use billet::spec;
use clap::Parser;

fn main() -> Report {
    let action = ConfineArgs::parse().into_action();
    Report::status(env!("CARGO_BIN_NAME"), run(action))
}

fn run(action: Action) -> billet::Result<u8> {
    match action {
        Action::Ns(ns) => ns.run(),
        Action::Explain(args) => billet::explain::run(args.input.as_deref()),
        Action::Import(args) => billet::import::run(&args),
        Action::Run {
            spec: spec_path,
            command,
            no_namespaces,
            debug,
        } => {
            if no_namespaces {
                billet::namespaces::finish_spec(&spec_path, &command)
            } else {
                billet::run_spec(&spec_path, &command, debug)
            }
        }
        Action::CheckSpec { spec, arch } => {
            let abi = arch.map_or(seccomp::NATIVE, Abi::of);
            let compiled = spec::load_and_compile(&spec, abi)?;
            if let Some(checked) = compiled.seccomp_checked {
                let mut out = std::io::stdout().lock();
                for name in checked.permitted() {
                    // A closed stdout (e.g. `| head`) is not worth an error.
                    if writeln!(out, "{name}").is_err() {
                        break;
                    }
                }
            }
            Ok(0)
        }
    }
}
