// SPDX-License-Identifier: GPL-3.0-or-later
//! rgctl: status, explain, panic, run, scope-shell.
//!
//! Placeholder: no subcommand is implemented yet.

use clap::{Parser, Subcommand};

/// Command-line arguments.
#[derive(Debug, Parser)]
#[command(version, about = "Control CLI for rgd")]
struct Args {
  /// The subcommand to run.
  #[command(subcommand)]
  cmd: Cmd,
}

/// rgctl subcommands.
#[derive(Debug, Subcommand)]
enum Cmd {
  /// Show tracked units and their ladder levels.
  Status,

  /// Explain why a unit is (or isn't) throttled.
  Explain {
    /// Unit name, e.g. `app-firefox@123.scope`.
    unit: String,
  },

  /// Restore every change rgd made, without the daemon.
  Panic,

  /// Run a command in its own scope with a preference set.
  Run {
    /// Cap every ladder at L1 for this command
    /// (`user.rgd.preference=intentional`).
    #[arg(long, conflicts_with = "omit")]
    intentional: bool,

    /// Never touch this command (`user.rgd.preference=omit`).
    #[arg(long)]
    omit: bool,

    /// The command and its arguments, after `--`.
    #[arg(last = true, required = true)]
    cmd: Vec<String>,
  },

  /// Move the calling interactive shell into its own scope.
  ScopeShell,
}

/// Entry point.
fn main() -> anyhow::Result<()> {
  let args = Args::parse();
  let (name, session) = match args.cmd {
    Cmd::Status => ("status", "2.2"),
    Cmd::Explain { .. } => ("explain", "1.3"),
    Cmd::Panic => ("panic", "2.2"),
    Cmd::Run { .. } => ("run", "3.3"),
    Cmd::ScopeShell => ("scope-shell", "3.3"),
  };

  anyhow::bail!("`rgctl {name}` is not implemented yet (Session {session})")
}
