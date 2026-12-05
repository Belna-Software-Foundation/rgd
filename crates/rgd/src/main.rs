// SPDX-License-Identifier: GPL-3.0-or-later
//! rgd, the Responsiveness Guardian Daemon.
//!
//! Placeholder: the observer isn't implemented yet. Dry-run is the
//! default; `--enforce` is the explicit opt-in. Nothing is enforced yet in
//! any mode.

use clap::Parser;

/// Command-line arguments.
#[derive(Debug, Parser)]
#[command(
  version,
  about = "Responsiveness Guardian Daemon (systemd user service)"
)]
struct Args {
  /// Apply actions instead of logging `[DRY-RUN] would: …`.
  #[arg(long)]
  enforce: bool,
}

/// Entry point.
fn main() -> anyhow::Result<()> {
  let args = Args::parse();

  if args.enforce {
    anyhow::bail!("--enforce is not implemented yet");
  }

  eprintln!("rgd: observer not implemented yet");

  Ok(())
}
