// SPDX-License-Identifier: GPL-3.0-or-later
//! rgd, the Responsiveness Guardian Daemon.
//!
//! Watches whether the session (compositor, shell, audio, input) is
//! stalling, works out which app is using the contested resource, and
//! throttles it in graduated, reversible steps. It acts by default;
//! `--dry-run` only logs what it would do.

mod api;
mod blame;
mod daemon;
mod events;
mod startup;

use std::io::IsTerminal;

use clap::Parser;
use nix::sys::mman::{MlockAllFlags, mlockall};
use nix::sys::resource::{RLIM_INFINITY, Resource, getrlimit};
use rgd_core::config::Config;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

/// Command-line arguments.
#[derive(Debug, Parser)]
#[command(
  version,
  about = "Responsiveness Guardian Daemon (systemd user service)"
)]
struct Args {
  /// Change nothing: log every action as `[DRY-RUN] would: …` instead.
  #[arg(long)]
  dry_run: bool,

  /// Accepted for older `rgd.env` files: acting is the default now.
  #[arg(long, hide = true)]
  enforce: bool,

  /// Configuration file to use instead of the system and user files.
  #[arg(long, value_name = "FILE")]
  config: Option<std::path::PathBuf>,

  /// Check the configuration and exit.
  #[arg(long)]
  check_config: bool,

  /// Log JSON lines instead of text.
  #[arg(long)]
  json: bool,

  /// Keep the usage tick running and log the top consumers of each
  /// resource every few seconds, hot or not.
  #[arg(long)]
  top: bool,
}

/// `MCL_ONFAULT` (Linux 4.4+): lock pages as they're faulted in rather
/// than populating every mapping up front. nix doesn't define it.
const MCL_ONFAULT: i32 = 4;

/// The smallest `RLIMIT_MEMLOCK` that `MCL_FUTURE` is used under, bytes.
/// With `MCL_FUTURE`, a new mapping that would push the locked total past
/// the limit fails, and an allocation failure aborts the process. Under
/// this, only what's already mapped is locked.
const FUTURE_LOCK_MIN: u64 = 256 << 20;

/// Set up logging: text, or JSON lines with `--json`. `RUST_LOG` overrides
/// the default level (`info`). Under the journal, text lines go without
/// a timestamp, since the journal adds its own.
fn init_logging(json: bool) {
  let filter = EnvFilter::try_from_default_env()
    .unwrap_or_else(|_| EnvFilter::new("info"));
  let builder = tracing_subscriber::fmt()
    .with_env_filter(filter)
    .with_target(false)
    .with_ansi(std::io::stdout().is_terminal());

  if json {
    builder.json().flatten_event(true).init();
  } else if std::env::var_os("JOURNAL_STREAM").is_some() {
    builder.without_time().init();
  } else {
    builder.init();
  }
}

/// Best-effort `mlockall`, so rgd's own pages can't be reclaimed while it's
/// needed most. Logs what it did, or why not.
fn lock_memory() {
  let soft = match getrlimit(Resource::RLIMIT_MEMLOCK) {
    Ok((soft, _)) => soft,
    Err(e) => {
      warn!("mlockall skipped: cannot read RLIMIT_MEMLOCK: {e}");

      return;
    }
  };
  let future = soft == RLIM_INFINITY || soft >= FUTURE_LOCK_MIN;
  let mut bits = MlockAllFlags::MCL_CURRENT.bits() | MCL_ONFAULT;

  if future {
    bits |= MlockAllFlags::MCL_FUTURE.bits();
  }

  let limit = if soft == RLIM_INFINITY {
    "unlimited".to_owned()
  } else {
    format!("{} KiB", soft >> 10)
  };

  match mlockall(MlockAllFlags::from_bits_retain(bits)) {
    Ok(()) if future => info!("mlockall: current and future pages locked"),
    Ok(()) => info!(
      "mlockall: current pages locked; future ones not (RLIMIT_MEMLOCK is \
       {limit})"
    ),
    Err(e) => warn!(
      "mlockall refused ({e}; RLIMIT_MEMLOCK is {limit}): rgd's pages can \
       be reclaimed"
    ),
  }
}

/// Entry point.
fn main() -> anyhow::Result<()> {
  let args = Args::parse();
  let cfg = match &args.config {
    Some(p) => Config::load(std::slice::from_ref(p)),
    None => Config::load_default(),
  }
  .map_err(|e| anyhow::anyhow!("invalid configuration: {e}"))?;

  if args.check_config {
    println!("configuration OK");

    return Ok(());
  }

  init_logging(args.json);

  info!("rgd {} starting", env!("CARGO_PKG_VERSION"));

  lock_memory();

  let rt = tokio::runtime::Builder::new_current_thread()
    .enable_time()
    .enable_io()
    .build()?;
  let opts = daemon::Options {
    dry_run: args.dry_run,
    top: args.top,
  };

  rt.block_on(async move {
    let d = daemon::Daemon::new(cfg, opts).await?;

    d.run().await
  })
}
