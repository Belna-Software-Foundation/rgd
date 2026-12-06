// SPDX-License-Identifier: GPL-3.0-or-later
//! rgd, the Responsiveness Guardian Daemon.
//!
//! So far a read-only observer: it watches the session's pressure and logs
//! when each resource turns hot or calm. Dry-run is the default;
//! `--enforce` is the explicit opt-in, and nothing is enforced yet in any
//! mode.

mod observer;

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
  /// Apply actions instead of logging `[DRY-RUN] would: …`.
  #[arg(long)]
  enforce: bool,

  /// Log JSON lines instead of text.
  #[arg(long)]
  json: bool,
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

  if args.enforce {
    anyhow::bail!("--enforce is not implemented yet");
  }

  init_logging(args.json);

  let cfg = Config::default();
  let rt = tokio::runtime::Builder::new_current_thread()
    .enable_time()
    .enable_io()
    .build()?;
  let observer = observer::Observer::new(cfg)?;

  lock_memory();

  rt.block_on(observer.run())
}
