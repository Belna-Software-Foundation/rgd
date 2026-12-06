// SPDX-License-Identifier: GPL-3.0-or-later
//! rgd-probe: wakeup / page-fault / I/O latency probe for the bench harness.
//!
//! Run it inside `session.slice` so it stands in for a session process:
//!
//! ```text
//! systemd-run --user --slice=session.slice --wait --collect --pipe \
//!   rgd-probe run --duration-s 60 --out probe.jsonl
//! ```
//!
//! `rgd-probe env` prints the environment feature report.

mod clock;
mod env;
mod hist;
mod loops;
mod out;
mod psi;

use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use rgd_core::cgroup;

use crate::clock::{SEC, mono_ns};
use crate::loops::Rng;
use crate::out::{Record, Recorder, Start};

/// Command-line arguments.
#[derive(Debug, Parser)]
#[command(version, about)]
struct Args {
  /// The subcommand to run.
  #[command(subcommand)]
  cmd: Cmd,
}

/// rgd-probe subcommands.
#[derive(Debug, Subcommand)]
enum Cmd {
  /// Run the latency loops and write JSON lines.
  Run(RunArgs),

  /// Print the environment/feature report as Markdown.
  Env,
}

/// The probe loops that can be selected with `--loops`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Loop {
  /// Timer wakeup latency on a 1 ms schedule.
  Wakeup,

  /// Slowest of 16 page touches every 10 ms.
  Fault,

  /// O_DIRECT 4 KiB reads every 100 ms, write + fdatasync every second.
  Io,
}

impl Loop {
  /// The loop's name, as in `--loops` and the `start` record.
  fn name(self) -> &'static str {
    match self {
      Loop::Wakeup => "wakeup",
      Loop::Fault => "fault",
      Loop::Io => "io",
    }
  }
}

impl std::fmt::Display for Loop {
  /// Writes [`Loop::name`]; clap uses this for the default value in help.
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str(self.name())
  }
}

/// Arguments of `rgd-probe run`.
#[derive(Debug, clap::Args)]
struct RunArgs {
  /// Run length in seconds.
  #[arg(long, default_value_t = 60)]
  duration_s: u64,

  /// Seconds per `hist` window record.
  #[arg(long, default_value_t = 10)]
  window_s: u64,

  /// Output file (JSON lines). Default: stdout.
  #[arg(long)]
  out: Option<PathBuf>,

  /// Directory for the probe's data files; must be on a real disk, not
  /// tmpfs. Default: $XDG_CACHE_HOME/rgd-probe (or ~/.cache/rgd-probe).
  #[arg(long)]
  dir: Option<PathBuf>,

  /// cgroup whose PSI to sample. Default: the user manager's session.slice.
  #[arg(long)]
  psi_cgroup: Option<PathBuf>,

  /// Fault-loop working set in MiB (half anonymous, half file-mapped).
  #[arg(long, default_value_t = 128)]
  working_set_mib: usize,

  /// Size of the io loop's file in MiB.
  #[arg(long, default_value_t = 64)]
  io_file_mib: usize,

  /// Time between the io loop's reads, ms (1–1000). Shorter runs need a
  /// higher rate for a meaningful p99.
  #[arg(long, default_value_t = 100)]
  io_interval_ms: u64,

  /// Loops to run.
  #[arg(
    long,
    value_delimiter = ',',
    default_values_t = [Loop::Wakeup, Loop::Fault, Loop::Io]
  )]
  loops: Vec<Loop>,
}

/// A worker thread's handle; every worker returns `Result<()>`.
type Worker = JoinHandle<Result<()>>;

/// Entry point.
fn main() -> Result<()> {
  match Args::parse().cmd {
    Cmd::Env => {
      print!("{}", env::report()?);

      Ok(())
    }
    Cmd::Run(a) => run(a),
  }
}

/// `$XDG_CACHE_HOME/rgd-probe`, or `~/.cache/rgd-probe`.
fn default_dir() -> Result<PathBuf> {
  let base = match std::env::var_os("XDG_CACHE_HOME") {
    Some(d) if !d.is_empty() => PathBuf::from(d),
    _ => {
      let home = std::env::var_os("HOME").context("HOME is unset")?;

      PathBuf::from(home).join(".cache")
    }
  };

  Ok(base.join("rgd-probe"))
}

/// The cgroup whose PSI to sample: `--psi-cgroup`, or the `session.slice`
/// of the user manager we run under.
fn psi_cgroup(arg: Option<PathBuf>, own: &Path) -> Result<PathBuf> {
  if let Some(p) = arg {
    return Ok(p);
  }

  let root = cgroup::user_manager_root(own).context(
    "not running under a user manager (user@UID.service); \
     pass --psi-cgroup",
  )?;

  Ok(root.join("session.slice"))
}

/// Open the output: the `--out` file, or stdout.
fn open_sink(out: Option<&Path>) -> Result<Box<dyn Write>> {
  let Some(p) = out else {
    return Ok(Box::new(std::io::stdout().lock()));
  };
  let f =
    File::create(p).with_context(|| format!("creating {}", p.display()))?;

  Ok(Box::new(BufWriter::new(f)))
}

/// Write one record as a JSON line and flush, so a killed run keeps every
/// line written so far.
fn emit(sink: &mut dyn Write, r: &Record) -> Result<()> {
  serde_json::to_writer(&mut *sink, r)?;
  sink.write_all(b"\n")?;
  sink.flush()?;

  Ok(())
}

/// `rgd-probe run`: set everything up, run the loops for the configured
/// duration, and write every record.
fn run(a: RunArgs) -> Result<()> {
  if a.duration_s == 0 || a.window_s == 0 {
    bail!("--duration-s and --window-s must be positive");
  }

  if !(1..=1000).contains(&a.io_interval_ms) {
    bail!("--io-interval-ms must be between 1 and 1000");
  }

  let own = cgroup::own_cgroup().context("reading own cgroup")?;
  let psi_cg = psi_cgroup(a.psi_cgroup, &own)?;
  let dir = match a.dir {
    Some(d) => d,
    None => default_dir()?,
  };
  let mut warnings = Vec::new();

  if !own.starts_with(&psi_cg) {
    warnings.push(format!(
      "probe runs in {} rather than under {}: use systemd-run --user \
       --slice=session.slice",
      own.display(),
      psi_cg.display()
    ));
  }

  std::fs::create_dir_all(&dir)
    .with_context(|| format!("creating {}", dir.display()))?;
  warnings.extend(loops::check_dir(&dir)?);

  // All setup happens up front, so a failure aborts before measuring.
  let has = |l| a.loops.contains(&l);
  let mut rng = Rng::new(mono_ns());
  let psi_files = psi::PsiFiles::open(&psi_cg)?;
  let fault_ws = has(Loop::Fault)
    .then(|| loops::fault_setup(&dir, a.working_set_mib << 20, &mut rng))
    .transpose()?;
  let io = has(Loop::Io)
    .then(|| {
      loops::io_setup(&dir, a.io_file_mib << 20, a.io_interval_ms, &mut rng)
    })
    .transpose()?;
  let mut sink = open_sink(a.out.as_deref())?;

  for w in &warnings {
    eprintln!("rgd-probe: warning: {w}");
  }

  let t0 = mono_ns();
  let start = Start {
    version: env!("CARGO_PKG_VERSION"),
    cgroup: own.display().to_string(),
    psi_cgroup: psi_cg.display().to_string(),
    duration_s: a.duration_s,
    window_s: a.window_s,
    t0_mono_ns: t0,
    dir: dir.display().to_string(),
    loops: a.loops.iter().map(|l| l.name()).collect(),
    warnings,
  };

  emit(&mut sink, &Record::Start(start))?;

  let stop = Arc::new(AtomicBool::new(false));
  let (tx, rx) = channel();
  let window = a.window_s * SEC;
  let rec = |name| Recorder::new(name, t0, window, tx.clone());
  let mut workers: Vec<Worker> = Vec::new();

  if has(Loop::Wakeup) {
    let (s, r) = (stop.clone(), rec("wakeup"));

    workers.push(spawn("wakeup", move || {
      loops::wakeup(s, r);

      Ok(())
    })?);
  }

  if let Some(ws) = fault_ws {
    let (s, r, rng) = (stop.clone(), rec("fault"), Rng::new(rng.next_u64()));

    workers.push(spawn("fault", move || {
      loops::fault(s, r, ws, rng);

      Ok(())
    })?);
  }

  if let Some(io) = io {
    let (s, rr, wr) = (stop.clone(), rec("io_read"), rec("io_write_sync"));
    let rng = Rng::new(rng.next_u64());

    workers.push(spawn("io", move || loops::io(s, rr, wr, io, rng))?);
  }

  let (s, psi_tx) = (stop.clone(), tx.clone());

  workers.push(spawn("psi", move || psi::run(s, psi_files, t0, psi_tx))?);
  drop(tx);
  pump(&mut sink, &rx, t0 + a.duration_s * SEC)?;
  stop.store(true, Ordering::Relaxed);

  // Workers send their final window and run summaries, then hang up.
  for r in rx {
    emit(&mut sink, &r)?;
  }

  join_all(workers)
}

/// Spawn a named worker thread.
fn spawn(
  name: &str,
  f: impl FnOnce() -> Result<()> + Send + 'static,
) -> Result<Worker> {
  Ok(thread::Builder::new().name(name.into()).spawn(f)?)
}

/// Write records as they arrive until `deadline` (CLOCK_MONOTONIC ns) or
/// until every worker has hung up.
fn pump(
  sink: &mut dyn Write,
  rx: &Receiver<Record>,
  deadline: u64,
) -> Result<()> {
  loop {
    let left = deadline.saturating_sub(mono_ns());

    if left == 0 {
      return Ok(());
    }

    match rx.recv_timeout(Duration::from_nanos(left)) {
      Ok(r) => emit(sink, &r)?,
      Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => {
        return Ok(());
      }
    }
  }
}

/// Join every worker, reporting each failure; fails if any did.
fn join_all(workers: Vec<Worker>) -> Result<()> {
  let mut failed = false;

  for h in workers {
    let name = h.thread().name().unwrap_or("?").to_owned();

    match h.join() {
      Ok(Ok(())) => {}
      Ok(Err(e)) => {
        eprintln!("rgd-probe: {name} loop failed: {e:#}");

        failed = true;
      }
      Err(_) => {
        eprintln!("rgd-probe: {name} loop panicked");

        failed = true;
      }
    }
  }

  if failed {
    bail!("one or more loops failed");
  }

  Ok(())
}
