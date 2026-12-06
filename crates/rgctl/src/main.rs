// SPDX-License-Identifier: GPL-3.0-or-later
//! rgctl, the command-line companion of rgd.
//!
//! - `status`: what rgd has changed, from the breadcrumbs and the ledger,
//!   and what the running daemon tracks.
//! - `explain <unit>`: everything rgd knows and would decide about a unit.
//! - `panic`: restore everything, with or without the daemon.
//! - `run`: start a command in its own scope, optionally with a preference.
//! - `scope-shell`: move the calling shell into its own scope when it
//!   shares its cgroup with other processes (for shell rc files).

mod explain;

use std::ffi::OsString;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use rgd_core::cgroup::control;
use rgd_core::cgroup::unit::Placement;
use rgd_core::cgroup::xattr::{self, Crumbs, Preference};
use rgd_core::cgroup::{
  CGROUP_ROOT, own_cgroup, pid_cgroup, user_manager_root,
};
use rgd_core::enforce::restore::Restorer;
use rgd_core::enforce::{Ledger, Systemd};
use rgd_core::psi::Resource;

/// Command-line arguments.
#[derive(Debug, Parser)]
#[command(version, about = "Control and inspect rgd")]
struct Args {
  /// What to do.
  #[command(subcommand)]
  cmd: Cmd,
}

/// Subcommands.
#[derive(Debug, Subcommand)]
enum Cmd {
  /// Show every cgroup and unit rgd has changed.
  Status,

  /// Explain what rgd knows about a unit or cgroup.
  Explain {
    /// Unit name, or a path under the user manager.
    unit: String,
  },

  /// Restore everything rgd changed, without the daemon: through systemd
  /// first, then by direct cgroupfs writes if the bus is wedged.
  Panic {
    /// Leave rgd.service running (by default it's stopped first, so it
    /// can't re-apply anything).
    #[arg(long)]
    keep_daemon: bool,

    /// Skip systemd entirely and restore by cgroupfs writes only.
    #[arg(long)]
    no_bus: bool,
  },

  /// Run a command in its own scope, optionally with a preference.
  Run {
    /// Cap every ladder at L1 for this command.
    #[arg(long, conflicts_with = "omit")]
    intentional: bool,

    /// Never touch this command.
    #[arg(long)]
    omit: bool,

    /// The command and its arguments.
    #[arg(last = true, required = true)]
    cmd: Vec<OsString>,
  },

  /// Move the calling shell into its own scope if its cgroup holds other
  /// processes. Meant for shell rc files.
  ScopeShell {
    /// Print nothing.
    #[arg(long)]
    quiet: bool,

    /// The shell's PID (default: rgctl's parent).
    #[arg(long)]
    pid: Option<u32>,
  },

  /// Internal: set a preference on our own cgroup, then exec the command.
  #[command(hide = true, name = "__mark")]
  Mark {
    /// `intentional`, `omit` or `none`.
    preference: String,

    /// The command and its arguments.
    #[arg(last = true, required = true)]
    cmd: Vec<OsString>,
  },
}

/// Bound on each bus call.
const BUS_TIMEOUT: Duration = Duration::from_millis(2000);

/// The user's manager cgroup, from our own cgroup.
fn manager() -> Result<PathBuf> {
  let own = own_cgroup().context("reading our own cgroup")?;

  user_manager_root(&own)
    .with_context(|| format!("{} is not inside a user manager", own.display()))
}

/// Entry point.
fn main() -> Result<()> {
  let args = Args::parse();

  match args.cmd {
    Cmd::Status => status(),
    Cmd::Explain { unit } => explain::explain(&unit),
    Cmd::Panic {
      keep_daemon,
      no_bus,
    } => panic(keep_daemon, no_bus),
    Cmd::Run {
      intentional,
      omit,
      cmd,
    } => run(intentional, omit, cmd),
    Cmd::ScopeShell { quiet, pid } => scope_shell(quiet, pid),
    Cmd::Mark { preference, cmd } => mark(&preference, cmd),
  }
}

/// A current-thread tokio runtime for the bus calls.
fn runtime() -> Result<tokio::runtime::Runtime> {
  Ok(
    tokio::runtime::Builder::new_current_thread()
      .enable_all()
      .build()?,
  )
}

/// `rgctl status`.
fn status() -> Result<()> {
  let manager = manager()?;
  let ledger = Ledger::default_location()?;
  let mut any = false;
  let mut stack = vec![manager.clone()];

  while let Some(dir) = stack.pop() {
    if let Ok(entries) = std::fs::read_dir(&dir) {
      for e in entries.flatten() {
        if e.file_type().is_ok_and(|t| t.is_dir()) {
          stack.push(e.path());
        }
      }
    }

    let Ok(Some(c)) = Crumbs::read(&dir) else {
      continue;
    };
    let levels: Vec<String> = Resource::ALL
      .iter()
      .map(|r| format!("{} L{}", r.label(), c.level[r.index()]))
      .collect();

    any = true;

    println!(
      "{}: {}{}",
      dir.strip_prefix(&manager).unwrap_or(&dir).display(),
      levels.join(", "),
      if c.frozen { ", frozen" } else { "" }
    );

    if !c.props.is_empty() {
      println!("  systemd: {}", c.props.join(", "));
    }

    if !c.cgfs.is_empty() {
      println!("  cgroupfs: {}", c.cgfs.join(", "));
    }
  }

  for e in ledger.list() {
    any = true;

    let props: Vec<String> = e
      .props
      .iter()
      .map(|(k, v)| format!("{k}={}", v.to_text()))
      .collect();

    println!("ledger {}: originals {}", e.unit, props.join(", "));
  }

  if !any {
    println!("rgd has nothing changed.");
  }

  match daemon_tracked() {
    Some(list) if list.is_empty() => {
      println!("rgd is running, tracking nothing.")
    }
    Some(list) => {
      println!("rgd is running, tracking:");

      for line in list {
        println!("  {line}");
      }
    }
    None => println!("rgd is not running (or not on the session bus)."),
  }

  Ok(())
}

/// What the running daemon tracks, one line per target, through its
/// D-Bus API; `None` when it doesn't answer.
fn daemon_tracked() -> Option<Vec<String>> {
  let rt = runtime().ok()?;
  let json = rt.block_on(async {
    let conn = zbus::Connection::session().await.ok()?;
    let call = conn.call_method(
      Some("org.bbelna.Rgd1"),
      "/org/bbelna/Rgd1",
      Some("org.bbelna.Rgd1"),
      "GetTracked",
      &(),
    );
    let reply = tokio::time::timeout(BUS_TIMEOUT, call).await.ok()?.ok()?;

    reply.body().deserialize::<String>().ok()
  })?;
  let v: serde_json::Value = serde_json::from_str(&json).ok()?;
  let list = v.as_array()?;

  Some(
    list
      .iter()
      .map(|t| {
        let l = &t["level"];

        format!(
          "{}: cpu L{}, mem L{}, io L{}{}",
          t["target"].as_str().unwrap_or("?"),
          l["cpu"],
          l["memory"],
          l["io"],
          if t["dry_run"] == true {
            " (dry-run)"
          } else {
            ""
          }
        )
      })
      .collect(),
  )
}

/// `rgctl panic`.
fn panic(keep_daemon: bool, no_bus: bool) -> Result<()> {
  let manager = manager()?;
  let ledger = Ledger::default_location()?;
  let rt = runtime()?;
  let outcome = rt.block_on(async {
    let sd = if no_bus {
      None
    } else {
      Systemd::user(BUS_TIMEOUT).await.ok()
    };

    match (&sd, keep_daemon) {
      (Some(sd), false) => match sd.stop("rgd.service").await {
        Ok(()) => println!("stopped rgd.service"),
        Err(e) => println!("could not stop rgd.service ({e}); continuing"),
      },
      (None, false) => println!(
        "user manager not reachable: restoring by cgroupfs writes; stop rgd \
         yourself if it's running"
      ),
      _ => {}
    }

    let r = Restorer {
      systemd: sd.as_ref(),
      ledger: &ledger,
      root: PathBuf::from(CGROUP_ROOT),
      manager,
    };

    r.restore_all().await
  });

  for n in &outcome.restored {
    println!("restored  {n}");
  }

  for n in &outcome.fell_back {
    println!(
      "cgroupfs  {n} (systemd didn't answer; its runtime drop-ins still \
       hold rgd's values: run `rgctl panic` again once the bus is back)"
    );
  }

  for n in &outcome.failed {
    println!("FAILED    {n}");
  }

  if outcome.restored.is_empty() && outcome.clean() {
    println!("nothing to restore");
  }

  if !outcome.failed.is_empty() {
    bail!("{} item(s) could not be restored", outcome.failed.len());
  }

  Ok(())
}

/// The base name of a command, safe for a unit name.
fn unit_safe(cmd: &OsString) -> String {
  let base = Path::new(cmd)
    .file_name()
    .map(|n| n.to_string_lossy().into_owned())
    .unwrap_or_else(|| "cmd".into());

  base
    .chars()
    .map(|c| {
      if c.is_ascii_alphanumeric() || "._".contains(c) {
        c
      } else {
        '_'
      }
    })
    .collect()
}

/// `rgctl run`: exec `systemd-run --scope`, which runs `rgctl __mark` in
/// the new scope, which sets the preference and execs the command.
fn run(intentional: bool, omit: bool, cmd: Vec<OsString>) -> Result<()> {
  let pref = if intentional {
    "intentional"
  } else if omit {
    "omit"
  } else {
    "none"
  };
  let me = std::env::current_exe().context("finding rgctl")?;
  let unit = format!("app-{}-{}.scope", unit_safe(&cmd[0]), std::process::id());
  let err = Command::new("systemd-run")
    .args([
      "--user",
      "--scope",
      "--quiet",
      "--collect",
      "--slice=app.slice",
    ])
    .arg(format!("--unit={unit}"))
    .arg("--")
    .arg(me)
    .args(["__mark", pref, "--"])
    .args(&cmd)
    .exec();

  bail!("running systemd-run: {err}")
}

/// `rgctl __mark`.
fn mark(preference: &str, cmd: Vec<OsString>) -> Result<()> {
  if let Some(p) = Preference::parse(preference) {
    let own = own_cgroup()?;

    xattr::set(&own, "user.rgd.preference", p.as_str()).with_context(|| {
      format!("setting the preference on {}", own.display())
    })?;
  }

  let err = Command::new(&cmd[0]).args(&cmd[1..]).exec();

  bail!("running {}: {err}", cmd[0].to_string_lossy())
}

/// `rgctl scope-shell`.
fn scope_shell(quiet: bool, pid: Option<u32>) -> Result<()> {
  let shell = pid.unwrap_or_else(|| nix::unistd::getppid().as_raw() as u32);
  let cg = pid_cgroup(shell).context("reading the shell's cgroup")?;
  let me = std::process::id();
  let others = std::fs::read_to_string(cg.join("cgroup.procs"))
    .unwrap_or_default()
    .lines()
    .filter_map(|l| l.trim().parse::<u32>().ok())
    .filter(|p| *p != shell && *p != me)
    .count();
  let say = |msg: String| {
    if !quiet {
      eprintln!("rgctl: {msg}");
    }
  };

  if others == 0 {
    say(format!("shell {shell} already has its cgroup to itself"));

    return Ok(());
  }

  let placement = Placement::of(Path::new(CGROUP_ROOT), &cg);
  let slice = placement
    .unit
    .as_ref()
    .and_then(|u| u.parent())
    .and_then(|p| p.file_name())
    .map(|n| n.to_string_lossy().into_owned())
    .filter(|n| n.ends_with(".slice"))
    .unwrap_or_else(|| "app.slice".into());
  let comm = std::fs::read_to_string(format!("/proc/{shell}/comm"))
    .map(|s| s.trim().to_owned())
    .unwrap_or_else(|_| "shell".into());
  let name = format!("app-{}-{shell}.scope", unit_safe(&OsString::from(comm)));
  let rt = runtime()?;

  rt.block_on(async {
    let sd = Systemd::user(BUS_TIMEOUT).await?;

    sd.start_scope(&name, &slice, &[shell]).await
  })
  .with_context(|| format!("starting {name}"))?;

  say(format!("moved shell {shell} into {slice}/{name}"));

  Ok(())
}

/// Read a control file, or a dash.
pub(crate) fn read_or_dash(path: &Path, file: &str) -> String {
  control::read(path, file).unwrap_or_else(|_| "–".into())
}
