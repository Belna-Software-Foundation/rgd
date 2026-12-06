// SPDX-License-Identifier: GPL-3.0-or-later
//! The observer: the fast loop over the victims' pressure files, the
//! hot/calm state per resource, and the usage tick that runs while any
//! resource is hot.
//!
//! Read-only. Every state change is logged with a `mono_ns` field
//! (CLOCK_MONOTONIC), so bench runs can line it up with the probe.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use nix::time::{ClockId, clock_gettime};
use rgd_core::cgroup::tree::{own_cgroup, user_manager_root};
use rgd_core::config::Config;
use rgd_core::psi::{
  HotTracker, PressureSet, Resource, SessionStall, Stall, StallWindow,
  Transition,
};
use tokio::signal::unix::{SignalKind, signal};
use tokio::time::{Interval, MissedTickBehavior, interval};
use tracing::{debug, info};

/// One millisecond, ns.
const MS: u64 = 1_000_000;

/// The current CLOCK_MONOTONIC time, ns.
fn mono_ns() -> u64 {
  let t = clock_gettime(ClockId::CLOCK_MONOTONIC)
    .expect("CLOCK_MONOTONIC is always available");

  t.tv_sec() as u64 * 1_000_000_000 + t.tv_nsec() as u64
}

/// Stall share as ms of stall per second, for log lines.
fn ms_per_s(share: f64) -> u64 {
  (share * 1000.0).round() as u64
}

/// A place whose pressure is sampled, with its history.
#[derive(Debug)]
struct Watched {
  /// The pressure files.
  files: PressureSet,

  /// Recent samples.
  window: StallWindow,
}

impl Watched {
  /// Start watching `files`.
  fn new(files: PressureSet) -> Self {
    Watched {
      files,
      window: StallWindow::default(),
    }
  }

  /// Take a sample at `now` and return the stall over `window_ns`, once
  /// the history covers it.
  fn sample(&mut self, now: u64, window_ns: u64) -> Result<Option<Stall>> {
    let totals = self.files.some_us()?;

    self.window.push(now, totals);

    Ok(self.window.stall(window_ns))
  }
}

/// Observer state.
#[derive(Debug)]
pub struct Observer {
  /// Configuration.
  cfg: Config,

  /// `session.slice` of the user manager.
  session: Watched,

  /// The compositor's unit. Not detected yet, so always `None` for now:
  /// the session test then rests on `session.slice` alone.
  compositor: Option<Watched>,

  /// `/proc/pressure`: logged as a diagnostic, never used for a decision.
  system: Watched,

  /// Hot/calm state per resource, in [`Resource::ALL`] order.
  hot: [HotTracker; 3],

  /// The usage tick, while it runs.
  usage: Option<Interval>,
}

/// The `session.slice` directory of the user manager that `cgroup` lives
/// under.
fn session_slice(cgroup: &Path) -> Result<PathBuf> {
  let root = user_manager_root(cgroup).with_context(|| {
    format!(
      "{} is not inside a user manager (user@UID.service); run rgd as a \
       systemd user service",
      cgroup.display()
    )
  })?;

  Ok(root.join("session.slice"))
}

impl Observer {
  /// Locate and open everything the fast loop reads.
  pub fn new(cfg: Config) -> Result<Self> {
    let own = own_cgroup().context("reading our own cgroup")?;
    let session_dir = session_slice(&own)?;
    let session = PressureSet::open_cgroup(&session_dir)
      .context("opening session.slice pressure files")?;
    let system = PressureSet::open_system()
      .context("opening /proc/pressure (is PSI enabled?)")?;
    let hot = cfg.hot.session;

    info!(
      cgroup = %own.display(),
      session = %session_dir.display(),
      "observing session.slice"
    );
    info!(
      "thresholds: cpu {:.0}%, memory {:.0}%, io {:.0}% `some` over {} ms; \
       sampled every {} ms; calm after {} s quiet",
      hot.cpu * 100.0,
      hot.memory * 100.0,
      hot.io * 100.0,
      cfg.sample.window_ms,
      cfg.sample.interval_ms,
      cfg.quiet.q_s,
    );
    info!("compositor unit not detected; the session test uses session.slice");

    Ok(Observer {
      cfg,
      session: Watched::new(session),
      compositor: None,
      system: Watched::new(system),
      hot: Default::default(),
      usage: None,
    })
  }

  /// Run until SIGTERM or SIGINT.
  pub async fn run(mut self) -> Result<()> {
    let mut fast = interval(Duration::from_millis(self.cfg.sample.interval_ms));
    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;

    fast.set_missed_tick_behavior(MissedTickBehavior::Skip);

    loop {
      tokio::select! {
        _ = fast.tick() => self.tick(mono_ns())?,
        _ = Self::usage_tick(&mut self.usage) => self.usage_tick_fired(),
        _ = term.recv() => break,
        _ = int.recv() => break,
      }
    }

    info!("stopping");

    Ok(())
  }

  /// Wait for the next usage tick; never completes while the tick is off.
  async fn usage_tick(usage: &mut Option<Interval>) {
    match usage {
      Some(i) => {
        i.tick().await;
      }
      None => std::future::pending().await,
    }
  }

  /// One usage tick. Usage collection isn't implemented yet.
  fn usage_tick_fired(&mut self) {
    debug!(mono_ns = mono_ns(), "usage tick");
  }

  /// One fast-loop tick at `now`.
  fn tick(&mut self, now: u64) -> Result<()> {
    let window_ns = self.cfg.sample.window_ms * MS;
    let session = self.session.sample(now, window_ns)?;
    let compositor = match &mut self.compositor {
      Some(c) => c.sample(now, window_ns)?,
      None => None,
    };
    let system = self.system.sample(now, window_ns)?;
    let Some(session) = session else {
      return Ok(());
    };

    for r in Resource::ALL {
      let stall = SessionStall {
        session: session.get(r),
        compositor: compositor.map(|c| c.get(r)),
      };
      let threshold = self.cfg.hot.session.get(r);
      let quiet_ns = self.cfg.quiet.q_s * 1000 * MS;
      let change = self.hot[r.index()].update(now, stall, threshold, quiet_ns);

      if let Some(change) = change {
        log_change(now, r, change, stall, system.map(|s| s.get(r)));
      }
    }

    self.set_usage_tick(now);

    Ok(())
  }

  /// Start the usage tick when any resource is hot, stop it when none is.
  fn set_usage_tick(&mut self, now: u64) {
    let want = self.hot.iter().any(HotTracker::is_hot);

    if want == self.usage.is_some() {
      return;
    }

    if want {
      let mut i =
        interval(Duration::from_millis(self.cfg.sample.usage_tick_ms));

      i.set_missed_tick_behavior(MissedTickBehavior::Skip);
      self.usage = Some(i);
    } else {
      self.usage = None;
    }

    let state = if want { "on" } else { "off" };

    info!(
      event = "usage_tick",
      state,
      mono_ns = now,
      "usage tick {state}"
    );
  }
}

/// Log a hot/calm transition of `r`.
fn log_change(
  now: u64,
  r: Resource,
  change: Transition,
  stall: SessionStall,
  system: Option<f64>,
) {
  let session_ms = ms_per_s(stall.session);
  let compositor_ms = stall.compositor.map(ms_per_s);
  let system_ms = system.map(ms_per_s);
  let comp = compositor_ms
    .map(|c| format!(", compositor {c}ms/s"))
    .unwrap_or_default();
  let sys = system_ms
    .map(|s| format!(" (system {s}ms/s)"))
    .unwrap_or_default();

  match change {
    Transition::Hot => {
      info!(
        event = "state",
        resource = r.as_str(),
        state = "hot",
        session_ms,
        compositor_ms,
        system_ms,
        mono_ns = now,
        "[{} hot: session stall={session_ms}ms/s{comp}]{sys}",
        r.label(),
      );
    }
    Transition::Calm { hot_for_ns } => {
      let hot_for_s = hot_for_ns as f64 / 1e9;

      info!(
        event = "state",
        resource = r.as_str(),
        state = "calm",
        session_ms,
        compositor_ms,
        system_ms,
        hot_for_s,
        mono_ns = now,
        "[{} calm after {hot_for_s:.1}s: session stall={session_ms}ms/s{comp}]\
         {sys}",
        r.label(),
      );
    }
  }
}

/// Observer tests.
#[cfg(test)]
mod tests {
  use super::*;

  /// `session.slice` is found next to whatever cgroup we're in.
  #[test]
  fn finds_session_slice() {
    let own = Path::new(
      "/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/\
       app.slice/app-konsole.scope/tab(4242).scope",
    );

    assert_eq!(
      session_slice(own).unwrap(),
      Path::new(
        "/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/\
         session.slice"
      )
    );
  }

  /// Outside a user manager there's no session to observe.
  #[test]
  fn refuses_outside_user_manager() {
    let own =
      Path::new("/sys/fs/cgroup/user.slice/user-1000.slice/session-2.scope");

    assert!(session_slice(own).is_err());
  }

  /// Shares become whole ms per second.
  #[test]
  fn rounds_ms_per_s() {
    assert_eq!(ms_per_s(0.3404), 340);
    assert_eq!(ms_per_s(0.0), 0);
  }
}
