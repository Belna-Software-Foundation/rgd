// SPDX-License-Identifier: GPL-3.0-or-later
//! The daemon loop.
//!
//! - The fast loop re-reads the victims' pressure files (session.slice,
//!   the compositor unit, the focused app) every 500 ms, 2 s while the user
//!   is idle, and keeps the hot/calm state per resource.
//! - The usage tick (1 s) runs while anything is hot or tracked: it
//!   walks the tree, names the culprits, feeds the policy engine, and
//!   carries out what the engine decides through the enforcer.
//! - Bus events (idle, sleep, focus, KWin restarts) arrive from
//!   background tasks.
//!
//! Every state change is logged with a `mono_ns` field (CLOCK_MONOTONIC),
//! so bench runs can line it up with the probe.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context as _, Result};
use nix::time::{ClockId, clock_gettime};
use rgd_core::cgroup::unit::{AppIdentity, Placement};
use rgd_core::cgroup::usage::{DeviceFilter, flat_key, mem_total, swap_free};
use rgd_core::cgroup::xattr::{self, Preference};
use rgd_core::cgroup::{
  CGROUP_ROOT, own_cgroup, pid_cgroup, user_manager_root,
};
use rgd_core::config::Config;
use rgd_core::enforce::restore::Restorer;
use rgd_core::enforce::{Done, Enforcer, Ledger, State, Systemd};
use rgd_core::policy::baseline::{io_weights, sched_ext_enabled};
use rgd_core::policy::ladder::describe;
use rgd_core::policy::oomd::{
  Guard, Verdict, configured_duration_s, discover, read_full_us,
};
use rgd_core::policy::{
  Context, Engine, EngineConfig, Event, Reach, Target, TargetUsage,
};
use rgd_core::protect::focus::{BUS_NAME, FocusSource, KwinFocus};
use rgd_core::psi::headroom::{self, Headroom, MemInfo, Tight};
use rgd_core::psi::{
  HotTracker, PressureSet, Resource, SessionStall, Stall, StallWindow,
  Transition,
};
use serde_json::json;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::mpsc;
use tokio::time::{Interval, MissedTickBehavior, interval};
use tracing::{debug, info, warn};
use zbus::Connection;

use crate::api;
use crate::blame::Blame;
use crate::events::{self, BusEvent, KwinOwner};
use crate::startup;

/// One millisecond, ns.
const MS: u64 = 1_000_000;

/// One second, ns.
const SEC: u64 = 1_000_000_000;

/// With `--top`, log the top consumers every this many usage ticks.
const TOP_EVERY: u64 = 5;

/// How long shutdown may spend restoring.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

/// The current CLOCK_MONOTONIC time, ns.
pub fn mono_ns() -> u64 {
  let t = clock_gettime(ClockId::CLOCK_MONOTONIC)
    .expect("CLOCK_MONOTONIC is always available");

  t.tv_sec() as u64 * SEC + t.tv_nsec() as u64
}

/// Stall share as ms of stall per second, for log lines.
fn ms_per_s(share: f64) -> u64 {
  (share * 1000.0).round() as u64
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

/// A place whose pressure is sampled, with its history.
#[derive(Debug)]
struct Watched {
  /// The cgroup (or `/proc/pressure`).
  path: PathBuf,

  /// The pressure files.
  files: PressureSet,

  /// Recent samples.
  window: StallWindow,
}

impl Watched {
  /// Start watching the cgroup at `path`.
  fn cgroup(path: &Path) -> Result<Self> {
    Ok(Watched {
      path: path.to_owned(),
      files: PressureSet::open_cgroup(path)?,
      window: StallWindow::default(),
    })
  }

  /// Take a sample at `now` and return the stall over `window_ns`, once
  /// the history covers it.
  fn sample(&mut self, now: u64, window_ns: u64) -> Result<Option<Stall>> {
    let totals = self.files.some_us()?;

    self.window.push(now, totals);

    Ok(self.window.stall(window_ns))
  }
}

/// Command-line switches the daemon needs.
#[derive(Debug, Clone, Copy)]
pub struct Options {
  /// `--dry-run`.
  pub dry_run: bool,

  /// `--top`.
  pub top: bool,
}

/// The focused target.
#[derive(Debug, Clone)]
struct Focus {
  /// Its PID.
  pid: u32,

  /// Display name.
  name: String,

  /// Its leaf and every target it resolves to.
  paths: HashSet<PathBuf>,
}

/// Daemon state.
#[derive(Debug)]
pub struct Daemon {
  /// Configuration.
  cfg: Config,

  /// Switches.
  opts: Options,

  /// The cgroup mount point.
  root: PathBuf,

  /// `session.slice`.
  session_dir: PathBuf,

  /// `session.slice` pressure.
  session: Watched,

  /// The compositor unit's pressure.
  compositor: Option<Watched>,

  /// `/proc/pressure`: logged as a diagnostic, never used for a decision.
  system: Watched,

  /// The focused target's pressure.
  focused_watch: Option<Watched>,

  /// Why rgd is observe-only, if it is.
  observe_only: Option<String>,

  /// Session hot/calm per resource.
  hot: [HotTracker; 3],

  /// Focused-app hot/calm per resource (CPU and I/O only).
  focused_hot: [HotTracker; 3],

  /// Latest session stall share per resource.
  session_share: [f64; 3],

  /// The usage tick. It always runs: every `calm_usage_tick_ms` while
  /// calm, every `usage_tick_ms` while anything is hot or tracked.
  usage: Option<Interval>,

  /// The usage tick's current period.
  usage_period: Duration,

  /// `/proc/meminfo`, for headroom (none when headroom is off).
  meminfo: Option<MemInfo>,

  /// Memory headroom state.
  headroom: Headroom,

  /// Headroom limits.
  headroom_lim: headroom::Limits,

  /// Run an engine pass right after this fast tick (headroom turned
  /// tight).
  kick: bool,

  /// Usage ticks since the tick last started.
  usage_ticks: u64,

  /// Culprit attribution.
  blame: Blame,

  /// The policy engine.
  engine: Engine,

  /// The enforcer.
  enforcer: Enforcer,

  /// The oomd guard (empty when off or nothing is watched).
  guard: Guard,

  /// Device filter for targets' I/O.
  devices: DeviceFilter,

  /// The user is idle.
  idle: bool,

  /// Samples are discarded until then (resume from suspend).
  blackout_until: Option<u64>,

  /// A sched_ext scheduler is loaded.
  sched_ext: bool,

  /// I/O weights mean something.
  io_weight_works: bool,

  /// Session major faults at the last usage tick: (time ns, count).
  majfault: Option<(u64, u64)>,

  /// Memory counts as hot through swap routing.
  swap_routed: bool,

  /// The session bus, if reachable.
  conn: Option<Connection>,

  /// The focus source, once started.
  focus_source: Option<KwinFocus>,

  /// Who owns `org.kde.KWin`.
  kwin: KwinOwner,

  /// The focused target.
  focus: Option<Focus>,

  /// Targets in their focus grace period, with its end.
  grace: HashMap<PathBuf, u64>,

  /// API state.
  api: api::Shared,

  /// Last pressure sample pushed to the API.
  last_api_push: u64,

  /// Per resource: already logged, this episode, that the focused app
  /// stalls on its own work and is left alone.
  own_stall_noted: [bool; 3],
}

impl Daemon {
  /// Start up: reconcile, check the layout, apply the baseline, and get
  /// every source ready.
  pub async fn new(cfg: Config, opts: Options) -> Result<Self> {
    let root = PathBuf::from(CGROUP_ROOT);
    let own = own_cgroup().context("reading our own cgroup")?;
    let session_dir = session_slice(&own)?;
    let manager = session_dir
      .parent()
      .expect("session.slice has a parent")
      .to_owned();
    let timeout = Duration::from_millis(cfg.bus.timeout_ms);
    let conn = match tokio::time::timeout(timeout * 4, Connection::session())
      .await
    {
      Ok(Ok(c)) => Some(c),
      Ok(Err(e)) => {
        warn!("session bus unavailable ({e}): cgroupfs only, no focus, no API");

        None
      }
      Err(_) => {
        warn!("session bus did not answer: cgroupfs only, no focus, no API");

        None
      }
    };
    let user_sd = conn.clone().map(|c| Systemd::on(c, timeout));
    let system_sd = Systemd::system(timeout * 4).await.ok();
    let ledger =
      Ledger::default_location().context("locating the ledger directory")?;
    let reconciled = Restorer {
      systemd: user_sd.as_ref(),
      ledger: &ledger,
      root: root.clone(),
      manager: manager.clone(),
    }
    .restore_all()
    .await;

    if !reconciled.restored.is_empty() || !reconciled.fell_back.is_empty() {
      info!(
        event = "reconciled",
        "restored what a previous instance left: {}",
        reconciled
          .restored
          .iter()
          .chain(&reconciled.fell_back)
          .cloned()
          .collect::<Vec<_>>()
          .join(", ")
      );
    }

    for f in &reconciled.failed {
      warn!(event = "reconcile_failed", "could not restore: {f}");
    }

    let layout = startup::layout(&root, &session_dir);

    if let Some(why) = &layout.observe_only {
      warn!(event = "observe_only", "observe-only: {why}");
    }

    if let Some(c) = &conn {
      startup::name_diagnostics(c, &session_dir, timeout).await;
    }

    let ram = mem_total().context("reading MemTotal")?;
    let co = startup::coexistence(system_sd.as_ref()).await;
    let sched_ext = sched_ext_enabled() && !cfg.cpu.trust_sched_ext;
    let (io_weight_works, io_desc) = io_weights(&root);

    startup::report_ancestors(&root, &manager);
    startup::report_coredump(ram);
    startup::report_io_accounting(&manager, &cfg.enforce.slices);

    if io_weight_works {
      info!("I/O weights: {io_desc}");
    } else {
      warn!(event = "io_weights", "I/O weights: {io_desc}");
    }

    if sched_ext {
      info!(
        "a sched_ext scheduler is loaded: the CPU ladder is observe-only \
         (cpu.trust_sched_ext = true overrides)"
      );
    }

    let dry_run = opts.dry_run || layout.observe_only.is_some();
    let enforcer = Enforcer::new(
      user_sd,
      ledger,
      &root,
      &manager,
      dry_run,
      cfg.ladder.cpu.enforce_quota,
    );

    if dry_run {
      info!("dry-run: actions are logged as [DRY-RUN] would: …");
    } else {
      info!("enforcing");
    }

    startup::baseline(&cfg, &enforcer, ram, &co, layout.observe_only.is_some())
      .await;

    let guard = if cfg.memory.oomd_handoff {
      info!("oomd guard off (memory.oomd_handoff = true)");

      Guard::new(Vec::new(), 0)
    } else {
      let watched = discover(
        system_sd.as_ref(),
        enforcer.systemd(),
        &root,
        &manager,
        &cfg.enforce.slices,
      )
      .await;
      let duration = configured_duration_s();

      if watched.is_empty() {
        info!("oomd guard: no cgroup above the candidates is watched by oomd");
      }

      for w in &watched {
        info!(
          "oomd guard: {} is watched (limit {:.0}%, {} s): relaxing at \
           {:.0}% full stall",
          w.unit,
          w.limit * 100.0,
          duration,
          w.limit * 50.0
        );
      }

      Guard::new(watched, duration)
    };
    let session = Watched::cgroup(&session_dir)
      .context("opening session.slice pressure files")?;
    let system = Watched {
      path: PathBuf::from("/proc/pressure"),
      files: PressureSet::open_system()
        .context("opening /proc/pressure (is PSI enabled?)")?,
      window: StallWindow::default(),
    };
    let compositor = layout
      .compositor
      .as_deref()
      .and_then(|c| Watched::cgroup(c).ok());
    let blame = Blame::new(&cfg, &own)?;
    let hot = cfg.hot.session;
    let hr = &cfg.headroom;
    let headroom_lim = headroom::Limits {
      reserve: (ram as f64 * hr.reserve) as u64,
      horizon_ns: hr.horizon_s * SEC,
      min_drain: (hr.min_drain_mib_s << 20) as f64,
      quiet_ns: cfg.quiet.q_s * SEC,
    };
    let meminfo = if hr.enabled {
      match MemInfo::open() {
        Ok(m) => {
          info!(
            "headroom: memory counts as hot below {} MiB available, or when \
             it would run out within {} s at ≥ {} MiB/s",
            headroom_lim.reserve >> 20,
            hr.horizon_s,
            hr.min_drain_mib_s
          );

          Some(m)
        }
        Err(e) => {
          warn!("headroom off: cannot read /proc/meminfo ({e})");

          None
        }
      }
    } else {
      info!("headroom off (headroom.enabled = false)");

      None
    };

    info!(
      "memory budgets: {:.0}% of the spare above the reserve (all of it for \
       the focused app); no MemoryHigh under {} MiB",
      cfg.memory.grant_share * 100.0,
      ((ram as f64 * cfg.memory.min_limit) as u64) >> 20
    );

    info!(
      "thresholds: cpu {:.0}%, memory {:.0}%, io {:.0}% `some` over {} ms \
       (compositor: half); sampled every {} ms; calm after {} s quiet",
      hot.cpu * 100.0,
      hot.memory * 100.0,
      hot.io * 100.0,
      cfg.sample.window_ms,
      cfg.sample.interval_ms,
      cfg.quiet.q_s,
    );

    let d = Daemon {
      engine: Engine::new(EngineConfig::from_config(&cfg, ram)),
      cfg,
      opts,
      root,
      session_dir,
      session,
      compositor,
      system,
      focused_watch: None,
      observe_only: layout.observe_only,
      hot: Default::default(),
      focused_hot: Default::default(),
      session_share: [0.0; 3],
      usage: None,
      usage_period: Duration::ZERO,
      meminfo,
      headroom: Headroom::default(),
      headroom_lim,
      kick: false,
      usage_ticks: 0,
      blame,
      enforcer,
      guard,
      devices: DeviceFilter::default(),
      idle: false,
      blackout_until: None,
      sched_ext,
      io_weight_works,
      majfault: None,
      swap_routed: false,
      conn,
      focus_source: None,
      kwin: Arc::new(Mutex::new(None)),
      focus: None,
      grace: HashMap::new(),
      api: Arc::new(Mutex::new(api::State::default())),
      last_api_push: 0,
      own_stall_noted: [false; 3],
    };

    d.update_protected();

    Ok(d)
  }

  /// Start the bus tasks and the API; returns the event channel.
  async fn start_bus(&mut self) -> mpsc::Receiver<BusEvent> {
    let (tx, rx) = mpsc::channel(64);
    let timeout = Duration::from_millis(self.cfg.bus.timeout_ms);

    if let Ok(sys) = Connection::system().await {
      events::spawn_logind(sys, tx.clone(), timeout);
    } else {
      info!("system bus unavailable: no idle detection, no resume blackout");
    }

    let Some(conn) = self.conn.clone() else {
      info!("no focus source: the focus rules are off");

      return rx;
    };

    if let Err(e) = api::serve(&conn, self.api.clone()).await {
      warn!("cannot serve the D-Bus API: {e}");
    }

    if let Err(e) = conn.request_name(BUS_NAME).await {
      warn!("cannot own {BUS_NAME} ({e}): no focus source, no API");

      return rx;
    }

    events::spawn_focus(conn.clone(), tx.clone(), self.kwin.clone());
    events::spawn_kwin_watch(conn.clone(), tx, self.kwin.clone(), timeout);

    let runtime = std::env::var_os("XDG_RUNTIME_DIR")
      .map(PathBuf::from)
      .unwrap_or_else(std::env::temp_dir)
      .join("rgd");

    self.focus_source = Some(KwinFocus::new(conn, runtime, timeout));

    rx
  }

  /// (Re)load the focus script.
  async fn start_focus(&mut self) {
    let Some(src) = &mut self.focus_source else {
      return;
    };

    match src.start().await {
      Ok(()) => info!("focus source: {} loaded", src.name()),
      Err(e) => {
        warn!(
          "focus source {} failed ({e}): the focus rules are off",
          src.name()
        )
      }
    }
  }

  /// The fast-loop interval for the current idle state.
  fn fast_period(&self) -> Duration {
    let ms = if self.idle {
      self.cfg.sample.idle_interval_ms
    } else {
      self.cfg.sample.interval_ms
    };

    Duration::from_millis(ms)
  }

  /// Run until SIGTERM or SIGINT, then restore everything.
  pub async fn run(mut self) -> Result<()> {
    let mut rx = self.start_bus().await;
    let mut period = self.fast_period();
    let mut fast = interval(period);
    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;

    fast.set_missed_tick_behavior(MissedTickBehavior::Skip);

    let _ = sd_notify::notify(&[sd_notify::NotifyState::Ready]);

    loop {
      tokio::select! {
        _ = fast.tick() => self.tick(mono_ns())?,
        _ = Self::usage_tick(&mut self.usage) => self.usage_tick_fired().await,
        Some(ev) = rx.recv() => self.on_event(ev).await,
        _ = term.recv() => break,
        _ = int.recv() => break,
      }

      if std::mem::take(&mut self.kick) {
        self.usage_tick_fired().await;
      }

      if self.fast_period() != period {
        period = self.fast_period();
        fast = interval(period);
        fast.set_missed_tick_behavior(MissedTickBehavior::Skip);
      }
    }

    let _ = sd_notify::notify(&[sd_notify::NotifyState::Stopping]);

    info!("stopping: restoring everything rgd changed");

    if let Some(src) = &mut self.focus_source {
      src.stop().await;
    }

    match tokio::time::timeout(SHUTDOWN_TIMEOUT, self.enforcer.release_all())
      .await
    {
      Ok(out) => {
        for f in &out.failed {
          warn!("restore failed: {f}");
        }

        if !out.restored.is_empty() || !out.fell_back.is_empty() {
          info!(
            "restored: {}",
            out
              .restored
              .iter()
              .chain(&out.fell_back)
              .cloned()
              .collect::<Vec<_>>()
              .join(", ")
          );
        }
      }
      Err(_) => warn!(
        "restore did not finish in {SHUTDOWN_TIMEOUT:?}; run `rgctl panic`"
      ),
    }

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

  /// The threshold multiplier: doubled while idle.
  fn multiplier(&self) -> f64 {
    if self.idle {
      self.cfg.idle.threshold_multiplier
    } else {
      1.0
    }
  }

  /// One fast-loop tick at `now`.
  fn tick(&mut self, now: u64) -> Result<()> {
    if let Some(until) = self.blackout_until {
      if now < until {
        return Ok(());
      }

      self.blackout_until = None;

      info!(event = "blackout", mono_ns = now, "resume blackout over");
    }

    self.sample_headroom(now);

    let window_ns = self.cfg.sample.window_ms * MS;
    let session = self.session.sample(now, window_ns)?;
    let compositor = match &mut self.compositor {
      Some(c) => match c.sample(now, window_ns) {
        Ok(s) => s,
        Err(e) => {
          warn!("compositor pressure unreadable ({e}); looking again");
          self.compositor = None;
          self.relayout();

          None
        }
      },
      None => None,
    };
    let system = self.system.sample(now, window_ns)?;
    let focused = match &mut self.focused_watch {
      Some(f) => f.sample(now, window_ns).unwrap_or(None),
      None => None,
    };
    let Some(session) = session else {
      return Ok(());
    };
    let mult = self.multiplier();
    let quiet_ns = self.cfg.quiet.q_s * SEC;

    for r in Resource::ALL {
      let i = r.index();
      let stall = SessionStall {
        session: session.get(r),
        compositor: compositor.map(|c| c.get(r)),
      };
      let threshold = self.cfg.hot.session.get(r) * mult;
      let change = self.hot[i].update(now, stall, threshold, quiet_ns);

      self.session_share[i] = stall.session;

      if let Some(change) = change {
        log_change(now, r, "session", change, stall, system.map(|s| s.get(r)));
      }

      if matches!(change, Some(Transition::Calm { .. })) {
        self.blame.calm(r);
      }
    }

    for (r, base) in [
      (Resource::Cpu, self.cfg.hot.focused.cpu),
      (Resource::Io, self.cfg.hot.focused.io),
    ] {
      let i = r.index();
      let Some(f) = focused else {
        self.focused_hot[i].reset();

        continue;
      };
      let stall = SessionStall {
        session: f.get(r),
        compositor: None,
      };
      let change =
        self.focused_hot[i].update(now, stall, base * mult, quiet_ns);

      if let Some(change) = change {
        log_change(now, r, "focused app", change, stall, None);
      }
    }

    if now.saturating_sub(self.last_api_push) >= SEC {
      self.last_api_push = now;
      self
        .api
        .lock()
        .expect("API state lock")
        .push_pressure(now, session.share);
    }

    self.set_usage_tick(now);

    Ok(())
  }

  /// Look for the compositor again (after a restart).
  fn relayout(&mut self) {
    let layout = startup::layout(&self.root, &self.session_dir);

    self.compositor = layout
      .compositor
      .as_deref()
      .and_then(|c| Watched::cgroup(c).ok());

    if self.compositor.is_none() {
      info!("compositor unit not found; the session test uses session.slice");
    }

    self.update_protected();
  }

  /// Keep the usage tick at the fast period while anything is hot or
  /// tracked (or always, with `--top`), and the calm period otherwise.
  /// While headroom presses, walk on every fast-loop tick: a hog filling
  /// RAM at GiB/s has to rank within half a second.
  fn set_usage_tick(&mut self, now: u64) {
    let busy = self.opts.top
      || self.headroom.is_tight()
      || self.hot.iter().any(HotTracker::is_hot)
      || self.focused_hot.iter().any(HotTracker::is_hot)
      || self.engine.tracked().next().is_some();
    let ms = if self.headroom.is_pressing() {
      self
        .cfg
        .sample
        .interval_ms
        .min(self.cfg.sample.usage_tick_ms)
    } else if busy {
      self.cfg.sample.usage_tick_ms
    } else {
      self.cfg.sample.calm_usage_tick_ms
    };
    let period = Duration::from_millis(ms);

    if period == self.usage_period && self.usage.is_some() {
      return;
    }

    let mut i = interval(period);

    i.set_missed_tick_behavior(MissedTickBehavior::Skip);

    self.usage = Some(i);
    self.usage_period = period;

    debug!(
      event = "usage_tick",
      period_ms = ms,
      mono_ns = now,
      "usage tick every {ms} ms"
    );
  }

  /// Read memory headroom; log and act on a change.
  fn sample_headroom(&mut self, now: u64) {
    let Some(m) = &self.meminfo else {
      return;
    };
    let Ok(avail) = m.available() else {
      return;
    };
    let Some(change) = self.headroom.update(now, avail, &self.headroom_lim)
    else {
      return;
    };
    let r = self.headroom.latest();
    let avail_mib = r.available >> 20;
    let drain_mib = (r.drain / (1 << 20) as f64).round() as i64;

    match change {
      headroom::Change::Tight(why) => {
        let what = match why {
          Tight::Reserve => {
            format!("under the {} MiB reserve", self.headroom_lim.reserve >> 20)
          }
          Tight::Draining(left) => {
            format!("falling {drain_mib} MiB/s, out in {left:.1}s")
          }
        };

        warn!(
          event = "state",
          resource = "memory",
          victim = "headroom",
          state = "hot",
          available_mib = avail_mib,
          drain_mib_s = drain_mib,
          mono_ns = now,
          "[mem tight: {avail_mib} MiB available, {what}] acting before RAM \
           runs out"
        );

        self.kick = true;
      }
      headroom::Change::Clear { tight_for_ns } => {
        let s = tight_for_ns as f64 / 1e9;

        info!(
          event = "state",
          resource = "memory",
          victim = "headroom",
          state = "calm",
          available_mib = avail_mib,
          tight_for_s = s,
          mono_ns = now,
          "[mem headroom clear after {s:.1}s: {avail_mib} MiB available]"
        );

        if !self.hot[Resource::Memory.index()].is_hot() && !self.swap_routed {
          self.blame.calm(Resource::Memory);
        }
      }
    }
  }

  /// Memory is short: headroom tight, or under twice the reserve. A
  /// binding memory limit isn't probed down then.
  fn memory_short(&self) -> bool {
    self.meminfo.is_some()
      && (self.headroom.is_tight()
        || self.headroom.latest().available < 2 * self.headroom_lim.reserve)
  }

  /// What the system can spare: `MemAvailable` above the reserve, bytes.
  /// Nothing without the headroom reading.
  ///
  /// Read afresh: budgets are shares of it, and the fast loop's reading
  /// can be half a second old, which is a GiB to a fast hog.
  fn memory_spare(&self) -> u64 {
    let Some(m) = &self.meminfo else {
      return 0;
    };

    m.available()
      .unwrap_or(self.headroom.latest().available)
      .saturating_sub(self.headroom_lim.reserve)
  }

  /// Memory counts as hot only because it is draining fast: the session
  /// isn't stalling, pages aren't being swapped back in, and there is
  /// spare above the reserve.
  fn drain_only(&self, spare: u64) -> bool {
    self.headroom.is_pressing()
      && spare > 0
      && !self.swap_routed
      && !self.hot[Resource::Memory.index()].is_hot()
  }

  /// Log, once per episode, that the focused app is itself the consumer
  /// behind its own stall: it waits on its own work, and is left alone.
  fn note_own_stall(
    &mut self,
    now: u64,
    focused_hot: &[bool; 3],
    culprits: &[Vec<Target>; 3],
    focus: &HashSet<PathBuf>,
  ) {
    for r in Resource::ALL {
      let i = r.index();

      if !focused_hot[i] {
        self.own_stall_noted[i] = false;

        continue;
      }

      let Some(t) = culprits[i].iter().find(|t| focus.contains(&t.path)) else {
        continue;
      };

      if self.own_stall_noted[i] {
        continue;
      }

      self.own_stall_noted[i] = true;

      info!(
        event = "own_stall",
        resource = r.as_str(),
        target = t.name,
        mono_ns = now,
        "[{}] the focused app {} stalls on its own work: left alone",
        r.label(),
        t.name,
      );
    }
  }

  /// Update swap routing: session I/O hot while it pages back in.
  fn update_swap_routing(&mut self, now: u64) {
    let stat = std::fs::read_to_string(self.session_dir.join("memory.stat"))
      .unwrap_or_default();
    let Some(count) = flat_key(&stat, "pgmajfault") else {
      return;
    };
    let rate = match self.majfault.replace((now, count)) {
      Some((t, c)) if now > t => {
        count.saturating_sub(c) as f64 * SEC as f64 / (now - t) as f64
      }
      _ => return,
    };
    let routed = self.cfg.memory.swap_routing
      && self.hot[Resource::Io.index()].is_hot()
      && rate >= self.cfg.memory.swap_routing_majfault_per_s as f64;

    if routed == self.swap_routed {
      return;
    }

    self.swap_routed = routed;

    if routed {
      info!(
        event = "swap_routing",
        state = "on",
        majfault_per_s = rate,
        mono_ns = now,
        "[mem hot: session I/O stall while paging in {rate:.0} major \
         faults/s] counting it as memory pressure"
      );
    } else {
      info!(
        event = "swap_routing",
        state = "off",
        mono_ns = now,
        "swap routing off"
      );

      if !self.hot[Resource::Memory.index()].is_hot() {
        self.blame.calm(Resource::Memory);
      }
    }
  }

  /// The preference that applies to `path`: its xattr, then config rules.
  fn preference(&self, path: &Path) -> Option<Preference> {
    if let Some(p) = xattr::preference(path) {
      return Some(p);
    }

    let unit = Placement::of(&self.root, path).unit_name()?;
    let id = AppIdentity::of_unit(&unit);

    self.cfg.preference_for(&unit, id.app_id.as_deref())
  }

  /// Targets under focus, grace included.
  fn focused_paths(&mut self, now: u64) -> HashSet<PathBuf> {
    self.grace.retain(|_, until| *until > now);

    let mut out: HashSet<PathBuf> = self.grace.keys().cloned().collect();

    if let Some(f) = &self.focus {
      out.extend(f.paths.iter().cloned());
    }

    out
  }

  /// One usage tick: attribute, decide, act.
  async fn usage_tick_fired(&mut self) {
    let now = mono_ns();

    self.blame.sample(now);
    self.usage_ticks += 1;
    self.update_swap_routing(now);

    let mut session_hot = [false; 3];

    for r in Resource::ALL {
      session_hot[r.index()] = self.hot[r.index()].is_hot();
    }

    session_hot[Resource::Memory.index()] |=
      self.swap_routed || self.headroom.is_pressing();

    let focused_hot: [bool; 3] = std::array::from_fn(|i| {
      self.focused_hot[i].is_hot() && !session_hot[i] && self.focus.is_some()
    });
    let mut culprits: [Vec<Target>; 3] = Default::default();

    for r in Resource::ALL {
      let i = r.index();

      if !session_hot[i] && !focused_hot[i] {
        continue;
      }

      let sticky: HashSet<PathBuf> = self
        .engine
        .tracked()
        .filter(|t| t.level[i] > 0)
        .map(|t| t.target.path.clone())
        .collect();
      let share = ms_per_s(self.session_share[i]);
      let leaves = self.blame.report(now, r, share, &sticky);
      let mut seen = HashSet::new();

      for leaf in leaves {
        let Some(t) = self.blame.domain().target(&leaf, r) else {
          continue;
        };
        let unit = Placement::of(&self.root, &t.path).unit_name();
        let extra =
          unit.as_deref().is_some_and(|u| self.cfg.extra_protected(u));
        let omit = self.preference(&leaf) == Some(Preference::Omit)
          || self.preference(&t.path) == Some(Preference::Omit);

        if extra || omit {
          continue;
        }

        if seen.insert(t.path.clone()) {
          culprits[i].push(t);
        }
      }
    }

    let focused = self.focused_paths(now);
    let focus: HashSet<PathBuf> = self
      .focus
      .as_ref()
      .map(|f| f.paths.clone())
      .unwrap_or_default();

    self.note_own_stall(now, &focused_hot, &culprits, &focus);

    let mut paths: HashSet<PathBuf> = self.engine.paths().into_iter().collect();

    paths.extend(culprits.iter().flatten().map(|t| t.path.clone()));

    let mut usage = HashMap::new();
    let mut intentional = HashSet::new();
    let mut kill_ok = HashSet::new();

    for p in &paths {
      if let Some(u) = TargetUsage::read(p, &mut self.devices) {
        usage.insert(p.clone(), u);
      }

      if self.preference(p) == Some(Preference::Intentional) {
        intentional.insert(p.clone());
      }

      if self.cfg.enable_kill && xattr::allow_kill(p) {
        kill_ok.insert(p.clone());
      }
    }

    let (oomd_relax, oomd_hold) = self.oomd_guard(now);
    let memory_spare = self.memory_spare();
    let ctx = Context {
      now,
      session_hot,
      focused_hot,
      culprits,
      focused,
      intentional,
      usage,
      cpu_enabled: !self.sched_ext,
      io_weight_works: self.io_weight_works,
      freeze_ok: self.cfg.enable_freeze,
      kill_ok,
      oomd_relax,
      oomd_hold,
      swap_free: swap_free(),
      urgent: [false, self.headroom.is_pressing(), false],
      memory_short: self.memory_short(),
      memory_spare,
      drain_only: self.drain_only(memory_spare),
      focus,
    };
    let events = self.engine.tick(&ctx);

    for ev in events {
      self.on_engine_event(now, ev).await;
    }

    self.act(&ctx).await;
    self.update_tracked(&ctx);

    if self.opts.top && self.usage_ticks.is_multiple_of(TOP_EVERY) {
      self.blame.log_top(now);
    }
  }

  /// The oomd guard's sets: targets to relax now, and targets not to
  /// tighten.
  fn oomd_guard(&mut self, now: u64) -> (HashSet<PathBuf>, HashSet<PathBuf>) {
    let mut relax = HashSet::new();
    let mut hold = HashSet::new();
    let squeezed: Vec<PathBuf> = self
      .engine
      .tracked()
      .filter(|t| t.level[Resource::Memory.index()] > 0)
      .map(|t| t.target.path.clone())
      .collect();

    if self.guard.is_empty() || squeezed.is_empty() {
      self.guard.clear();

      return (relax, hold);
    }

    let watched: Vec<PathBuf> =
      self.guard.watched().map(|w| w.path.clone()).collect();

    for w in watched {
      let Some(full) = read_full_us(&w) else {
        continue;
      };
      let verdict = self.guard.update(&w, now, full);

      if verdict == Verdict::Free {
        continue;
      }

      for p in squeezed.iter().filter(|p| p.starts_with(&w)) {
        hold.insert(p.clone());

        if verdict == Verdict::Relax {
          relax.insert(p.clone());
        }
      }

      if verdict == Verdict::Relax {
        let share = self.guard.share(&w).unwrap_or(0.0);

        warn!(
          event = "oomd_guard",
          cgroup = %w.display(),
          full_share = share,
          mono_ns = now,
          "oomd guard: {} at {:.0}% memory full stall, half its kill limit: \
           relaxing the memory ladder under it",
          w.display(),
          share * 100.0
        );
      }
    }

    (relax, hold)
  }

  /// Log one engine event, and release untracked targets.
  async fn on_engine_event(&mut self, now: u64, ev: Event) {
    match ev {
      Event::Level {
        target,
        resource,
        from,
        to,
        why,
      } => {
        let app = self.blame.app_label(&target.path);

        info!(
          event = "level",
          target = target.name,
          resource = resource.as_str(),
          from,
          to,
          why,
          mono_ns = now,
          "[{}] {} {app} L{from} → L{to} ({}): {why}",
          resource.label(),
          target.name,
          describe(resource, to),
        );

        if let Some(c) = &self.conn {
          api::level_changed(
            c,
            &target.name,
            resource.as_str(),
            from,
            to,
            &why,
          )
          .await;
        }
      }
      Event::Budget {
        target,
        room,
        spare,
        why,
      } => info!(
        event = "budget",
        target = target.name,
        room_mib = room >> 20,
        spare_mib = spare >> 20,
        why,
        mono_ns = now,
        "[mem] {}: may grow {} MiB more ({} MiB spare above the reserve): \
         {why}",
        target.name,
        room >> 20,
        spare >> 20
      ),
      Event::Clamp { target, floor } => match floor {
        Some(f) => info!(
          event = "clamp",
          target = target.name,
          floor = f,
          mono_ns = now,
          "[mem] {}: MemoryHigh held at {} MiB, the unit's anon + shmem + \
           slack (no swap headroom below that)",
          target.name,
          f >> 20
        ),
        None => info!(
          event = "clamp",
          target = target.name,
          mono_ns = now,
          "[mem] {}: clamp no longer binding",
          target.name
        ),
      },
      Event::Untracked { target, gone } => {
        info!(
          event = "untracked",
          target = target.name,
          gone,
          mono_ns = now,
          "{} untracked{}: restoring its originals",
          target.name,
          if gone { " (gone)" } else { "" }
        );

        let out = self.enforcer.release(&target, gone).await;

        for f in &out.failed {
          warn!("restore failed: {f}");
        }
      }
    }
  }

  /// Bring every tracked target to what its levels add up to, logging each
  /// change before it happens.
  async fn act(&mut self, ctx: &Context) {
    let work: Vec<(Target, _, State)> = self
      .engine
      .tracked()
      .map(|t| {
        let state = State {
          level: t.level,
          basis: t.basis.clone(),
          stable_level: t.stable_level,
        };

        (t.target.clone(), self.engine.desired(t, ctx), state)
      })
      .collect();
    let dry = self.enforcer.dry_run();

    for (target, want, state) in work {
      let plan = self.enforcer.plan(&target, &want);

      if plan.is_empty() {
        continue;
      }

      if !dry {
        for c in &plan {
          info!(
            event = "action",
            target = target.name,
            change = %c,
            mono_ns = ctx.now,
            "applying: {c} on {}",
            target.name
          );
        }
      }

      for a in self.enforcer.apply(&target, &want, &state).await {
        let c = &a.change;
        let name = &target.name;

        match &a.done {
          Done::DryRun => info!(
            event = "action",
            target = name,
            change = %c,
            done = "dry_run",
            mono_ns = ctx.now,
            "[DRY-RUN] would: {c} on {name}"
          ),
          Done::Retired => info!(
            event = "action",
            target = name,
            change = %c,
            done = "retired",
            mono_ns = ctx.now,
            "[DRY-RUN] would: {c} on {name} (the CPU quota rungs are \
             retired: ladder.cpu.enforce_quota = false)"
          ),
          Done::Systemd | Done::Cgroupfs => {}
          Done::FellBack(why) => warn!(
            event = "action",
            target = name,
            change = %c,
            done = "fell_back",
            mono_ns = ctx.now,
            "{c} on {name} went straight to cgroupfs: systemd: {why}"
          ),
          Done::Failed(why) => warn!(
            event = "action",
            target = name,
            change = %c,
            done = "failed",
            mono_ns = ctx.now,
            "{c} on {name} failed: {why}"
          ),
        }
      }
    }
  }

  /// Refresh the API's tracked list.
  fn update_tracked(&self, ctx: &Context) {
    let list: Vec<_> = self
      .engine
      .tracked()
      .map(|t| {
        let d = self.engine.desired(t, ctx);

        json!({
          "target": t.target.name,
          "cgroup": t.target.path,
          "via": t.target.via.as_str(),
          "level": {
            "cpu": t.level[0],
            "memory": t.level[1],
            "io": t.level[2],
          },
          "cpu_weight": d.cpu_weight,
          "cpu_quota_us_per_s": d.cpu_quota,
          "memory_high": d.memory_high,
          "memory_swap_max": d.memory_swap_max,
          "io_weight": d.io_weight,
          "frozen": d.freeze,
          "dry_run": self.enforcer.dry_run(),
        })
      })
      .collect();

    self.api.lock().expect("API state lock").tracked =
      serde_json::Value::Array(list).to_string();
  }

  /// Refresh the API's protect set.
  fn update_protected(&self) {
    let units: Vec<String> = std::fs::read_dir(&self.session_dir)
      .map(|rd| {
        rd.flatten()
          .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
          .map(|e| e.file_name().to_string_lossy().into_owned())
          .collect()
      })
      .unwrap_or_default();
    let v = json!({
      "session_slice": self.session_dir,
      "compositor": self.compositor.as_ref().map(|c| &c.path),
      "session_units": units,
      "extra_units": self.cfg.protect.extra_units,
      "observe_only": self.observe_only,
    });

    self.api.lock().expect("API state lock").protected = v.to_string();
  }

  /// Handle a bus event.
  async fn on_event(&mut self, ev: BusEvent) {
    let now = mono_ns();

    match ev {
      BusEvent::Idle(idle) if idle == self.idle => {}
      BusEvent::Idle(idle) => {
        self.idle = idle;

        info!(
          event = "idle",
          idle,
          mono_ns = now,
          "user {}: thresholds ×{}",
          if idle { "idle" } else { "back" },
          self.multiplier()
        );
      }
      BusEvent::Sleep(true) => {
        info!(event = "sleep", mono_ns = now, "going to sleep");
      }
      BusEvent::Sleep(false) => {
        let s = self.cfg.resume.blackout_s;

        self.blackout_until = Some(now + s * SEC);
        self.session.window.clear();
        self.system.window.clear();
        self.headroom.clear_samples();

        if let Some(c) = &mut self.compositor {
          c.window.clear();
        }

        if let Some(f) = &mut self.focused_watch {
          f.window.clear();
        }

        info!(
          event = "blackout",
          mono_ns = now,
          "resumed: discarding pressure samples for {s} s"
        );
      }
      BusEvent::KwinOwner(owner) => {
        info!(
          event = "kwin",
          owner = owner.as_deref().unwrap_or(""),
          "org.kde.KWin owner: {}",
          owner.as_deref().unwrap_or("none")
        );

        self.set_focus(now, None);

        if owner.is_some() {
          self.start_focus().await;
          self.relayout();
        }
      }
      BusEvent::Focus(pid) => {
        let lift = self.set_focus(now, Some(pid));

        if lift {
          self.usage_tick_fired().await;
        }
      }
    }
  }

  /// Set the focused target from `pid` (`None` or 0 for none). Returns true
  /// when the new focus is tracked, so a limit may need lifting now.
  fn set_focus(&mut self, now: u64, pid: Option<u32>) -> bool {
    let resolved = pid.filter(|p| *p != 0).and_then(|p| self.resolve(p));
    let same = match (&self.focus, &resolved) {
      (Some(a), Some(b)) => a.paths == b.paths,
      (None, None) => true,
      _ => false,
    };

    if same {
      return false;
    }

    let grace = now + self.cfg.focus.grace_s * SEC;

    if let Some(old) = self.focus.take() {
      for p in old.paths {
        self.grace.insert(p, grace);
      }
    }

    self.focused_watch = None;
    self.focused_hot = Default::default();

    let Some(f) = resolved else {
      return false;
    };

    info!(
      event = "focus",
      pid = f.pid,
      target = f.name,
      mono_ns = now,
      "focus: {} (PID {})",
      f.name,
      f.pid
    );

    let cpu_target = f
      .paths
      .iter()
      .find(|p| self.blame.domain().reach(p) == Reach::Enforceable)
      .cloned();

    self.focused_watch = cpu_target.and_then(|p| Watched::cgroup(&p).ok());

    let tracked = f.paths.iter().any(|p| self.engine.get(p).is_some());

    for p in &f.paths {
      self.grace.remove(p);
    }

    self.focus = Some(f);

    tracked
  }

  /// The focused target for a window's PID: nothing for the protect set.
  fn resolve(&self, pid: u32) -> Option<Focus> {
    let leaf = pid_cgroup(pid).ok()?;
    let domain = self.blame.domain();

    if domain.reach(&leaf) != Reach::Enforceable {
      return None;
    }

    let mut paths = HashSet::from([leaf.clone()]);
    let mut name = domain.short(&leaf);

    for r in Resource::ALL {
      if let Some(t) = domain.target(&leaf, r) {
        if r == Resource::Cpu {
          name = t.name.clone();
        }

        paths.insert(t.path);
      }
    }

    Some(Focus { pid, name, paths })
  }
}

/// Log a hot/calm transition of `r` for `who` (session or focused app).
fn log_change(
  now: u64,
  r: Resource,
  who: &str,
  change: Transition,
  stall: SessionStall,
  system: Option<f64>,
) {
  let stall_ms = ms_per_s(stall.session);
  let compositor_ms = stall.compositor.map(ms_per_s);
  let system_ms = system.map(ms_per_s);
  let comp = compositor_ms
    .map(|c| format!(", compositor {c}ms/s"))
    .unwrap_or_default();
  let sys = system_ms
    .map(|s| format!(" (system {s}ms/s)"))
    .unwrap_or_default();
  let victim = if who == "session" {
    "session"
  } else {
    "focused"
  };

  match change {
    Transition::Hot => {
      info!(
        event = "state",
        resource = r.as_str(),
        victim,
        state = "hot",
        session_ms = stall_ms,
        compositor_ms,
        system_ms,
        mono_ns = now,
        "[{} hot: {who} stall={stall_ms}ms/s{comp}]{sys}",
        r.label(),
      );
    }
    Transition::Calm { hot_for_ns } => {
      let hot_for_s = hot_for_ns as f64 / 1e9;

      info!(
        event = "state",
        resource = r.as_str(),
        victim,
        state = "calm",
        session_ms = stall_ms,
        compositor_ms,
        system_ms,
        hot_for_s,
        mono_ns = now,
        "[{} calm after {hot_for_s:.1}s: {who} stall={stall_ms}ms/s{comp}]\
         {sys}",
        r.label(),
      );
    }
  }
}

/// Daemon tests.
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
