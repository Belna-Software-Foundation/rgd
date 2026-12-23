// SPDX-License-Identifier: GPL-3.0-or-later
//! The policy state machine: per tracked target and resource, when to
//! escalate, when to step down, and when to let go.
//!
//! - Escalate while the resource is hot and the target qualifies as a
//!   culprit: the victim class picks the entry rung, then each next rung
//!   after its entry time at the current one.
//! - Step down when the limit stops binding (*slack*): one level after
//!   `q`, all the way after `3q`. While it still binds, step down one
//!   level as a probe once the victims have been calm for `q`.
//! - Memory L1 is a budget: the unit's size plus its share of what the
//!   system can spare above the headroom reserve. While it binds and
//!   there is room, the budget is topped up; it is never lifted outright.
//!   The budgets handed out never add up to more than the spare, so the
//!   kernel holds the reserve between ticks, however fast a unit grows.
//! - Hysteresis: re-escalating within the window after a step-down
//!   doubles `q` (up to `q_max`) and remembers a stable level that the next
//!   escalation jumps straight to. Ten calm minutes forget both.
//! - Untrack after two minutes at Observe.
//!
//! Pure: the caller feeds usage and pressure in, and turns the events and
//! desired limits that come out into actions.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

use super::ladder::{
  Basis, Desired, Limits, Victim, desired, entry, first_absolute, last_weight,
  top,
};
use super::target::Target;
use crate::cgroup::usage::{DevNo, DeviceFilter, flat_key, parse_io_stat};
use crate::config::Config;
use crate::enforce::props::INFINITY;
use crate::psi::Resource;

/// One second, ns.
const SEC: u64 = 1_000_000_000;

/// Usage samples kept per target: a few seconds at one per second.
const HISTORY: usize = 6;

/// Timing tolerance, ns. Ticks are a second apart give or take scheduling
/// jitter, so "1 s qualifying" must not miss by a microsecond and wait a
/// whole extra tick.
const SLOP: u64 = 250_000_000;

/// Memory limits move in steps of this much, bytes.
const LIMIT_STEP: u64 = 16 << 20;

/// True when `wait` has passed since `since`, within [`SLOP`].
fn waited(now: u64, since: u64, wait: u64) -> bool {
  now + SLOP >= since.saturating_add(wait)
}

/// A target's own counters, read each tick while it's tracked.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TargetUsage {
  /// `cpu.stat usage_usec`.
  pub cpu_usec: u64,

  /// `cpu.stat nr_throttled`.
  pub nr_throttled: u64,

  /// `memory.current`, bytes.
  pub memory: u64,

  /// `memory.high`, bytes ([`INFINITY`] for `max`).
  pub memory_high: u64,

  /// `memory.events high`.
  pub events_high: u64,

  /// `memory.stat anon + shmem`, bytes.
  pub anon_shmem: u64,

  /// `memory.swap.max - memory.swap.current`, bytes ([`INFINITY`] if
  /// unlimited).
  pub swap_room: u64,

  /// `memory.swap.current`, bytes.
  pub swap: u64,

  /// `memory.swap.max`, bytes ([`INFINITY`] for `max`).
  pub swap_max: u64,

  /// Per-device (read, write) bytes, cumulative.
  pub io: Vec<(DevNo, u64, u64)>,
}

/// A file under `dir` as text, empty if unreadable.
fn read_file(dir: &Path, file: &str) -> String {
  std::fs::read_to_string(dir.join(file)).unwrap_or_default()
}

/// A byte count or `max` ([`INFINITY`]).
fn bytes_or_max(s: &str) -> u64 {
  let s = s.trim();

  if s == "max" || s.is_empty() {
    INFINITY
  } else {
    s.parse().unwrap_or(INFINITY)
  }
}

impl TargetUsage {
  /// Read the counters of the cgroup at `dir`; `None` once it's gone.
  pub fn read(dir: &Path, devices: &mut DeviceFilter) -> Option<Self> {
    if !dir.join("cgroup.procs").exists() {
      return None;
    }

    let cpu = read_file(dir, "cpu.stat");
    let stat = read_file(dir, "memory.stat");
    let swap_max = bytes_or_max(&read_file(dir, "memory.swap.max"));
    let swap_cur = read_file(dir, "memory.swap.current")
      .trim()
      .parse::<u64>()
      .unwrap_or(0);
    let io = parse_io_stat(&read_file(dir, "io.stat"))
      .into_iter()
      .filter(|(d, _, _)| devices.counts(*d))
      .collect();

    Some(TargetUsage {
      cpu_usec: flat_key(&cpu, "usage_usec").unwrap_or(0),
      nr_throttled: flat_key(&cpu, "nr_throttled").unwrap_or(0),
      memory: read_file(dir, "memory.current").trim().parse().unwrap_or(0),
      memory_high: bytes_or_max(&read_file(dir, "memory.high")),
      events_high: flat_key(&read_file(dir, "memory.events"), "high")
        .unwrap_or(0),
      anon_shmem: flat_key(&stat, "anon").unwrap_or(0)
        + flat_key(&stat, "shmem").unwrap_or(0),
      swap: swap_cur,
      swap_max,
      swap_room: if swap_max == INFINITY {
        INFINITY
      } else {
        swap_max.saturating_sub(swap_cur)
      },
      io,
    })
  }
}

/// Engine timings and ladder settings, from the configuration.
#[derive(Debug, Clone)]
pub struct EngineConfig {
  /// Entry times, s: CPU L1–L6.
  pub cpu_entry: [u64; 6],

  /// Entry times, s: memory L1–L4.
  pub memory_entry: [u64; 4],

  /// Entry times, s: I/O L1–L3.
  pub io_entry: [u64; 3],

  /// Basis window, s.
  pub basis_window_s: u64,

  /// `q`, s.
  pub q_s: u64,

  /// Most `q` doubles to, s.
  pub q_max_s: u64,

  /// Re-escalation window, s.
  pub reescalate_window_s: u64,

  /// Calm time that resets `q` and the stable level, s.
  pub forget_after_s: u64,

  /// Observe time before untracking, s.
  pub untrack_after_s: u64,

  /// Memory clamp slack: MiB floor and share of the unit.
  pub slack: (u64, f64),

  /// Memory budget: the share of the unclaimed spare a unit gets at L1
  /// and at each top-up. 0 stops growth where the unit is.
  pub grant_share: f64,

  /// rgd never sets `MemoryHigh` below this, bytes.
  pub min_limit: u64,
}

impl EngineConfig {
  /// The engine settings in `cfg`, on a machine with `ram` bytes.
  pub fn from_config(cfg: &Config, ram: u64) -> Self {
    EngineConfig {
      cpu_entry: cfg.ladder.cpu.entry_s,
      memory_entry: cfg.ladder.memory.entry_s,
      io_entry: cfg.ladder.io.entry_s,
      basis_window_s: cfg.ladder.basis_window_s,
      q_s: cfg.quiet.q_s,
      q_max_s: cfg.quiet.q_max_s,
      reescalate_window_s: cfg.quiet.reescalate_window_s,
      forget_after_s: cfg.quiet.forget_after_s,
      untrack_after_s: cfg.quiet.untrack_after_s,
      slack: (cfg.memory.slack_mib, cfg.memory.slack_share),
      grant_share: cfg.memory.grant_share,
      min_limit: (ram as f64 * cfg.memory.min_limit) as u64,
    }
  }

  /// Time hot and qualifying before entering level `l` of `r`, ns.
  fn entry_ns(&self, r: Resource, l: u8) -> u64 {
    let i = usize::from(l.max(1) - 1);
    let s = match r {
      Resource::Cpu => self.cpu_entry.get(i),
      Resource::Memory => self.memory_entry.get(i),
      Resource::Io => self.io_entry.get(i),
    };

    s.copied().unwrap_or(0) * SEC
  }
}

/// Everything the engine needs to know this tick.
#[derive(Debug, Clone, Default)]
pub struct Context {
  /// Now, CLOCK_MONOTONIC ns.
  pub now: u64,

  /// The session is hot, per resource.
  pub session_hot: [bool; 3],

  /// The focused app is hot (and the session isn't), per resource.
  pub focused_hot: [bool; 3],

  /// Qualified culprits in reach, per resource (omitted ones removed).
  pub culprits: [Vec<Target>; 3],

  /// Targets under focus, including the grace period.
  pub focused: HashSet<PathBuf>,

  /// Targets with the `intentional` preference.
  pub intentional: HashSet<PathBuf>,

  /// Usage of every culprit and tracked target, read this tick.
  pub usage: HashMap<PathBuf, TargetUsage>,

  /// The CPU ladder may act (no sched_ext scheduler, or trusted).
  pub cpu_enabled: bool,

  /// I/O weights mean something.
  pub io_weight_works: bool,

  /// Freezing is allowed.
  pub freeze_ok: bool,

  /// Targets that may be killed (both opt-ins).
  pub kill_ok: HashSet<PathBuf>,

  /// oomd guard: targets to step down one memory level now.
  pub oomd_relax: HashSet<PathBuf>,

  /// oomd guard: targets whose memory limit mustn't tighten.
  pub oomd_hold: HashSet<PathBuf>,

  /// System swap free, bytes.
  pub swap_free: u64,

  /// Act now, per resource: memory headroom is tight. The entry rung needs
  /// no qualifying time and later rungs half their usual.
  pub urgent: [bool; 3],

  /// Memory is short (headroom tight, or under twice the reserve): don't
  /// probe a step down on a memory limit that binds. Released, the unit
  /// would take what's left and trip headroom again.
  pub memory_short: bool,

  /// What the system can spare right now, bytes: `MemAvailable` above the
  /// headroom reserve. Memory budgets are shares of it.
  pub memory_spare: u64,

  /// Memory is hot only because it is draining fast: there is still
  /// spare above the reserve and the session isn't stalling. Units get
  /// budgets then; nobody is squeezed below what it holds.
  pub drain_only: bool,

  /// The focused target itself, without the grace period: whose pressure
  /// the focused-app signal is. It is never escalated for that signal: an
  /// app doing heavy I/O or CPU work stalls on its own work.
  pub focus: HashSet<PathBuf>,
}

/// What happened to a target this tick.
#[derive(Debug, Clone, PartialEq)]
pub enum Event {
  /// A level changed.
  Level {
    /// The target.
    target: Target,

    /// The resource.
    resource: Resource,

    /// The old level.
    from: u8,

    /// The new level.
    to: u8,

    /// Why.
    why: String,
  },

  /// A memory budget was set, topped up or cut.
  Budget {
    /// The target.
    target: Target,

    /// The room it now has above its current size, bytes.
    room: u64,

    /// The spare it is a share of, bytes.
    spare: u64,

    /// Why.
    why: &'static str,
  },

  /// The memory clamp started or stopped binding.
  Clamp {
    /// The target.
    target: Target,

    /// The clamp, bytes, while it binds.
    floor: Option<u64>,
  },

  /// The target is no longer tracked: restore its originals.
  Untracked {
    /// The target.
    target: Target,

    /// Its cgroup is gone.
    gone: bool,
  },
}

/// One tracked target.
#[derive(Debug, Clone)]
pub struct Tracked {
  /// The target.
  pub target: Target,

  /// Level per resource.
  pub level: [u8; 3],

  /// When each level was entered.
  level_since: [u64; 3],

  /// Since when the target has qualified, while it does.
  qualifying_since: [Option<u64>; 3],

  /// Since when the limit has been slack.
  slack_since: [Option<u64>; 3],

  /// Current `q` per resource, ns.
  q_ns: [u64; 3],

  /// Last step-down per resource.
  stepped_down_at: [Option<u64>; 3],

  /// Hysteresis memory per resource.
  pub stable_level: [Option<u8>; 3],

  /// Bases captured at the absolute rungs.
  pub basis: Basis,

  /// Since when every level has been 0.
  observe_since: Option<u64>,

  /// Ever above level 0, so there's something to restore.
  pub applied: bool,

  /// The memory clamp, while it binds.
  pub clamp: Option<u64>,

  /// Recent usage, oldest first.
  history: VecDeque<(u64, TargetUsage)>,
}

impl Tracked {
  /// A new, untouched entry.
  fn new(target: Target, now: u64, q_ns: u64) -> Self {
    Tracked {
      target,
      level: [0; 3],
      level_since: [now; 3],
      qualifying_since: [None; 3],
      slack_since: [None; 3],
      q_ns: [q_ns; 3],
      stepped_down_at: [None; 3],
      stable_level: [None; 3],
      basis: Basis::default(),
      observe_since: Some(now),
      applied: false,
      clamp: None,
      history: VecDeque::new(),
    }
  }

  /// The latest usage sample.
  pub fn latest(&self) -> Option<&TargetUsage> {
    self.history.back().map(|(_, u)| u)
  }

  /// The last two samples.
  fn last_two(&self) -> Option<(&TargetUsage, &TargetUsage, u64)> {
    let n = self.history.len();

    if n < 2 {
      return None;
    }

    let (t0, a) = &self.history[n - 2];
    let (t1, b) = &self.history[n - 1];

    Some((a, b, t1.saturating_sub(*t0).max(1)))
  }

  /// The oldest sample within `window_ns` of the newest, and the newest.
  fn window(
    &self,
    window_ns: u64,
  ) -> Option<(&TargetUsage, &TargetUsage, u64)> {
    let (t1, b) = self.history.back()?;
    let (t0, a) = self
      .history
      .iter()
      .find(|(t, _)| t1.saturating_sub(*t) <= window_ns)?;
    let span = t1.saturating_sub(*t0);

    (span > 0).then_some((a, b, span))
  }
}

/// Per-device bytes/s between two samples.
fn io_rates(
  a: &TargetUsage,
  b: &TargetUsage,
  span_ns: u64,
) -> Vec<(DevNo, u64, u64)> {
  let secs = span_ns as f64 / SEC as f64;

  b.io
    .iter()
    .map(|(dev, r, w)| {
      let (r0, w0) = a
        .io
        .iter()
        .find(|(d, _, _)| d == dev)
        .map(|(_, r, w)| (*r, *w))
        .unwrap_or((*r, *w));

      (
        *dev,
        (r.saturating_sub(r0) as f64 / secs) as u64,
        (w.saturating_sub(w0) as f64 / secs) as u64,
      )
    })
    .collect()
}

/// The policy engine.
#[derive(Debug, Clone)]
pub struct Engine {
  /// Settings.
  cfg: EngineConfig,

  /// Tracked targets by path.
  tracked: HashMap<PathBuf, Tracked>,

  /// Since when each resource's victims have been calm.
  calm_since: [Option<u64>; 3],

  /// The last tick anything was hot.
  last_hot: u64,

  /// Since when memory has been short for real (not only draining).
  short_since: Option<u64>,
}

/// Who is stalling on resource `i` this tick, if anyone.
fn victim(ctx: &Context, i: usize) -> Option<Victim> {
  if ctx.session_hot[i] {
    Some(Victim::Session)
  } else if ctx.focused_hot[i] {
    Some(Victim::Focused)
  } else {
    None
  }
}

/// The culprits to act on for resource `i`: all of them for a session
/// victim. For a focused-app victim, not the focused target itself: its
/// stall is its own work, and throttling it would slow the app the signal
/// is there to protect.
fn acted_on(ctx: &Context, i: usize) -> impl Iterator<Item = &Target> {
  let own = victim(ctx, i) == Some(Victim::Focused);

  ctx.culprits[i]
    .iter()
    .filter(move |t| !(own && ctx.focus.contains(&t.path)))
}

impl Engine {
  /// A new engine.
  pub fn new(cfg: EngineConfig) -> Self {
    Engine {
      cfg,
      tracked: HashMap::new(),
      calm_since: [None; 3],
      last_hot: 0,
      short_since: None,
    }
  }

  /// Every tracked target.
  pub fn tracked(&self) -> impl Iterator<Item = &Tracked> {
    self.tracked.values()
  }

  /// The tracked entry for `path`.
  pub fn get(&self, path: &Path) -> Option<&Tracked> {
    self.tracked.get(path)
  }

  /// Paths of every tracked target, for reading their usage.
  pub fn paths(&self) -> Vec<PathBuf> {
    self.tracked.keys().cloned().collect()
  }

  /// The memory slack for `t`: max(64 MiB, 5% of the unit) by default.
  /// Sized from the L1 value once there is one, so the limits built on it
  /// don't move with every tick's reading.
  fn memory_slack(&self, t: &Tracked) -> u64 {
    let (slack_mib, slack_share) = self.cfg.slack;
    let memory = t
      .basis
      .memory
      .or_else(|| t.latest().map(|u| u.memory))
      .unwrap_or(0);

    (slack_mib << 20).max((memory as f64 * slack_share) as u64)
  }

  /// The memory clamp for `t`: `anon + shmem + slack`, less the swap
  /// headroom.
  ///
  /// With rgd's own swap cap in place, the room counts up to the unit's
  /// limit from before it: the cap moves with the squeeze, so it never
  /// holds the squeeze back by itself.
  fn memory_floor(&self, t: &Tracked, ctx: &Context) -> u64 {
    let Some(u) = t.latest() else {
      return 0;
    };
    let room = match t.basis.swap_limit {
      Some(limit) => limit.saturating_sub(u.swap),
      None => u.swap_room,
    };
    let headroom = ctx.swap_free.min(room);
    let floor = (u.anon_shmem + self.memory_slack(t)).saturating_sub(headroom);

    // Rounded up to a step, so a clamp that binds doesn't move (and get
    // re-applied over the bus) with every few pages the unit touches.
    floor.div_ceil(LIMIT_STEP) * LIMIT_STEP
  }

  /// The share of the unclaimed spare `t`'s budget gets: all of it for
  /// the focused target, the configured share for everyone else.
  fn grant_share(&self, t: &Tracked, ctx: &Context) -> f64 {
    if ctx.focused.contains(&t.target.path) {
      1.0
    } else {
      self.cfg.grant_share
    }
  }

  /// How far `t` can still grow under its memory L1 limit, bytes: spare
  /// that is spoken for. Nothing on any other level.
  fn room(&self, t: &Tracked, ctx: &Context) -> u64 {
    if t.level[Resource::Memory.index()] != 1 || t.basis.grant.is_none() {
      return 0;
    }

    let Some(u) = t.latest() else {
      return 0;
    };

    self
      .desired(t, ctx)
      .memory_high
      .map_or(0, |high| high.saturating_sub(u.memory))
  }

  /// A budget of `room` bytes above `memory`, with the limit it makes
  /// rounded up to a step.
  fn grant(memory: u64, room: u64) -> u64 {
    if room == 0 {
      return 0;
    }

    (memory + room).div_ceil(LIMIT_STEP) * LIMIT_STEP - memory
  }

  /// The limits `t`'s levels add up to.
  pub fn desired(&self, t: &Tracked, ctx: &Context) -> Desired {
    let lim = Limits {
      memory_floor: self.memory_floor(t, ctx),
      memory_min: self.cfg.min_limit,
      memory_slack: self.memory_slack(t),
      io_weight_works: ctx.io_weight_works,
      freeze_ok: ctx.freeze_ok,
      kill_ok: ctx.kill_ok.contains(&t.target.path),
    };

    desired(t.level, &t.basis, &lim)
  }

  /// The highest level `t` may reach on `r` right now.
  fn cap(&self, t: &Tracked, r: Resource, victim: Victim, ctx: &Context) -> u8 {
    let path = &t.target.path;
    let i = r.index();
    let mut cap = top(r);

    if r == Resource::Cpu && !ctx.cpu_enabled {
      return 0;
    }

    if ctx.intentional.contains(path) {
      cap = cap.min(1);
    }

    if ctx.focused.contains(path) {
      cap = cap.min(focus_cap(r));
    }

    if victim == Victim::Focused {
      cap = cap.min(last_weight(r));
    }

    match r {
      Resource::Cpu if !ctx.kill_ok.contains(path) => {
        cap = cap.min(if ctx.freeze_ok { 5 } else { 4 });
      }
      Resource::Memory if !ctx.freeze_ok => cap = cap.min(3),
      _ => {}
    }

    if r == Resource::Io && t.level[Resource::Memory.index()] >= 2 {
      cap = cap.min(t.level[i]);
    }

    if r == Resource::Memory && ctx.oomd_hold.contains(path) {
      cap = cap.min(t.level[i]);
    }

    cap
  }

  /// Capture the basis for entering level `to` of `r` from below.
  fn capture_basis(&mut self, path: &Path, r: Resource, from: u8, to: u8) {
    let window = self.cfg.basis_window_s * SEC;
    let Some(t) = self.tracked.get_mut(path) else {
      return;
    };
    let crossing = from < first_absolute(r) && to >= first_absolute(r);

    if !crossing {
      return;
    }

    match r {
      Resource::Cpu => {
        if let Some((a, b, span)) = t.window(window) {
          let us = b.cpu_usec.saturating_sub(a.cpu_usec) as f64;

          t.basis.cpu_us_per_s = Some(us * SEC as f64 / span as f64);
        }
      }
      Resource::Memory => {
        let u = t.latest().cloned();

        t.basis.memory = u.as_ref().map(|u| u.memory);
        t.basis.swap = u.as_ref().map(|u| u.swap);
        t.basis.swap_limit = u.as_ref().map(|u| u.swap_max);

        // The budget pass sets the grant for a unit entering at L1. One
        // jumping straight to a squeeze rung gets none.
        t.basis.grant = (to >= 2).then_some(0);
      }
      Resource::Io => {
        if let Some((a, b, span)) = t.window(window) {
          t.basis.io = io_rates(a, b, span);
        }
      }
    }
  }

  /// Whether the limit on `r` is what holds `t` back.
  fn binding(&self, t: &Tracked, r: Resource, ctx: &Context) -> bool {
    let Some((a, b, span)) = t.last_two() else {
      return false;
    };
    let l = t.level[r.index()];

    match r {
      Resource::Cpu => l >= 3 && b.nr_throttled > a.nr_throttled,
      Resource::Memory => {
        // Against the limit rgd wants rather than the cgroup's own
        // `memory.high`, so a dry-run walks the ladder the same way.
        let high = self.desired(t, ctx).memory_high.unwrap_or(b.memory_high);

        b.events_high > a.events_high
          || (high != INFINITY && b.memory as f64 >= high as f64 * 0.95)
      }
      Resource::Io if l >= 2 => {
        let d = self.desired(t, ctx);
        let rates = io_rates(a, b, span);

        rates.iter().any(|(dev, rr, ww)| {
          let near = |cap: &[(DevNo, u64)], v: u64| {
            cap
              .iter()
              .any(|(d, c)| d == dev && v as f64 >= *c as f64 * 0.9)
          };

          near(&d.io_read, *rr) || near(&d.io_write, *ww)
        })
      }
      Resource::Io => false,
    }
  }

  /// Set `t`'s level on `r` and report it.
  fn set_level(
    &mut self,
    path: &Path,
    r: Resource,
    to: u8,
    now: u64,
    why: String,
    events: &mut Vec<Event>,
  ) {
    let i = r.index();
    let Some(t) = self.tracked.get_mut(path) else {
      return;
    };
    let from = t.level[i];

    if from == to {
      return;
    }

    t.level[i] = to;
    t.level_since[i] = now;
    t.slack_since[i] = None;

    if to > 0 {
      t.applied = true;
      t.observe_since = None;
    }

    if to == 0 {
      match r {
        Resource::Cpu => t.basis.cpu_us_per_s = None,
        Resource::Memory => {
          t.basis.memory = None;
          t.basis.swap = None;
          t.basis.swap_limit = None;
          t.basis.grant = None;
        }
        Resource::Io => t.basis.io.clear(),
      }
    }

    // Squeezing starts from what the unit holds, not from a budget it
    // hasn't used.
    if r == Resource::Memory
      && from == 1
      && to >= 2
      && let Some(l1) = t.basis.memory_l1()
    {
      let held = t.latest().map_or(l1, |u| u.memory);

      t.basis.memory = Some(l1.min(held));
      t.basis.grant = Some(0);
    }

    if to < from {
      t.stepped_down_at[i] = Some(now);
    }

    events.push(Event::Level {
      target: t.target.clone(),
      resource: r,
      from,
      to,
      why,
    });

    if to > from {
      self.capture_basis(path, r, from, to);
    }
  }

  /// Advance one tick.
  pub fn tick(&mut self, ctx: &Context) -> Vec<Event> {
    let now = ctx.now;
    let mut events = Vec::new();

    let m = Resource::Memory.index();

    if ctx.session_hot[m] && !ctx.drain_only {
      self.short_since.get_or_insert(now);
    } else {
      self.short_since = None;
    }

    for r in Resource::ALL {
      let i = r.index();
      let calm = !ctx.session_hot[i] && !ctx.focused_hot[i];

      if calm {
        self.calm_since[i].get_or_insert(now);
      } else {
        self.calm_since[i] = None;
        self.last_hot = now;
      }
    }

    self.record(ctx);
    self.escalate(ctx, &mut events);
    self.lift(ctx, &mut events);
    self.deescalate(ctx, &mut events);
    self.budget(ctx, &mut events);
    self.forget(now);
    self.clamps(ctx, &mut events);
    self.untrack(ctx, &mut events);

    events
  }

  /// Create entries for new culprits and record everyone's usage.
  fn record(&mut self, ctx: &Context) {
    let q = self.cfg.q_s * SEC;

    for i in 0..ctx.culprits.len() {
      for t in acted_on(ctx, i) {
        self
          .tracked
          .entry(t.path.clone())
          .or_insert_with(|| Tracked::new(t.clone(), ctx.now, q));
      }
    }

    for (path, t) in self.tracked.iter_mut() {
      let Some(u) = ctx.usage.get(path) else {
        continue;
      };

      if t.history.len() == HISTORY {
        t.history.pop_front();
      }

      t.history.push_back((ctx.now, u.clone()));
    }
  }

  /// The escalation pass.
  fn escalate(&mut self, ctx: &Context, events: &mut Vec<Event>) {
    let now = ctx.now;

    for r in Resource::ALL {
      let i = r.index();
      let Some(victim) = victim(ctx, i) else {
        for t in self.tracked.values_mut() {
          t.qualifying_since[i] = None;
        }

        continue;
      };
      let culprits: HashSet<&PathBuf> =
        acted_on(ctx, i).map(|t| &t.path).collect();

      for t in self.tracked.values_mut() {
        if culprits.contains(&t.target.path) {
          t.qualifying_since[i].get_or_insert(now);
          t.slack_since[i] = None;
        } else {
          t.qualifying_since[i] = None;
        }
      }

      for path in culprits {
        let Some(t) = self.tracked.get(path) else {
          continue;
        };
        let cur = t.level[i];
        let cap = self.cap(t, r, victim, ctx);
        let mut next = if cur < entry(r, victim) {
          entry(r, victim)
        } else {
          cur + 1
        };

        if r == Resource::Io && next == 1 && !ctx.io_weight_works {
          next = 2;
        }

        let jump = t.stable_level[i].filter(|s| *s > next);
        let next = jump.unwrap_or(next).min(cap);

        if next <= cur {
          continue;
        }

        // With spare left and the session not stalling, a budget is all
        // a unit gets: it is squeezed only once memory is really short,
        // and the entry time counts from then.
        let squeeze = r == Resource::Memory && cur >= 1;

        if squeeze && ctx.drain_only {
          continue;
        }

        let short = self.short_since.filter(|_| squeeze).unwrap_or(0);
        let since = t.qualifying_since[i]
          .unwrap_or(now)
          .max(t.level_since[i])
          .max(short);
        let wait = self
          .cfg
          .entry_ns(r, if cur == 0 { entry(r, victim) } else { next });
        let wait = match (ctx.urgent[i], cur) {
          (false, _) => wait,
          (true, 0) => 0,
          (true, _) => wait / 2,
        };

        if !waited(now, since, wait) {
          continue;
        }

        let recent = t.stepped_down_at[i]
          .is_some_and(|s| now - s <= self.cfg.reescalate_window_s * SEC);
        let why = match victim {
          Victim::Session if ctx.urgent[i] => "headroom tight",
          Victim::Session => "session hot",
          Victim::Focused => "focused app hot",
        };
        let path = path.clone();

        if recent && let Some(t) = self.tracked.get_mut(&path) {
          t.q_ns[i] = (t.q_ns[i] * 2).min(self.cfg.q_max_s * SEC);
          t.stable_level[i] = Some(next);
        }

        let why = if jump.is_some() {
          format!("{why}, jumping to stable level")
        } else if recent {
          format!("{why}, re-escalated soon after a step-down")
        } else {
          why.to_owned()
        };

        self.set_level(&path, r, next, now, why, events);
      }
    }
  }

  /// Lift levels above what focus, preferences or the oomd guard allow.
  fn lift(&mut self, ctx: &Context, events: &mut Vec<Event>) {
    let paths = self.paths();

    for path in paths {
      for r in Resource::ALL {
        let i = r.index();
        let Some(t) = self.tracked.get(&path) else {
          continue;
        };
        let cur = t.level[i];

        if cur == 0 {
          continue;
        }

        let mut to = cur;
        let mut why = "";

        if ctx.focused.contains(&path) && cur > focus_cap(r) {
          to = focus_cap(r);
          why = "gained focus";
        }

        if ctx.intentional.contains(&path) && to > 1 {
          to = 1;
          why = "preference: intentional";
        }

        if r == Resource::Cpu && !ctx.cpu_enabled {
          to = 0;
          why = "CPU ladder disabled";
        }

        if r == Resource::Memory && ctx.oomd_relax.contains(&path) {
          to = to.min(cur.saturating_sub(1));
          why = "oomd guard: watched cgroup near its limit";
        }

        if to < cur {
          self.set_level(&path, r, to, ctx.now, why.to_owned(), events);
        }
      }
    }
  }

  /// The de-escalation pass.
  fn deescalate(&mut self, ctx: &Context, events: &mut Vec<Event>) {
    let now = ctx.now;

    for path in self.paths() {
      for r in Resource::ALL {
        let i = r.index();
        let Some(t) = self.tracked.get(&path) else {
          continue;
        };

        if t.level[i] == 0 || t.qualifying_since[i].is_some() {
          continue;
        }

        let q = t.q_ns[i];
        let since = t.level_since[i];

        if !self.binding(t, r, ctx) {
          let slack_since = t.slack_since[i].unwrap_or(now);

          if let Some(t) = self.tracked.get_mut(&path) {
            t.slack_since[i] = Some(slack_since);
          }

          if waited(now, slack_since, 3 * q) {
            self.set_level(
              &path,
              r,
              0,
              now,
              "slack for 3q: released".into(),
              events,
            );
          } else if waited(now, slack_since.max(since), q) {
            let to = self.tracked[&path].level[i] - 1;

            self.set_level(&path, r, to, now, "slack".into(), events);

            if let Some(t) = self.tracked.get_mut(&path) {
              t.slack_since[i] = Some(slack_since);
            }
          }

          continue;
        }

        if let Some(t) = self.tracked.get_mut(&path) {
          t.slack_since[i] = None;
        }

        let Some(calm) = self.calm_since[i] else {
          continue;
        };

        if r == Resource::Memory && ctx.memory_short {
          continue;
        }

        // A binding budget is topped up while there is room (the budget
        // pass). Lifting it outright would hand the unit everything that
        // is left until the next tick.
        let t = &self.tracked[&path];

        if r == Resource::Memory
          && t.level[i] == 1
          && self.grant_share(t, ctx) > 0.0
        {
          continue;
        }

        if waited(now, calm.max(since), q) {
          let to = self.tracked[&path].level[i] - 1;

          self.set_level(
            &path,
            r,
            to,
            now,
            "binding, victims calm: probing a step down".into(),
            events,
          );
        }
      }
    }
  }

  /// The budget pass, for units at memory L1.
  ///
  /// The invariant: the room all budgets leave never adds up to more than
  /// the spare. Then no unit with a budget can take `MemAvailable` under
  /// the reserve, whatever happens between two ticks. (Room a unit has
  /// only because of the minimum limit is the exception: it can't be
  /// taken back.)
  ///
  /// - Cut: when others have used the spare the budgets count on, every
  ///   unused budget shrinks by the same factor. Lowering a limit the
  ///   unit hasn't reached costs it nothing.
  /// - Grant: a unit that just entered L1 gets its share of the spare
  ///   nobody has claimed. Nothing while memory is really short.
  /// - Top up: a unit whose budget binds gets a new share, as long as
  ///   that is worth a bus call.
  fn budget(&mut self, ctx: &Context, events: &mut Vec<Event>) {
    let m = Resource::Memory.index();
    let spare = ctx.memory_spare;
    let least = self.cfg.slack.0 << 20;
    let short = ctx.session_hot[m] && !ctx.drain_only;
    let mut paths: Vec<PathBuf> = self
      .tracked
      .values()
      .filter(|t| t.level[m] == 1)
      .map(|t| t.target.path.clone())
      .collect();

    paths.sort_by_key(|p| (!ctx.focused.contains(p), p.clone()));

    let rooms: Vec<u64> = paths
      .iter()
      .map(|p| self.room(&self.tracked[p], ctx))
      .collect();
    let claimed: u64 = rooms.iter().sum();
    let free = self.cut(ctx, &paths, &rooms, events);
    let mut free = free.unwrap_or(spare.saturating_sub(claimed));

    for path in paths {
      let t = &self.tracked[&path];
      let share = self.grant_share(t, ctx);
      let new = t.basis.grant.is_none();
      let offer = if short {
        0
      } else {
        (free as f64 * share) as u64
      };
      let top_up =
        !new && offer >= least && self.binding(t, Resource::Memory, ctx);

      if !new && !top_up {
        continue;
      }

      let Some(u) = t.latest().cloned() else {
        continue;
      };
      let before = self.room(t, ctx);
      let Some(t) = self.tracked.get_mut(&path) else {
        continue;
      };

      t.basis.memory = Some(u.memory);
      t.basis.grant = Some(Self::grant(u.memory, offer));

      if top_up {
        t.basis.swap = Some(u.swap);
      }

      let t = &self.tracked[&path];
      let room = self.room(t, ctx);

      free = free.saturating_sub(room.saturating_sub(before));

      if room > 0 {
        events.push(Event::Budget {
          target: t.target.clone(),
          room,
          spare,
          why: if top_up {
            "budget used up, room left: topped up"
          } else {
            "budget set"
          },
        });
      }
    }
  }

  /// Cut the budgets of `paths` (with the room each leaves, `rooms`) when
  /// they add up to more than the spare. Returns the spare nobody has
  /// claimed afterwards (none), or `None` when nothing was cut.
  ///
  /// Only room worth a bus call is cut, and only above the minimum limit.
  /// A small overshoot is left alone, so a budget isn't re-set over the
  /// bus for every few MiB the spare moves.
  fn cut(
    &mut self,
    ctx: &Context,
    paths: &[PathBuf],
    rooms: &[u64],
    events: &mut Vec<Event>,
  ) -> Option<u64> {
    let spare = ctx.memory_spare;
    let least = self.cfg.slack.0 << 20;
    let min = self.cfg.min_limit;
    let cuttable = |e: &Self, p: &PathBuf, room: u64| {
      let above_min = e.tracked[p].basis.memory_l1().is_some_and(|l| l > min);

      room >= least && above_min
    };
    let (mut can, mut fixed) = (0u64, 0u64);

    for (p, room) in paths.iter().zip(rooms) {
      if cuttable(self, p, *room) {
        can += room;
      } else {
        fixed += room;
      }
    }

    let left = spare.saturating_sub(fixed);

    if can <= left.saturating_add(least.max(can / 8)) {
      return None;
    }

    let keep = left as f64 / can as f64;

    for (path, room) in paths.iter().zip(rooms) {
      if !cuttable(self, path, *room) {
        continue;
      }

      let Some(memory) = self.tracked[path].latest().map(|u| u.memory) else {
        continue;
      };
      let room = (*room as f64 * keep) as u64;
      let Some(t) = self.tracked.get_mut(path) else {
        continue;
      };

      t.basis.memory = Some(memory);
      t.basis.grant = Some(Self::grant(memory, room));

      let t = &self.tracked[path];

      events.push(Event::Budget {
        target: t.target.clone(),
        room: self.room(t, ctx),
        spare,
        why: "others used the spare: budget cut",
      });
    }

    Some(0)
  }

  /// After a long calm, reset `q` and forget stable levels.
  fn forget(&mut self, now: u64) {
    if now.saturating_sub(self.last_hot) < self.cfg.forget_after_s * SEC {
      return;
    }

    for t in self.tracked.values_mut() {
      t.q_ns = [self.cfg.q_s * SEC; 3];
      t.stable_level = [None; 3];
    }
  }

  /// Report clamp changes for memory-limited targets.
  fn clamps(&mut self, ctx: &Context, events: &mut Vec<Event>) {
    let paths = self.paths();

    for path in paths {
      let t = &self.tracked[&path];
      let d = self.desired(t, ctx);
      let floor = self.memory_floor(t, ctx);
      let binds = t.level[Resource::Memory.index()] >= 2
        && d.memory_high == Some(floor)
        && floor > 0;
      let now = binds.then_some(floor);

      if now.is_some() != t.clamp.is_some() {
        events.push(Event::Clamp {
          target: t.target.clone(),
          floor: now,
        });
      }

      if let Some(t) = self.tracked.get_mut(&path) {
        t.clamp = now;
      }
    }
  }

  /// Drop targets that vanished, and untrack ones at Observe long enough.
  fn untrack(&mut self, ctx: &Context, events: &mut Vec<Event>) {
    let now = ctx.now;
    let after = self.cfg.untrack_after_s * SEC;
    let mut drop = Vec::new();

    for (path, t) in self.tracked.iter_mut() {
      let gone = !ctx.usage.contains_key(path);
      let qualifying = t.qualifying_since.iter().any(Option::is_some);

      if t.level == [0; 3] {
        t.observe_since.get_or_insert(now);
      }

      let idle_for = t.observe_since.map_or(0, |s| now - s);
      let done = !qualifying
        && t.level == [0; 3]
        && (idle_for >= after || (!t.applied && idle_for >= 5 * SEC));

      if gone || done {
        drop.push((path.clone(), gone));
      }
    }

    for (path, gone) in drop {
      let Some(t) = self.tracked.remove(&path) else {
        continue;
      };

      if t.applied || gone {
        events.push(Event::Untracked {
          target: t.target,
          gone,
        });
      }
    }
  }
}

/// The most a focused target may reach on `r`.
fn focus_cap(r: Resource) -> u8 {
  match r {
    Resource::Cpu => last_weight(Resource::Cpu),
    Resource::Memory => 1,
    Resource::Io => last_weight(Resource::Io),
  }
}

/// Engine tests: scripted ticks one second apart.
#[cfg(test)]
mod tests {
  use super::*;
  use crate::policy::target::Via;

  /// Defaults, with no minimum limit.
  fn engine() -> Engine {
    Engine::new(EngineConfig::from_config(&Config::default(), 0))
  }

  /// One GiB.
  const GIB: u64 = 1 << 30;

  /// A context at second `s` where memory is hot only because it drains:
  /// `spare` bytes left above the reserve, and `t` the culprit.
  fn draining(s: u64, t: &Target, mib: u64, spare: u64) -> Context {
    let mut c = ctx(s, t, mem_usage(mib, INFINITY));

    c.session_hot = [false, true, false];
    c.urgent = [false, true, false];
    c.drain_only = true;
    c.memory_spare = spare;
    c.culprits[1] = vec![t.clone()];

    c
  }

  /// `MemoryHigh` rgd wants for `t` in `c`, MiB.
  fn high_mib(e: &Engine, t: &Target, c: &Context) -> Option<u64> {
    let tr = e.get(&t.path)?;

    e.desired(tr, c).memory_high.map(|h| h >> 20)
  }

  /// A target.
  fn target(name: &str) -> Target {
    Target {
      path: PathBuf::from(format!("/cg/{name}")),
      name: name.to_owned(),
      via: Via::Systemd,
    }
  }

  /// A context at second `s` with `t`'s usage and the given hot state.
  fn ctx(s: u64, t: &Target, u: TargetUsage) -> Context {
    let mut c = Context {
      now: s * SEC,
      cpu_enabled: true,
      io_weight_works: true,
      swap_free: 0,
      ..Context::default()
    };

    c.usage.insert(t.path.clone(), u);

    c
  }

  /// Levels of `t` after the tick.
  fn level(e: &Engine, t: &Target) -> [u8; 3] {
    e.get(&t.path).map(|x| x.level).unwrap_or([0; 3])
  }

  /// A memory hog: growing, with `high` as set.
  fn mem_usage(mib: u64, high: u64) -> TargetUsage {
    TargetUsage {
      memory: mib << 20,
      memory_high: high,
      anon_shmem: (mib / 2) << 20,
      swap_room: INFINITY,
      ..TargetUsage::default()
    }
  }

  /// Session memory victim: L1 after 1 s qualifying, L2 after 5 s more,
  /// basis captured at L1.
  #[test]
  fn memory_session_escalation() {
    let mut e = engine();
    let t = target("hog");
    let hot = |s: u64, e: &mut Engine| {
      let mut c = ctx(s, &t, mem_usage(1000 + s * 100, INFINITY));

      c.session_hot = [false, true, false];
      c.culprits[1] = vec![t.clone()];
      e.tick(&c)
    };

    hot(0, &mut e);

    assert_eq!(level(&e, &t), [0, 0, 0]);

    hot(1, &mut e);

    assert_eq!(level(&e, &t), [0, 1, 0]);
    assert_eq!(e.get(&t.path).unwrap().basis.memory, Some(1100 << 20));

    for s in 2..6 {
      hot(s, &mut e);
    }

    assert_eq!(level(&e, &t), [0, 1, 0]);

    hot(6, &mut e);

    assert_eq!(level(&e, &t), [0, 2, 0]);
  }

  /// A tick that lands a hair early still counts as a full second.
  #[test]
  fn tick_jitter() {
    let mut e = engine();
    let t = target("hog");

    for now in [0, SEC - 1000] {
      let mut c = ctx(0, &t, mem_usage(2000, INFINITY));

      c.now = now;
      c.session_hot = [false, true, false];
      c.culprits[1] = vec![t.clone()];
      e.tick(&c);
    }

    assert_eq!(level(&e, &t), [0, 1, 0]);
  }

  /// Urgent: the entry rung on the first qualifying tick, later rungs in
  /// half the time.
  #[test]
  fn urgent_enters_at_once() {
    let mut e = engine();
    let t = target("hog");
    let tick = |s: u64, e: &mut Engine| {
      let mut c = ctx(s, &t, mem_usage(2000, INFINITY));

      c.session_hot = [false, true, false];
      c.urgent = [false, true, false];
      c.culprits[1] = vec![t.clone()];
      e.tick(&c);
    };

    tick(0, &mut e);

    assert_eq!(level(&e, &t), [0, 1, 0]);

    for s in 1..4 {
      tick(s, &mut e);
    }

    assert_eq!(level(&e, &t), [0, 2, 0]);
  }

  /// A focused-app CPU victim only gets the weight rungs.
  #[test]
  fn focused_victim_weight_only() {
    let mut e = engine();
    let t = target("hog");

    for s in 0..60 {
      let mut c = ctx(s, &t, TargetUsage::default());

      c.focused_hot = [true, false, false];
      c.culprits[0] = vec![t.clone()];
      e.tick(&c);
    }

    assert_eq!(level(&e, &t), [2, 0, 0]);
  }

  /// Session CPU victim enters at L3 after 2 s, with a basis.
  #[test]
  fn cpu_session_enters_at_quota() {
    let mut e = engine();
    let t = target("hog");

    for s in 0..3 {
      let u = TargetUsage {
        cpu_usec: s * 4_000_000,
        ..TargetUsage::default()
      };
      let mut c = ctx(s, &t, u);

      c.session_hot = [true, false, false];
      c.culprits[0] = vec![t.clone()];
      e.tick(&c);
    }

    let tr = e.get(&t.path).unwrap();

    assert_eq!(tr.level, [3, 0, 0]);
    assert_eq!(tr.basis.cpu_us_per_s, Some(4_000_000.0));
  }

  /// `intentional` caps at L1, and focus lifts within a tick.
  #[test]
  fn caps_and_focus_lift() {
    let mut e = engine();
    let t = target("hog");

    for s in 0..40 {
      let mut c = ctx(s, &t, mem_usage(2000, INFINITY));

      c.session_hot = [false, true, false];
      c.culprits[1] = vec![t.clone()];
      c.intentional.insert(t.path.clone());
      e.tick(&c);
    }

    assert_eq!(level(&e, &t), [0, 1, 0]);

    let mut e = engine();

    for s in 0..22 {
      let mut c = ctx(s, &t, mem_usage(2000, INFINITY));

      c.session_hot = [false, true, false];
      c.culprits[1] = vec![t.clone()];
      e.tick(&c);
    }

    assert_eq!(level(&e, &t), [0, 3, 0]);

    let mut c = ctx(22, &t, mem_usage(2000, INFINITY));

    c.session_hot = [false, true, false];
    c.culprits[1] = vec![t.clone()];
    c.focused.insert(t.path.clone());
    e.tick(&c);

    assert_eq!(level(&e, &t), [0, 1, 0]);
  }

  /// Slack steps down after q and releases after 3q, then untracks after
  /// two minutes at Observe.
  #[test]
  fn slack_release_and_untrack() {
    let mut e = engine();
    let t = target("hog");

    for s in 0..8 {
      let mut c = ctx(s, &t, mem_usage(2000, INFINITY));

      c.session_hot = [false, true, false];
      c.culprits[1] = vec![t.clone()];
      e.tick(&c);
    }

    assert_eq!(level(&e, &t), [0, 2, 0]);

    let mut events = Vec::new();

    for s in 8..30 {
      events.extend(e.tick(&ctx(s, &t, mem_usage(100, 1600 << 20))));
    }

    assert_eq!(level(&e, &t), [0, 0, 0]);
    assert!(events.iter().any(|ev| matches!(
      ev,
      Event::Level { why, to: 0, .. } if why.contains("released")
    ) || matches!(
      ev,
      Event::Level { to: 0, .. }
    )));

    let mut untracked = false;

    for s in 30..160 {
      for ev in e.tick(&ctx(s, &t, mem_usage(100, INFINITY))) {
        untracked |= matches!(ev, Event::Untracked { gone: false, .. });
      }
    }

    assert!(untracked);
    assert!(e.get(&t.path).is_none());
  }

  /// A unit at memory L2+ isn't escalated on I/O.
  #[test]
  fn memory_blocks_io() {
    let mut e = engine();
    let t = target("hog");

    for s in 0..30 {
      let mut c = ctx(s, &t, mem_usage(2000, INFINITY));

      c.session_hot = [false, true, s >= 10];
      c.culprits[1] = vec![t.clone()];
      c.culprits[2] = if s >= 10 { vec![t.clone()] } else { vec![] };
      e.tick(&c);
    }

    assert_eq!(level(&e, &t)[2], 0);
  }

  /// Re-escalating soon after a step-down doubles q and sets the stable
  /// level.
  #[test]
  fn reescalation_doubles_q() {
    let mut e = engine();
    let t = target("hog");
    let mut s = 0;
    let tick = |hot: bool, high: u64, e: &mut Engine, s: &mut u64| {
      let mut c = ctx(*s, &t, mem_usage(if hot { 2000 } else { 100 }, high));

      if hot {
        c.session_hot = [false, true, false];
        c.culprits[1] = vec![t.clone()];
      }

      e.tick(&c);
      *s += 1;
    };

    for _ in 0..8 {
      tick(true, INFINITY, &mut e, &mut s);
    }

    for _ in 0..7 {
      tick(false, INFINITY, &mut e, &mut s);
    }

    assert!(level(&e, &t)[1] < 2);

    for _ in 0..8 {
      tick(true, INFINITY, &mut e, &mut s);
    }

    let tr = e.get(&t.path).unwrap();

    assert_eq!(tr.q_ns[1], 10 * SEC);
    assert!(tr.stable_level[1].is_some());
  }

  /// The memory clamp keeps MemoryHigh above anon + shmem + slack without
  /// swap headroom, rounded up to 16 MiB.
  #[test]
  fn clamp_without_swap() {
    let mut e = engine();
    let t = target("hog");
    let u = TargetUsage {
      memory: 1000 << 20,
      memory_high: INFINITY,
      anon_shmem: 900 << 20,
      swap_room: INFINITY,
      ..TargetUsage::default()
    };
    let mut events = Vec::new();

    for s in 0..25 {
      let mut c = ctx(s, &t, u.clone());

      c.session_hot = [false, true, false];
      c.culprits[1] = vec![t.clone()];
      events.extend(e.tick(&c));
    }

    let mut c = ctx(25, &t, u.clone());

    c.session_hot = [false, true, false];
    c.culprits[1] = vec![t.clone()];

    let tr = e.get(&t.path).unwrap();
    let d = e.desired(tr, &c);

    assert_eq!(tr.level[1], 3);
    assert_eq!(d.memory_high, Some(976 << 20));
    assert!(
      events
        .iter()
        .any(|ev| matches!(ev, Event::Clamp { floor: Some(_), .. }))
    );
  }

  /// A memory L1 limit that binds is never lifted as a probe: released,
  /// the hog would take what's left before the next tick. With budgets
  /// off (`grant_share = 0`) it is probed as before, unless memory is
  /// short.
  #[test]
  fn binding_budget_is_not_lifted() {
    let t = target("hog");
    let run = |share: f64, short: bool| {
      let mut cfg = Config::default();

      cfg.memory.grant_share = share;

      let mut e = Engine::new(EngineConfig::from_config(&cfg, 0));

      for s in 0..30 {
        let high = if s == 0 { INFINITY } else { 1000 << 20 };
        let mut c = ctx(s, &t, mem_usage(1000, high));

        if s < 3 {
          c.session_hot = [false, true, false];
          c.culprits[1] = vec![t.clone()];
        }

        c.memory_short = short;
        e.tick(&c);
      }

      level(&e, &t)[1]
    };

    assert_eq!(run(0.5, false), 1);
    assert_eq!(run(0.5, true), 1);
    assert_eq!(run(0.0, true), 1);
    assert_eq!(run(0.0, false), 0);
  }

  /// A fast grower caught with spare left gets half of it as a budget,
  /// isn't squeezed while memory only drains, and is topped up with half
  /// of what is left once the budget binds, down to a top-up too small to
  /// be worth it.
  #[test]
  fn budget_is_a_share_of_the_spare() {
    let mut e = engine();
    let t = target("hog");
    let c = draining(0, &t, 1024, 4 * GIB);
    let events = e.tick(&c);

    assert_eq!(level(&e, &t), [0, 1, 0]);
    assert_eq!(high_mib(&e, &t, &c), Some(3072));
    assert!(events.iter().any(|ev| matches!(
      ev,
      Event::Budget { room, .. } if *room == 2 * GIB
    )));

    for s in 1..10 {
      e.tick(&draining(s, &t, 1024 + s * 200, 4 * GIB - s * (200 << 20)));
    }

    assert_eq!(level(&e, &t), [0, 1, 0]);

    let mut c = ctx(10, &t, mem_usage(3072, 3072 << 20));

    c.memory_spare = 2 * GIB;

    let events = e.tick(&c);

    assert_eq!(high_mib(&e, &t, &c), Some(4096));
    assert!(events.iter().any(|ev| matches!(
      ev,
      Event::Budget { why, .. } if why.contains("topped up")
    )));

    for s in 11..60 {
      let mut c = ctx(s, &t, mem_usage(4096, 4096 << 20));

      c.memory_spare = 100 << 20;
      e.tick(&c);
    }

    let c = ctx(60, &t, mem_usage(4096, 4096 << 20));

    assert_eq!(level(&e, &t), [0, 1, 0]);
    assert_eq!(high_mib(&e, &t, &c), Some(4096));
  }

  /// A hog growing 2 GiB/s with 6 GiB to spare, the kernel holding it at
  /// whatever limit rgd last set: it ends within 128 MiB of the reserve
  /// line, never crosses it, and that takes a handful of limit changes.
  #[test]
  fn hog_fills_ram_up_to_the_reserve() {
    let mut e = engine();
    let t = target("hog");
    let (start, spare_at_start) = (1024u64, 6 * 1024u64);
    let (mut mib, mut high, mut changes) = (start, None::<u64>, 0);

    for s in 0..40 {
      let next = (mib + 2048).min(high.unwrap_or(u64::MAX));
      let growing = next > mib;

      mib = next;

      let spare = (start + spare_at_start).saturating_sub(mib);
      let limit = high.map_or(INFINITY, |h| h << 20);
      let mut c = ctx(s, &t, mem_usage(mib, limit));

      c.memory_spare = spare << 20;

      if growing {
        c.session_hot = [false, true, false];
        c.urgent = [false, true, false];
        c.drain_only = spare > 0;
        c.culprits[1] = vec![t.clone()];
      }

      e.tick(&c);

      let want = high_mib(&e, &t, &c);

      if want != high {
        changes += 1;
        high = want;
      }

      assert!(mib <= start + spare_at_start, "reserve crossed at {s} s");
    }

    assert_eq!(level(&e, &t), [0, 1, 0]);
    assert!(mib >= start + spare_at_start - 128, "stopped at {mib} MiB");
    assert!(changes <= 8, "{changes} limit changes");
  }

  /// Budgets never add up to more than the spare: the second unit gets a
  /// share of what the first left. The focused app goes first and takes
  /// all of it.
  #[test]
  fn budgets_add_up_to_no_more_than_the_spare() {
    let a = target("a");
    let b = target("b");
    let run = |focused: Option<&Target>| {
      let mut e = engine();
      let mut c = draining(0, &a, 1024, 4 * GIB);

      c.usage.insert(b.path.clone(), mem_usage(1024, INFINITY));
      c.culprits[1].push(b.clone());

      if let Some(f) = focused {
        c.focused.insert(f.path.clone());
      }

      e.tick(&c);

      (high_mib(&e, &a, &c), high_mib(&e, &b, &c))
    };

    assert_eq!(run(None), (Some(3072), Some(2048)));
    assert_eq!(run(Some(&b)), (Some(1024), Some(5120)));
  }

  /// When others use the spare a budget counts on, the budget is cut to
  /// what is left.
  #[test]
  fn budget_cut_when_the_spare_shrinks() {
    let mut e = engine();
    let t = target("hog");

    e.tick(&draining(0, &t, 1024, 4 * GIB));

    let c = draining(1, &t, 1024, 512 << 20);
    let events = e.tick(&c);

    assert_eq!(high_mib(&e, &t, &c), Some(1536));
    assert!(events.iter().any(|ev| matches!(
      ev,
      Event::Budget { why, .. } if why.contains("cut")
    )));
  }

  /// Once memory is really short, the squeeze starts from what the unit
  /// holds, not from the budget it hasn't used, and its entry time counts
  /// from when memory turned short.
  #[test]
  fn squeeze_starts_from_what_the_unit_holds() {
    let mut e = engine();
    let t = target("hog");

    for s in 0..20 {
      e.tick(&draining(s, &t, 1024, 4 * GIB));
    }

    assert_eq!(level(&e, &t), [0, 1, 0]);

    let short = |s: u64| {
      let mut c = draining(s, &t, 2000, 0);

      c.drain_only = false;

      c
    };

    for s in 20..22 {
      e.tick(&short(s));
    }

    assert_eq!(level(&e, &t), [0, 1, 0]);

    for s in 22..24 {
      e.tick(&short(s));
    }

    assert_eq!(level(&e, &t), [0, 2, 0]);
    assert_eq!(high_mib(&e, &t, &short(24)), Some(1600));
  }

  /// A unit caught while it is still starting isn't pinned at its
  /// startup size: no limit goes under the minimum.
  #[test]
  fn small_unit_keeps_the_minimum() {
    let mut e =
      Engine::new(EngineConfig::from_config(&Config::default(), 16 * GIB));
    let t = target("starting");
    let mut c = ctx(0, &t, mem_usage(150, INFINITY));

    c.session_hot = [false, true, false];
    c.urgent = [false, true, false];
    c.culprits[1] = vec![t.clone()];
    e.tick(&c);

    assert_eq!(level(&e, &t), [0, 1, 0]);
    assert_eq!(high_mib(&e, &t, &c), Some(819));
  }

  /// rgd's own swap cap doesn't hold the squeeze back: the clamp counts
  /// swap room up to the unit's limit from before L1, and the cap grows
  /// by what the squeeze pushes out.
  #[test]
  fn swap_cap_moves_with_the_squeeze() {
    let mut e = engine();
    let t = target("hog");
    let u = TargetUsage {
      memory: 1000 << 20,
      memory_high: INFINITY,
      anon_shmem: 900 << 20,
      swap: 100 << 20,
      swap_max: INFINITY,
      swap_room: INFINITY,
      ..TargetUsage::default()
    };
    let capped = TargetUsage {
      swap_room: 64 << 20,
      ..u.clone()
    };
    let hot = |s: u64, u: TargetUsage| {
      let mut c = ctx(s, &t, u);

      c.session_hot = [false, true, false];
      c.culprits[1] = vec![t.clone()];
      c.swap_free = 4 << 30;
      c
    };

    e.tick(&hot(0, u.clone()));

    for s in 1..25 {
      e.tick(&hot(s, capped.clone()));
    }

    let c = hot(25, capped.clone());
    let tr = e.get(&t.path).unwrap();
    let d = e.desired(tr, &c);

    assert_eq!(tr.level[1], 3);
    assert_eq!(d.memory_high, Some(600 << 20));
    assert_eq!(d.memory_swap_max, Some(576 << 20));
  }

  /// A focused app stalling on its own I/O is not escalated for it:
  /// another app that qualifies still is, and a session victim still
  /// puts the focused app on the ladder.
  #[test]
  fn focused_app_not_blamed_for_its_own_stall() {
    let own = target("editor");
    let other = target("indexer");
    let tick = |e: &mut Engine, s: u64, session: bool| {
      let mut c = ctx(s, &own, TargetUsage::default());

      c.usage.insert(other.path.clone(), TargetUsage::default());
      c.session_hot = [false, false, session];
      c.focused_hot = [false, false, !session];
      c.culprits[2] = vec![own.clone(), other.clone()];
      c.focused.insert(own.path.clone());
      c.focus.insert(own.path.clone());
      e.tick(&c);
    };
    let mut e = engine();

    for s in 0..5 {
      tick(&mut e, s, false);
    }

    assert!(e.get(&own.path).is_none());
    assert_eq!(level(&e, &other)[2], 1);

    for s in 5..10 {
      tick(&mut e, s, true);
    }

    assert_eq!(level(&e, &own)[2], 1);
  }
}
