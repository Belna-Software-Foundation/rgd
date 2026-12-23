// SPDX-License-Identifier: GPL-3.0-or-later
//! Configuration: every key with its default, loaded from
//! `/etc/rgd/config.toml` with `~/.config/rgd/config.toml` layered over it.
//!
//! Loading is strict: an unknown key, a value of the wrong type or a value
//! out of range is an error, and rgd refuses to start. Percentages are
//! written as percent in the file (`cpu = 20.0`) and held as shares (0.20)
//! in code.

use std::path::PathBuf;

use serde::{Deserialize, Deserializer};
use thiserror::Error;

use crate::cgroup::xattr::Preference;
use crate::psi::Resource;

/// Why the configuration couldn't be loaded.
#[derive(Debug, Error)]
pub enum ConfigError {
  /// A file couldn't be read.
  #[error("reading {path}: {source}")]
  Read {
    /// The file.
    path: PathBuf,

    /// The underlying error.
    source: std::io::Error,
  },

  /// A file isn't valid TOML, or doesn't match the schema.
  #[error("{path}: {message}")]
  Parse {
    /// The file (or `<merged>` for the merged result).
    path: String,

    /// What's wrong.
    message: String,
  },

  /// A value is out of range.
  #[error("invalid configuration: {0}")]
  Invalid(String),
}

/// Deserialize a percentage (`20.0`) as a share (`0.20`).
fn pct<'de, D: Deserializer<'de>>(d: D) -> Result<f64, D::Error> {
  Ok(f64::deserialize(d)? / 100.0)
}

/// A value per PSI resource.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PerResource<T> {
  /// CPU.
  pub cpu: T,

  /// Memory.
  pub memory: T,

  /// I/O.
  pub io: T,
}

impl<T: Copy> PerResource<T> {
  /// The value for `r`.
  pub fn get(&self, r: Resource) -> T {
    match r {
      Resource::Cpu => self.cpu,
      Resource::Memory => self.memory,
      Resource::Io => self.io,
    }
  }
}

/// File form of a per-resource percentage.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PctPerResource {
  /// CPU, %.
  #[serde(deserialize_with = "pct")]
  cpu: f64,

  /// Memory, %.
  #[serde(deserialize_with = "pct")]
  memory: f64,

  /// I/O, %.
  #[serde(deserialize_with = "pct")]
  io: f64,
}

impl<'de> Deserialize<'de> for PerResource<f64> {
  /// Read `cpu`, `memory`, `io` as percentages.
  fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    let p = PctPerResource::deserialize(d)?;

    Ok(PerResource {
      cpu: p.cpu,
      memory: p.memory,
      io: p.io,
    })
  }
}

/// `sample.*`: how often things are read.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SampleConfig {
  /// Fast loop interval, ms.
  pub interval_ms: u64,

  /// Fast loop interval while the user is idle, ms.
  pub idle_interval_ms: u64,

  /// Usage tick interval while anything is hot or tracked, ms.
  pub usage_tick_ms: u64,

  /// Usage tick interval otherwise, ms. The walk always runs, so the
  /// culprit is already known when something turns hot.
  pub calm_usage_tick_ms: u64,

  /// Window the hot test looks back over, ms.
  pub window_ms: u64,
}

impl Default for SampleConfig {
  /// 500 ms (2 s idle), usage every 1 s (2 s while calm), 1 s window.
  fn default() -> Self {
    SampleConfig {
      interval_ms: 500,
      idle_interval_ms: 2000,
      usage_tick_ms: 1000,
      calm_usage_tick_ms: 2000,
      window_ms: 1000,
    }
  }
}

/// `hot.focused.*`: the focused app's own stall thresholds.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct FocusedHot {
  /// CPU `some`, share (written as %).
  #[serde(deserialize_with = "pct")]
  pub cpu: f64,

  /// I/O `some`, share (written as %).
  #[serde(deserialize_with = "pct")]
  pub io: f64,
}

impl Default for FocusedHot {
  /// 30% CPU, 20% I/O.
  fn default() -> Self {
    FocusedHot {
      cpu: 0.30,
      io: 0.20,
    }
  }
}

/// `hot.*`: when a resource counts as hot.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct HotConfig {
  /// `session.slice` `some` share over the window. The compositor unit's
  /// threshold is half of this.
  pub session: PerResource<f64>,

  /// The focused app's thresholds.
  pub focused: FocusedHot,
}

impl Default for HotConfig {
  /// 20% CPU, 5% memory, 10% I/O for the session.
  fn default() -> Self {
    HotConfig {
      session: PerResource {
        cpu: 0.20,
        memory: 0.05,
        io: 0.10,
      },
      focused: FocusedHot::default(),
    }
  }
}

/// `culprit.*`: which consumers qualify as culprits.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CulpritConfig {
  /// Only the top this many by consumption can qualify.
  pub top_k: usize,

  /// CPU and I/O: the least share of the system-wide delta (written as %).
  #[serde(deserialize_with = "pct")]
  pub min_share: f64,

  /// The window consumption is compared over, s.
  pub window_s: u64,

  /// Memory: the least growth per window, MiB …
  pub memory_min_growth_mib: u64,

  /// … or this share of RAM (written as %), whichever is larger.
  #[serde(deserialize_with = "pct")]
  pub memory_min_growth_ram: f64,

  /// Memory: how long the resource stays hot with nobody qualifying by
  /// growth before the largest resident consumer is taken instead, s.
  pub memory_fallback_after_s: u64,

  /// I/O: the least throughput that qualifies, MiB/s. A large share of
  /// next to nothing is not contention.
  pub io_min_mib_s: u64,
}

impl Default for CulpritConfig {
  /// Top 2, 25%, 2 s, max(64 MiB, 0.5% of RAM), fallback after 3 s,
  /// I/O from 1 MiB/s.
  fn default() -> Self {
    CulpritConfig {
      top_k: 2,
      min_share: 0.25,
      window_s: 2,
      memory_min_growth_mib: 64,
      memory_min_growth_ram: 0.005,
      memory_fallback_after_s: 3,
      io_min_mib_s: 1,
    }
  }
}

impl CulpritConfig {
  /// The least memory growth per window that qualifies, given `ram` bytes
  /// of RAM.
  pub fn memory_min_growth(&self, ram: u64) -> u64 {
    let by_ram = (ram as f64 * self.memory_min_growth_ram) as u64;

    (self.memory_min_growth_mib << 20).max(by_ram)
  }
}

/// `ladder.cpu.*`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CpuLadder {
  /// Time hot and qualifying before entering L1–L6, s.
  pub entry_s: [u64; 6],

  /// Apply the absolute CPU rungs (L3 and up). The bench gate retired
  /// them on the main target, so by default they stay dry-run even while
  /// rgd acts.
  pub enforce_quota: bool,
}

impl Default for CpuLadder {
  /// 1, 3, 2, 10, 120, 300 s; quota rungs dry-run.
  fn default() -> Self {
    CpuLadder {
      entry_s: [1, 3, 2, 10, 120, 300],
      enforce_quota: false,
    }
  }
}

/// `ladder.memory.*`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct MemoryLadder {
  /// Time hot and qualifying before entering L1–L4, s.
  pub entry_s: [u64; 4],
}

impl Default for MemoryLadder {
  /// 1, 5, 15, 60 s.
  fn default() -> Self {
    MemoryLadder {
      entry_s: [1, 5, 15, 60],
    }
  }
}

/// `ladder.io.*`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct IoLadder {
  /// Time hot and qualifying before entering L1–L3, s.
  pub entry_s: [u64; 3],
}

impl Default for IoLadder {
  /// 1, 2, 10 s.
  fn default() -> Self {
    IoLadder {
      entry_s: [1, 2, 10],
    }
  }
}

/// `ladder.*`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LadderConfig {
  /// CPU.
  pub cpu: CpuLadder,

  /// Memory.
  pub memory: MemoryLadder,

  /// I/O.
  pub io: IoLadder,

  /// Window the basis is measured over before an absolute rung, s.
  pub basis_window_s: u64,
}

impl Default for LadderConfig {
  /// The default ladders, with a 3 s basis window.
  fn default() -> Self {
    LadderConfig {
      cpu: CpuLadder::default(),
      memory: MemoryLadder::default(),
      io: IoLadder::default(),
      basis_window_s: 3,
    }
  }
}

/// `memory.*`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct MemoryConfig {
  /// Clamp slack: at least this many MiB …
  pub slack_mib: u64,

  /// … or this share of the unit (written as %), whichever is larger.
  #[serde(deserialize_with = "pct")]
  pub slack_share: f64,

  /// The share of the spare memory nobody has claimed (`MemAvailable`
  /// above the headroom reserve) that a unit gets as its budget at L1,
  /// and again whenever the budget is used up (written as %). 0 stops a
  /// unit where it is. The focused app always gets all of it.
  #[serde(deserialize_with = "pct")]
  pub grant_share: f64,

  /// rgd never sets `MemoryHigh` below this share of RAM (written as %).
  #[serde(deserialize_with = "pct")]
  pub min_limit: f64,

  /// Turn the oomd guard off and let oomd take a squeezed unit.
  pub oomd_handoff: bool,

  /// Treat the session's I/O stall as memory pressure while the session is
  /// swapping pages back in (provisional; see the decisions log).
  pub swap_routing: bool,

  /// Session major faults per second that count as "swapping in".
  pub swap_routing_majfault_per_s: u64,
}

impl Default for MemoryConfig {
  /// max(64 MiB, 5%), budgets of half the spare, no limit under 5% of
  /// RAM, guard on, swap routing on at 50 faults/s.
  fn default() -> Self {
    MemoryConfig {
      slack_mib: 64,
      slack_share: 0.05,
      grant_share: 0.5,
      min_limit: 0.05,
      oomd_handoff: false,
      swap_routing: true,
      swap_routing_majfault_per_s: 50,
    }
  }
}

impl MemoryConfig {
  /// Clamp slack for a unit of `size` bytes.
  pub fn slack(&self, size: u64) -> u64 {
    (self.slack_mib << 20).max((size as f64 * self.slack_share) as u64)
  }
}

/// `quiet.*`: hysteresis timings.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct QuietConfig {
  /// The quiet period `q`, s.
  pub q_s: u64,

  /// The most `q` doubles to, s.
  pub q_max_s: u64,

  /// Re-escalating within this long of a step-down doubles `q`, s.
  pub reescalate_window_s: u64,

  /// After this long calm, `q` and the stable level reset, s.
  pub forget_after_s: u64,

  /// After this long at Observe, a unit is no longer tracked, s.
  pub untrack_after_s: u64,
}

impl Default for QuietConfig {
  /// 5 / 300 / 120 / 600 / 120 s.
  fn default() -> Self {
    QuietConfig {
      q_s: 5,
      q_max_s: 300,
      reescalate_window_s: 120,
      forget_after_s: 600,
      untrack_after_s: 120,
    }
  }
}

/// `idle.*`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct IdleConfig {
  /// Thresholds are multiplied by this while the user is idle.
  pub threshold_multiplier: f64,
}

impl Default for IdleConfig {
  /// ×2.
  fn default() -> Self {
    IdleConfig {
      threshold_multiplier: 2.0,
    }
  }
}

/// `focus.*`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct FocusConfig {
  /// Protection lasts this long after losing focus, s.
  pub grace_s: u64,
}

impl Default for FocusConfig {
  /// 5 s.
  fn default() -> Self {
    FocusConfig { grace_s: 5 }
  }
}

/// `headroom.*`: memory counts as hot before RAM runs out, not only once
/// the session stalls.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct HeadroomConfig {
  /// Use headroom at all.
  pub enabled: bool,

  /// Tight below this share of RAM available (written as %).
  #[serde(deserialize_with = "pct")]
  pub reserve: f64,

  /// Tight when `MemAvailable` would run out within this, s.
  pub horizon_s: u64,

  /// Only a drain at least this fast counts for the horizon, MiB/s.
  pub min_drain_mib_s: u64,
}

impl Default for HeadroomConfig {
  /// On; 10% of RAM, 5 s at ≥ 256 MiB/s.
  fn default() -> Self {
    HeadroomConfig {
      enabled: true,
      reserve: 0.10,
      horizon_s: 5,
      min_drain_mib_s: 256,
    }
  }
}

/// `resume.*`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ResumeConfig {
  /// Pressure samples are discarded for this long after resume, s.
  pub blackout_s: u64,
}

impl Default for ResumeConfig {
  /// 10 s.
  fn default() -> Self {
    ResumeConfig { blackout_s: 10 }
  }
}

/// `bus.*`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct BusConfig {
  /// Bound on every bus call, ms.
  pub timeout_ms: u64,
}

impl Default for BusConfig {
  /// 750 ms.
  fn default() -> Self {
    BusConfig { timeout_ms: 750 }
  }
}

/// `baseline.*`: the static protection applied first.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct BaselineConfig {
  /// `session.slice` `CPUWeight`.
  pub session_cpu_weight: u64,

  /// `session.slice` `IOWeight`.
  pub session_io_weight: u64,

  /// `session.slice` `MemoryLow`, share of RAM (written as %).
  #[serde(deserialize_with = "pct")]
  pub session_memory_low: f64,

  /// `background.slice` `CPUWeight`.
  pub background_cpu_weight: u64,

  /// `background.slice` `IOWeight`.
  pub background_io_weight: u64,
}

impl Default for BaselineConfig {
  /// 1000 / 1000 / 15% for the session, 20 / 20 for background.
  fn default() -> Self {
    BaselineConfig {
      session_cpu_weight: 1000,
      session_io_weight: 1000,
      session_memory_low: 0.15,
      background_cpu_weight: 20,
      background_io_weight: 20,
    }
  }
}

/// `enforce.*`: where rgd may act.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct EnforceConfig {
  /// Slices of the user's manager whose leaves are candidates.
  pub slices: Vec<String>,
}

impl Default for EnforceConfig {
  /// `app.slice` and `background.slice`.
  fn default() -> Self {
    EnforceConfig {
      slices: vec!["app.slice".to_owned(), "background.slice".to_owned()],
    }
  }
}

/// `cpu.*`.
#[derive(Debug, Clone, PartialEq, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CpuConfig {
  /// Run the CPU ladder even with a sched_ext scheduler loaded.
  pub trust_sched_ext: bool,
}

/// `protect.*`.
#[derive(Debug, Clone, PartialEq, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ProtectConfig {
  /// Extra units (unit name globs) to protect.
  pub extra_units: Vec<String>,
}

/// One `[[rules]]` entry: a standing preference for matching units.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
  /// Unit name glob (`*` and `?`).
  pub unit: Option<String>,

  /// Application ID, exactly.
  pub app_id: Option<String>,

  /// `intentional` or `omit`.
  pub preference: String,
}

/// The whole configuration.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
  /// `sample.*`.
  pub sample: SampleConfig,

  /// `hot.*`.
  pub hot: HotConfig,

  /// `culprit.*`.
  pub culprit: CulpritConfig,

  /// `ladder.*`.
  pub ladder: LadderConfig,

  /// `memory.*`.
  pub memory: MemoryConfig,

  /// `quiet.*`.
  pub quiet: QuietConfig,

  /// `idle.*`.
  pub idle: IdleConfig,

  /// `focus.*`.
  pub focus: FocusConfig,

  /// `headroom.*`.
  pub headroom: HeadroomConfig,

  /// `resume.*`.
  pub resume: ResumeConfig,

  /// `bus.*`.
  pub bus: BusConfig,

  /// `baseline.*`.
  pub baseline: BaselineConfig,

  /// `enforce.*`.
  pub enforce: EnforceConfig,

  /// `cpu.*`.
  pub cpu: CpuConfig,

  /// `protect.*`.
  pub protect: ProtectConfig,

  /// `enable_freeze`: allow the freeze rungs.
  pub enable_freeze: bool,

  /// `enable_kill`: allow the kill rung (the target must also carry
  /// `user.rgd.allow_kill=1`).
  pub enable_kill: bool,

  /// `[[rules]]`.
  pub rules: Vec<Rule>,
}

impl Default for Config {
  /// Every default. Changing one needs bench numbers.
  fn default() -> Self {
    Config {
      sample: SampleConfig::default(),
      hot: HotConfig::default(),
      culprit: CulpritConfig::default(),
      ladder: LadderConfig::default(),
      memory: MemoryConfig::default(),
      quiet: QuietConfig::default(),
      idle: IdleConfig::default(),
      focus: FocusConfig::default(),
      headroom: HeadroomConfig::default(),
      resume: ResumeConfig::default(),
      bus: BusConfig::default(),
      baseline: BaselineConfig::default(),
      enforce: EnforceConfig::default(),
      cpu: CpuConfig::default(),
      protect: ProtectConfig::default(),
      enable_freeze: false,
      enable_kill: false,
      rules: Vec::new(),
    }
  }
}

/// Match `text` against glob `pat` (`*` any run, `?` one character).
pub fn glob(pat: &str, text: &str) -> bool {
  let (p, t): (Vec<char>, Vec<char>) =
    (pat.chars().collect(), text.chars().collect());
  let (mut pi, mut ti) = (0, 0);
  let mut star: Option<(usize, usize)> = None;

  while ti < t.len() {
    if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
      pi += 1;
      ti += 1;
    } else if pi < p.len() && p[pi] == '*' {
      star = Some((pi, ti));
      pi += 1;
    } else if let Some((sp, st)) = star {
      pi = sp + 1;
      ti = st + 1;
      star = Some((sp, st + 1));
    } else {
      return false;
    }
  }

  while pi < p.len() && p[pi] == '*' {
    pi += 1;
  }

  pi == p.len()
}

/// Merge TOML table `over` into `base`, recursing into tables.
fn merge(base: &mut toml::Table, over: toml::Table) {
  for (k, v) in over {
    match (base.get_mut(&k), v) {
      (Some(toml::Value::Table(b)), toml::Value::Table(o)) => merge(b, o),
      (_, v) => {
        base.insert(k, v);
      }
    }
  }
}

impl Config {
  /// The system file, `/etc/rgd/config.toml`.
  pub fn system_path() -> PathBuf {
    PathBuf::from("/etc/rgd/config.toml")
  }

  /// The user file, `$XDG_CONFIG_HOME/rgd/config.toml` (or
  /// `~/.config/rgd/config.toml`).
  pub fn user_path() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
      .map(PathBuf::from)
      .or_else(|| {
        std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config"))
      })?;

    Some(base.join("rgd").join("config.toml"))
  }

  /// Load the system file with the user file over it. Missing files are
  /// fine; anything invalid is an error.
  pub fn load_default() -> Result<Config, ConfigError> {
    let mut paths = vec![Self::system_path()];

    paths.extend(Self::user_path());

    Self::load(&paths)
  }

  /// Load `paths` in order, each layered over the ones before.
  pub fn load(paths: &[PathBuf]) -> Result<Config, ConfigError> {
    let mut merged = toml::Table::new();

    for path in paths {
      let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
        Err(source) => {
          return Err(ConfigError::Read {
            path: path.clone(),
            source,
          });
        }
      };
      let table: toml::Table =
        toml::from_str(&text).map_err(|e| ConfigError::Parse {
          path: path.display().to_string(),
          message: e.to_string(),
        })?;

      // Check each file on its own, so errors name the right file.
      Self::from_table(table.clone(), &path.display().to_string())?;
      merge(&mut merged, table);
    }

    Self::from_table(merged, "<merged>")
  }

  /// Parse one TOML document.
  pub fn from_toml_str(text: &str) -> Result<Config, ConfigError> {
    let table: toml::Table =
      toml::from_str(text).map_err(|e| ConfigError::Parse {
        path: "<string>".into(),
        message: e.to_string(),
      })?;

    Self::from_table(table, "<string>")
  }

  /// Deserialize and validate a table.
  fn from_table(
    table: toml::Table,
    origin: &str,
  ) -> Result<Config, ConfigError> {
    let cfg: Config =
      toml::Value::Table(table)
        .try_into()
        .map_err(|e: toml::de::Error| ConfigError::Parse {
          path: origin.to_owned(),
          message: e.to_string(),
        })?;

    cfg.validate()?;

    Ok(cfg)
  }

  /// Check every value's range.
  pub fn validate(&self) -> Result<(), ConfigError> {
    let bad = |m: String| Err(ConfigError::Invalid(m));
    let share = |name: &str, v: f64| {
      if v > 0.0 && v <= 1.0 {
        Ok(())
      } else {
        bad(format!("{name} must be in (0, 100]%, got {}%", v * 100.0))
      }
    };

    for r in Resource::ALL {
      share(
        &format!("hot.session.{}", r.as_str()),
        self.hot.session.get(r),
      )?;
    }

    share("hot.focused.cpu", self.hot.focused.cpu)?;
    share("hot.focused.io", self.hot.focused.io)?;
    share("culprit.min_share", self.culprit.min_share)?;
    share(
      "culprit.memory_min_growth_ram",
      self.culprit.memory_min_growth_ram,
    )?;
    share("memory.slack_share", self.memory.slack_share)?;

    for (name, v) in [
      ("memory.grant_share", self.memory.grant_share),
      ("memory.min_limit", self.memory.min_limit),
    ] {
      if !(0.0..=1.0).contains(&v) {
        return bad(format!("{name} must be in [0, 100]%, got {}%", v * 100.0));
      }
    }

    share(
      "baseline.session_memory_low",
      self.baseline.session_memory_low,
    )?;
    share("headroom.reserve", self.headroom.reserve)?;

    if self.headroom.horizon_s == 0 {
      return bad("headroom.horizon_s must be > 0".into());
    }

    let s = &self.sample;

    if s.interval_ms == 0
      || s.idle_interval_ms == 0
      || s.usage_tick_ms == 0
      || s.calm_usage_tick_ms == 0
    {
      return bad("sample intervals must be > 0".into());
    }

    if s.window_ms < s.interval_ms {
      return bad("sample.window_ms must be ≥ sample.interval_ms".into());
    }

    if self.culprit.top_k == 0 || self.culprit.window_s == 0 {
      return bad("culprit.top_k and culprit.window_s must be > 0".into());
    }

    if self.ladder.basis_window_s == 0 {
      return bad("ladder.basis_window_s must be > 0".into());
    }

    let q = &self.quiet;

    if q.q_s == 0 || q.q_max_s < q.q_s {
      return bad("quiet.q_s must be > 0 and ≤ quiet.q_max_s".into());
    }

    if self.idle.threshold_multiplier < 1.0 {
      return bad("idle.threshold_multiplier must be ≥ 1".into());
    }

    if self.bus.timeout_ms == 0 {
      return bad("bus.timeout_ms must be > 0".into());
    }

    for w in [
      self.baseline.session_cpu_weight,
      self.baseline.session_io_weight,
      self.baseline.background_cpu_weight,
      self.baseline.background_io_weight,
    ] {
      if !(1..=10000).contains(&w) {
        return bad(format!("baseline weights must be 1–10000, got {w}"));
      }
    }

    if self.enforce.slices.is_empty() {
      return bad("enforce.slices must not be empty".into());
    }

    for sl in &self.enforce.slices {
      if !sl.ends_with(".slice") || sl == "session.slice" || sl.contains('/') {
        return bad(format!(
          "enforce.slices: {sl:?} must be a slice of the user manager other \
           than session.slice"
        ));
      }
    }

    for (i, r) in self.rules.iter().enumerate() {
      if r.unit.is_none() && r.app_id.is_none() {
        return bad(format!("rules[{i}] needs `unit` or `app_id`"));
      }

      if Preference::parse(&r.preference).is_none() {
        return bad(format!(
          "rules[{i}].preference must be \"intentional\" or \"omit\""
        ));
      }
    }

    Ok(())
  }

  /// The preference the first matching rule gives a unit.
  pub fn preference_for(
    &self,
    unit: &str,
    app_id: Option<&str>,
  ) -> Option<Preference> {
    self
      .rules
      .iter()
      .find(|r| {
        r.unit.as_deref().is_some_and(|g| glob(g, unit))
          || (r.app_id.is_some() && r.app_id.as_deref() == app_id)
      })
      .and_then(|r| Preference::parse(&r.preference))
  }

  /// True when `unit` matches `protect.extra_units`.
  pub fn extra_protected(&self, unit: &str) -> bool {
    self.protect.extra_units.iter().any(|g| glob(g, unit))
  }
}

/// Configuration tests.
#[cfg(test)]
mod tests {
  use super::*;

  /// The memory growth floor is 64 MiB or 0.5% of RAM, whichever is
  /// larger.
  #[test]
  fn memory_min_growth() {
    let c = Config::default().culprit;

    assert_eq!(c.memory_min_growth(8 << 30), 64 << 20);
    assert_eq!(c.memory_min_growth(64 << 30), (64u64 << 30) / 200);
  }

  /// An empty file is the defaults; percentages become shares.
  #[test]
  fn empty_is_default_and_percent_is_share() {
    assert_eq!(Config::from_toml_str("").unwrap(), Config::default());

    let c = Config::from_toml_str(
      "[hot.session]\ncpu = 40.0\nmemory = 5.0\nio = 10.0\n",
    )
    .unwrap();

    assert!((c.hot.session.cpu - 0.40).abs() < 1e-12);
  }

  /// Unknown keys, wrong types and bad ranges are refused.
  #[test]
  fn strict() {
    assert!(Config::from_toml_str("nope = 1").is_err());
    assert!(Config::from_toml_str("[quiet]\nq_s = \"5\"").is_err());
    assert!(Config::from_toml_str("[quiet]\nq_s = 0").is_err());
    assert!(
      Config::from_toml_str("[enforce]\nslices = [\"session.slice\"]").is_err()
    );
    assert!(Config::from_toml_str("[[rules]]\npreference = \"omit\"").is_err());
    assert!(
      Config::from_toml_str("[[rules]]\nunit = \"x\"\npreference = \"meh\"")
        .is_err()
    );
  }

  /// Rules match by glob or app ID, first match wins.
  #[test]
  fn rules() {
    let c = Config::from_toml_str(
      "[[rules]]\nunit = \"app-steam*\"\npreference = \"intentional\"\n\
       [[rules]]\napp_id = \"org.kde.konsole\"\npreference = \"omit\"\n",
    )
    .unwrap();

    assert_eq!(
      c.preference_for("app-steam-123.scope", None),
      Some(Preference::Intentional)
    );
    assert_eq!(
      c.preference_for("x.scope", Some("org.kde.konsole")),
      Some(Preference::Omit)
    );
    assert_eq!(c.preference_for("x.scope", None), None);
  }

  /// Globs.
  #[test]
  fn globs() {
    assert!(glob("app-*.scope", "app-firefox-1.scope"));
    assert!(glob("a?c", "abc"));
    assert!(glob("*", ""));
    assert!(!glob("app-*", "snap.x"));
    assert!(glob("*fire*", "app-firefox"));
  }

  /// Later files override earlier ones key by key.
  #[test]
  fn layering() {
    let dir =
      std::env::temp_dir().join(format!("rgd-cfg-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let sys = dir.join("sys.toml");
    let user = dir.join("user.toml");

    std::fs::write(&sys, "enable_freeze = true\n[quiet]\nq_s = 7\n").unwrap();
    std::fs::write(&user, "[quiet]\nq_max_s = 400\n").unwrap();

    let c = Config::load(&[sys, user, dir.join("missing.toml")]).unwrap();

    assert!(c.enable_freeze);
    assert_eq!(c.quiet.q_s, 7);
    assert_eq!(c.quiet.q_max_s, 400);

    let _ = std::fs::remove_dir_all(&dir);
  }

  /// The shipped example parses and equals the defaults.
  #[test]
  fn example_is_default() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
      .join("../../contrib/config.example.toml");
    let text = std::fs::read_to_string(path).unwrap();

    assert_eq!(Config::from_toml_str(&text).unwrap(), Config::default());
  }
}
