// SPDX-License-Identifier: GPL-3.0-or-later
//! The oomd guard: never manufacture the pressure that makes systemd-oomd
//! kill.
//!
//! oomd kills in a cgroup with `ManagedOOMMemoryPressure=kill` once its
//! memory `full` stall stays over the limit for the duration. While rgd
//! squeezes units under such a cgroup, the guard watches that cgroup's
//! `full` stall over half the duration. At half the limit it steps every
//! squeezed unit under it down one memory level, and nothing tightens
//! again until the stall falls below a quarter of the limit.

use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};

use crate::enforce::systemd::{Systemd, unit_interface};
use crate::psi::Pressure;

/// oomd's default limit when a unit sets none.
pub const DEFAULT_LIMIT: f64 = 0.60;

/// oomd's default duration, s.
pub const DEFAULT_DURATION_S: u64 = 30;

/// One second, ns.
const SEC: u64 = 1_000_000_000;

/// A duration from `oomd.conf`: `30`, `30s`, `1min`, `500ms`, `1min 30s`.
pub fn parse_duration_s(s: &str) -> Option<u64> {
  let mut total_ms = 0u64;
  let mut any = false;

  for part in s.split_whitespace() {
    let split = part
      .find(|c: char| !c.is_ascii_digit())
      .unwrap_or(part.len());
    let (num, unit) = part.split_at(split);
    let n: u64 = num.parse().ok()?;
    let ms = match unit {
      "" | "s" | "sec" | "second" | "seconds" => n * 1000,
      "ms" | "msec" => n,
      "m" | "min" | "minute" | "minutes" => n * 60_000,
      "h" | "hr" | "hour" | "hours" => n * 3_600_000,
      _ => return None,
    };

    total_ms += ms;
    any = true;
  }

  any.then_some(total_ms / 1000)
}

/// `DefaultMemoryPressureDurationSec=` from one `oomd.conf` file's text.
pub fn parse_conf(text: &str) -> Option<u64> {
  let mut in_section = false;
  let mut found = None;

  for line in text.lines().map(str::trim) {
    if line.starts_with('[') {
      in_section = line == "[OOM]";

      continue;
    }

    let Some((k, v)) = line.split_once('=') else {
      continue;
    };

    if in_section && k.trim() == "DefaultMemoryPressureDurationSec" {
      found = parse_duration_s(v.trim()).or(found);
    }
  }

  found
}

/// The duration oomd uses, s: `oomd.conf` and its drop-ins, later files
/// winning, or oomd's default.
pub fn configured_duration_s() -> u64 {
  let mut files = vec![PathBuf::from("/etc/systemd/oomd.conf")];

  for dir in [
    "/usr/lib/systemd/oomd.conf.d",
    "/run/systemd/oomd.conf.d",
    "/etc/systemd/oomd.conf.d",
  ] {
    let Ok(rd) = fs::read_dir(dir) else {
      continue;
    };
    let mut v: Vec<PathBuf> = rd
      .flatten()
      .map(|e| e.path())
      .filter(|p| p.extension().is_some_and(|x| x == "conf"))
      .collect();

    v.sort();
    files.extend(v);
  }

  files
    .iter()
    .rev()
    .filter_map(|p| fs::read_to_string(p).ok())
    .find_map(|t| parse_conf(&t))
    .unwrap_or(DEFAULT_DURATION_S)
}

/// `ManagedOOMMemoryPressureLimit` as a share: systemd normalizes it to
/// `u32::MAX` = 100%, and 0 means oomd's default.
pub fn decode_limit(raw: u32) -> f64 {
  if raw == 0 {
    DEFAULT_LIMIT
  } else {
    f64::from(raw) / f64::from(u32::MAX)
  }
}

/// A cgroup oomd watches for memory pressure.
#[derive(Debug, Clone, PartialEq)]
pub struct Watched {
  /// Its unit.
  pub unit: String,

  /// Its cgroup.
  pub path: PathBuf,

  /// The `full` stall share oomd kills at.
  pub limit: f64,
}

/// The guard's verdict for one watched cgroup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Verdict {
  /// Nothing to do.
  #[default]
  Free,

  /// Step squeezed units under it down one level now.
  Relax,

  /// Don't tighten units under it.
  Hold,
}

/// State per watched cgroup.
#[derive(Debug, Clone)]
struct Track {
  /// The cgroup.
  watched: Watched,

  /// (time ns, `full` total µs), oldest first.
  samples: VecDeque<(u64, u64)>,

  /// Relaxed and not yet below a quarter of the limit.
  holding: bool,

  /// When it last relaxed.
  relaxed_at: Option<u64>,

  /// Latest share over the window.
  share: f64,
}

/// The guard.
#[derive(Debug, Clone)]
pub struct Guard {
  /// Per watched cgroup.
  tracks: Vec<Track>,

  /// Window: half oomd's duration, ns.
  window_ns: u64,
}

impl Guard {
  /// A guard over `watched` with oomd's duration `duration_s`.
  pub fn new(watched: Vec<Watched>, duration_s: u64) -> Self {
    Guard {
      tracks: watched
        .into_iter()
        .map(|w| Track {
          watched: w,
          samples: VecDeque::new(),
          holding: false,
          relaxed_at: None,
          share: 0.0,
        })
        .collect(),
      window_ns: (duration_s * SEC / 2).max(SEC),
    }
  }

  /// True when no cgroup is watched: no guard.
  pub fn is_empty(&self) -> bool {
    self.tracks.is_empty()
  }

  /// The watched cgroups.
  pub fn watched(&self) -> impl Iterator<Item = &Watched> {
    self.tracks.iter().map(|t| &t.watched)
  }

  /// Forget all samples (no unit on the memory ladder).
  pub fn clear(&mut self) {
    for t in &mut self.tracks {
      t.samples.clear();
      t.holding = false;
      t.relaxed_at = None;
      t.share = 0.0;
    }
  }

  /// Record `full_us` for the cgroup at `path` at `now`, and return its
  /// verdict and current share.
  pub fn update(&mut self, path: &Path, now: u64, full_us: u64) -> Verdict {
    let window = self.window_ns;
    let Some(t) = self.tracks.iter_mut().find(|t| t.watched.path == path)
    else {
      return Verdict::Free;
    };

    t.samples.push_back((now, full_us));

    while t
      .samples
      .front()
      .is_some_and(|(at, _)| now.saturating_sub(*at) > window)
    {
      t.samples.pop_front();
    }

    let (t0, f0) = t.samples.front().copied().unwrap_or((now, full_us));
    let span_us = now.saturating_sub(t0) / 1000;

    if span_us == 0 {
      return Verdict::Free;
    }

    t.share = full_us.saturating_sub(f0) as f64 / span_us as f64;

    let limit = t.watched.limit;

    if t.share >= limit / 2.0 {
      let due = t.relaxed_at.is_none_or(|r| now - r >= window);

      t.holding = true;

      if due {
        t.relaxed_at = Some(now);

        return Verdict::Relax;
      }

      return Verdict::Hold;
    }

    if t.holding && t.share < limit / 4.0 {
      t.holding = false;
      t.relaxed_at = None;
    }

    if t.holding {
      Verdict::Hold
    } else {
      Verdict::Free
    }
  }

  /// The latest share for the cgroup at `path`.
  pub fn share(&self, path: &Path) -> Option<f64> {
    self
      .tracks
      .iter()
      .find(|t| t.watched.path == path)
      .map(|t| t.share)
  }
}

/// The `full` total of `path/memory.pressure`, µs.
pub fn read_full_us(path: &Path) -> Option<u64> {
  let text = fs::read_to_string(path.join("memory.pressure")).ok()?;

  Pressure::parse(&text).ok()?.full.map(|l| l.total_us)
}

/// The unit name of each cgroup from the root down to `path`: `-.slice`
/// for the root, then each directory name.
fn chain(root: &Path, path: &Path) -> Vec<(String, PathBuf)> {
  let mut out = vec![("-.slice".to_owned(), root.to_owned())];
  let mut cur = root.to_owned();

  if let Ok(rel) = path.strip_prefix(root) {
    for c in rel.components() {
      cur.push(c);
      out.push((c.as_os_str().to_string_lossy().into_owned(), cur.clone()));
    }
  }

  out
}

/// Read `unit`'s oomd memory setting from `sd`: its limit when it is
/// `ManagedOOMMemoryPressure=kill`.
async fn watched_limit(sd: &Systemd, unit: &str) -> Option<f64> {
  let iface = unit_interface(unit);
  let mode = sd
    .get_string(unit, iface, "ManagedOOMMemoryPressure")
    .await
    .ok()?;

  if mode != "kill" {
    return None;
  }

  let raw = sd
    .get_raw(unit, iface, "ManagedOOMMemoryPressureLimit")
    .await
    .ok()
    .and_then(|v| u32::try_from(&*v).ok())
    .unwrap_or(0);

  Some(decode_limit(raw))
}

/// Find every cgroup oomd watches above the enforcement slices: the
/// system manager answers for `user@UID.service` and above, the user
/// manager for the slices themselves.
pub async fn discover(
  system: Option<&Systemd>,
  user: Option<&Systemd>,
  root: &Path,
  manager: &Path,
  slices: &[String],
) -> Vec<Watched> {
  let mut out = Vec::new();

  if let Some(sd) = system {
    for (unit, path) in chain(root, manager) {
      if let Some(limit) = watched_limit(sd, &unit).await {
        out.push(Watched { unit, path, limit });
      }
    }
  }

  if let Some(sd) = user {
    for s in slices {
      if let Some(limit) = watched_limit(sd, s).await {
        out.push(Watched {
          unit: s.clone(),
          path: manager.join(s),
          limit,
        });
      }
    }
  }

  out
}

/// Guard tests.
#[cfg(test)]
mod tests {
  use super::*;

  /// Durations in the forms oomd.conf uses.
  #[test]
  fn durations() {
    assert_eq!(parse_duration_s("30s"), Some(30));
    assert_eq!(parse_duration_s("20"), Some(20));
    assert_eq!(parse_duration_s("1min 30s"), Some(90));
    assert_eq!(parse_duration_s("soon"), None);
  }

  /// Only the `[OOM]` key counts, and the last one wins.
  #[test]
  fn conf() {
    let text = "[OOM]\nSwapUsedLimit=90%\n\
                DefaultMemoryPressureDurationSec=20s\n";

    assert_eq!(parse_conf(text), Some(20));
    assert_eq!(
      parse_conf("[Other]\nDefaultMemoryPressureDurationSec=5"),
      None
    );
  }

  /// The bus limit is a share of `u32::MAX`; 0 is the default.
  #[test]
  fn limits() {
    assert_eq!(decode_limit(0), DEFAULT_LIMIT);
    assert!((decode_limit(u32::MAX / 2) - 0.5).abs() < 1e-6);
  }

  /// The chain names every cgroup from the root down.
  #[test]
  fn unit_chain() {
    let c = chain(
      Path::new("/sys/fs/cgroup"),
      Path::new("/sys/fs/cgroup/user.slice/user-1000.slice"),
    );
    let names: Vec<&str> = c.iter().map(|(n, _)| n.as_str()).collect();

    assert_eq!(names, ["-.slice", "user.slice", "user-1000.slice"]);
  }

  /// Relax at half the limit, hold until under a quarter.
  #[test]
  fn relax_and_hold() {
    let p = PathBuf::from("/cg/user.slice");
    let mut g = Guard::new(
      vec![Watched {
        unit: "user.slice".into(),
        path: p.clone(),
        limit: 0.6,
      }],
      30,
    );
    let mut full = 0;
    let mut step = |s: u64, share: f64, g: &mut Guard| {
      full += (share * 1e6) as u64;
      g.update(&p, s * SEC, full)
    };

    assert_eq!(step(0, 0.0, &mut g), Verdict::Free);
    assert_eq!(step(1, 0.1, &mut g), Verdict::Free);

    let mut relaxed = false;

    for s in 2..20 {
      relaxed |= step(s, 0.5, &mut g) == Verdict::Relax;
    }

    assert!(relaxed);
    assert_eq!(step(20, 0.5, &mut g), Verdict::Hold);

    let mut v = Verdict::Hold;

    for s in 21..60 {
      v = step(s, 0.0, &mut g);
    }

    assert_eq!(v, Verdict::Free);
  }
}
