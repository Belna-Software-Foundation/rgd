// SPDX-License-Identifier: GPL-3.0-or-later
//! Memory headroom: act before RAM runs out, not after.
//!
//! Memory PSI only rises once the kernel is already reclaiming, and by
//! then every allocation in the system (the compositor's included) pays
//! for reclaim, kswapd and zram compression take CPU, and swap traffic
//! floods the disk. `memory.low` on the session can't help with that. So
//! besides the session's stall, memory counts as hot when headroom is
//! *tight*: `MemAvailable` below a reserve, or falling fast enough to run
//! out within a horizon.
//!
//! `MemAvailable` is read from `/proc/meminfo` on a held fd with `pread`,
//! like the pressure files: one read per fast-loop tick.

use std::collections::VecDeque;
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;

use crate::cgroup::usage::parse_meminfo;

/// `/proc/meminfo` is about 1.5 KiB; leave room.
const BUF_LEN: usize = 8192;

/// One second, ns.
const SEC: u64 = 1_000_000_000;

/// `/proc/meminfo`, held open.
#[derive(Debug)]
pub struct MemInfo {
  /// The open file.
  file: File,
}

impl MemInfo {
  /// Open `/proc/meminfo`.
  pub fn open() -> io::Result<Self> {
    let m = MemInfo {
      file: File::open("/proc/meminfo")?,
    };

    m.available()?;

    Ok(m)
  }

  /// `MemAvailable`, bytes.
  pub fn available(&self) -> io::Result<u64> {
    let mut buf = [0u8; BUF_LEN];
    let n = self.file.read_at(&mut buf, 0)?;
    let text = std::str::from_utf8(&buf[..n])
      .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

    parse_meminfo(text, "MemAvailable:").ok_or_else(|| {
      io::Error::new(io::ErrorKind::InvalidData, "no MemAvailable")
    })
  }
}

/// Why headroom is tight.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Tight {
  /// Below the reserve.
  Reserve,

  /// Falling fast enough to run out within the horizon: seconds left.
  Draining(f64),
}

/// A change of headroom state.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Change {
  /// Headroom turned tight.
  Tight(Tight),

  /// Headroom is clear again, after being tight this long, ns.
  Clear {
    /// How long it was tight, ns.
    tight_for_ns: u64,
  },
}

/// The latest reading.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Reading {
  /// `MemAvailable`, bytes.
  pub available: u64,

  /// How fast it's falling, bytes/s (negative when rising).
  pub drain: f64,
}

/// Headroom settings, in bytes and ns.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Limits {
  /// Tight below this much available.
  pub reserve: u64,

  /// Tight when it would run out within this, ns.
  pub horizon_ns: u64,

  /// Only a drain at least this fast counts, bytes/s, so slow normal
  /// growth near the horizon doesn't trigger.
  pub min_drain: f64,

  /// Clear only after this long with at least 1.5× the reserve and no fast
  /// drain, ns.
  pub quiet_ns: u64,
}

/// The rate is measured over this window: short, so a hog filling RAM
/// at GiB/s shows at its real rate within a second rather than half of it.
const RATE_WINDOW_NS: u64 = SEC;

/// Tracks headroom and decides tight/clear.
#[derive(Debug, Clone, Default)]
pub struct Headroom {
  /// (time ns, available bytes), oldest first.
  samples: VecDeque<(u64, u64)>,

  /// Since when it's been tight, while it is.
  tight_since: Option<u64>,

  /// Since when it's looked clear, while tight.
  clear_since: Option<u64>,

  /// The latest reading.
  latest: Reading,

  /// The latest reading was itself tight (not just the latched state).
  pressing: bool,
}

impl Headroom {
  /// True while tight.
  pub fn is_tight(&self) -> bool {
    self.tight_since.is_some()
  }

  /// True when the latest reading is itself tight: below the reserve or
  /// draining fast. [`Headroom::is_tight`] stays latched through the quiet
  /// period after; this doesn't, so nothing is squeezed further once the
  /// drain has stopped.
  pub fn is_pressing(&self) -> bool {
    self.pressing
  }

  /// The latest reading.
  pub fn latest(&self) -> Reading {
    self.latest
  }

  /// Forget the samples (after resume); the state is kept.
  pub fn clear_samples(&mut self) {
    self.samples.clear();
  }

  /// Record `available` at `now` and return a state change, if any.
  pub fn update(
    &mut self,
    now: u64,
    available: u64,
    lim: &Limits,
  ) -> Option<Change> {
    self.samples.push_back((now, available));

    while self
      .samples
      .front()
      .is_some_and(|(t, _)| now.saturating_sub(*t) > RATE_WINDOW_NS)
    {
      self.samples.pop_front();
    }

    let (t0, a0) = *self.samples.front().expect("just pushed");
    let span = now.saturating_sub(t0);
    let drain = if span >= SEC / 2 {
      (a0 as f64 - available as f64) * SEC as f64 / span as f64
    } else {
      0.0
    };

    self.latest = Reading { available, drain };

    let fast = drain >= lim.min_drain;
    let left_s = available as f64 / drain.max(1.0);
    let horizon_s = lim.horizon_ns as f64 / SEC as f64;
    let why = if available < lim.reserve {
      Some(Tight::Reserve)
    } else if fast && left_s <= horizon_s {
      Some(Tight::Draining(left_s))
    } else {
      None
    };

    self.pressing = why.is_some();

    match (self.tight_since, why) {
      (None, Some(w)) => {
        self.tight_since = Some(now);
        self.clear_since = None;

        Some(Change::Tight(w))
      }
      (None, None) => None,
      (Some(since), _) => {
        let roomy = available as f64 >= lim.reserve as f64 * 1.5 && !fast;

        if !roomy {
          self.clear_since = None;

          return None;
        }

        let clear = *self.clear_since.get_or_insert(now);

        if now - clear < lim.quiet_ns {
          return None;
        }

        self.tight_since = None;
        self.clear_since = None;

        Some(Change::Clear {
          tight_for_ns: now - since,
        })
      }
    }
  }
}

/// Headroom tests: samples every 500 ms.
#[cfg(test)]
mod tests {
  use super::*;

  /// One GiB.
  const G: u64 = 1 << 30;

  /// 1.5 GiB reserve, 5 s horizon, 256 MiB/s minimum drain, 5 s quiet.
  const LIM: Limits = Limits {
    reserve: 3 * G / 2,
    horizon_ns: 5 * SEC,
    min_drain: (256u64 << 20) as f64,
    quiet_ns: 5 * SEC,
  };

  /// A fast hog trips the horizon long before the reserve.
  #[test]
  fn fast_drain_trips_early() {
    let mut h = Headroom::default();
    let mut first = None;

    for i in 0..20u64 {
      let avail = (6 * G).saturating_sub(i * G / 2);

      if let Some(c) = h.update(i * SEC / 2, avail, &LIM) {
        first.get_or_insert((i, c, avail));
      }
    }

    let (_, c, avail) = first.unwrap();

    assert!(matches!(c, Change::Tight(Tight::Draining(_))));
    assert!(avail >= 4 * G, "tripped with {avail} available");
  }

  /// A hog starting from idle at 1.5 GiB/s trips within a second, with
  /// most of RAM still free.
  #[test]
  fn sudden_hog_trips_within_a_second() {
    let mut h = Headroom::default();
    let mut first = None;

    for i in 0..12u64 {
      let avail = (8 * G).saturating_sub(i.saturating_sub(4) * 3 * G / 4);

      if let Some(c) = h.update(i * SEC / 2, avail, &LIM) {
        first.get_or_insert((i, c, avail));
      }
    }

    let (i, c, avail) = first.unwrap();

    assert!(matches!(c, Change::Tight(Tight::Draining(_))));
    assert!(i <= 6, "tripped {} ms after the start", (i - 4) * 500);
    assert!(avail >= 6 * G, "tripped with {avail} available");
  }

  /// Slow growth doesn't trip until the reserve.
  #[test]
  fn slow_drain_waits_for_reserve() {
    let mut h = Headroom::default();
    let mut tripped_at = None;

    for i in 0..200u64 {
      let avail = (3 * G).saturating_sub(i * (16 << 20));

      if h.update(i * SEC / 2, avail, &LIM).is_some() && tripped_at.is_none() {
        tripped_at = Some(avail);
      }
    }

    assert!(tripped_at.unwrap() < LIM.reserve);
  }

  /// It clears only after the quiet period with room to spare.
  #[test]
  fn clears_after_quiet() {
    let mut h = Headroom::default();

    h.update(0, G, &LIM);

    assert!(h.is_tight());
    assert!(h.is_pressing());

    h.update(SEC / 2, 4 * G, &LIM);

    assert!(h.is_tight());
    assert!(!h.is_pressing());

    let mut cleared = None;

    for i in 1..30u64 {
      if let Some(Change::Clear { .. }) = h.update(i * SEC / 2, 4 * G, &LIM) {
        cleared = Some(i);
      }
    }

    assert_eq!(cleared, Some(11));
    assert!(!h.is_tight());
    assert!(!h.is_pressing());
  }
}
