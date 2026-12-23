// SPDX-License-Identifier: GPL-3.0-or-later
//! Ranking culprits by consumption.
//!
//! PSI says *that* the session stalls; consumption says *who* is using the
//! contested resource. Each usage tick feeds every leaf's counters in, and
//! a ranking compares them over the culprit window (2 s):
//!
//! - CPU: the `usage_usec` delta, as a share of the system-wide delta;
//! - I/O: the bytes delta, as a share of the system-wide delta;
//! - memory: growth of the footprint (`memory.current` plus
//!   `memory.swap.current`), scaled to the window. Under thrashing the
//!   hog's new pages go straight to swap and its `memory.current` stops
//!   growing, while its victims' `memory.current` grows as they page back
//!   in. The footprint gets both right.
//!
//! The memory fallback ranks by `anon + shmem` plus swap instead, as a
//! share of the system-wide total.
//!
//! A leaf whose growth or I/O is mostly paging back in (major faults) is a
//! victim of the shortage, not its cause, and doesn't qualify. Capping its
//! I/O would only make it slower to come back.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};

use crate::cgroup::Usage;
use crate::psi::Resource;

/// Bytes a major fault is taken to bring in, for memory growth: one page
/// (swap readahead is usually off for zram, `vm.page-cluster = 0`).
const FAULT_BYTES_MEMORY: f64 = 4096.0;

/// Bytes a major fault is taken to bring in, for I/O: file faults read
/// ahead, so more than a page.
const FAULT_BYTES_IO: f64 = 32768.0;

/// A consumer whose amount is at least this share paging back in is a
/// victim.
const REFAULT_SHARE: f64 = 0.5;

/// Samples kept per cgroup: enough to reach back one window at two samples
/// per second (the walk's pace while headroom presses), with room for
/// extra walks.
const HISTORY: usize = 8;

/// Recent usage samples of one cgroup.
#[derive(Debug, Clone, Default)]
struct History {
  /// (CLOCK_MONOTONIC ns, counters), oldest first.
  ring: VecDeque<(u64, Usage)>,
}

impl History {
  /// Record a sample.
  fn push(&mut self, at: u64, u: Usage) {
    if self.ring.len() == HISTORY {
      self.ring.pop_front();
    }

    self.ring.push_back((at, u));
  }

  /// The newest sample and the oldest one within `window_ns` of it (with
  /// 10% tolerance), with the span between them. A quarter of a window is
  /// enough, so a hog that just appeared ranks after half a second when
  /// the walk runs that often: amounts are scaled to the window either
  /// way.
  fn span(&self, window_ns: u64) -> Option<(Usage, Usage, u64)> {
    let max_age = window_ns + window_ns / 10;
    let min_age = window_ns / 4;
    let &(now, cur) = self.ring.back()?;

    self.ring.iter().find_map(|&(at, old)| {
      let span = now.saturating_sub(at);

      (span <= max_age && span >= min_age).then_some((old, cur, span))
    })
  }

  /// The newest sample.
  fn latest(&self) -> Option<Usage> {
    self.ring.back().map(|&(_, u)| u)
  }
}

/// One cgroup's consumption of a resource over the window.
#[derive(Debug, Clone, PartialEq)]
pub struct Consumer {
  /// The leaf cgroup.
  pub path: PathBuf,

  /// How much: CPU µs, I/O bytes, or memory bytes of growth, each scaled
  /// to the window; or resident memory for the fallback.
  pub amount: f64,

  /// Share of the system-wide amount, 0–1, where there is one (not for
  /// memory growth).
  pub share: Option<f64>,

  /// How much of `amount` is estimated to be paging back in, from major
  /// faults over the same span, scaled the same way.
  pub refault: f64,
}

impl Consumer {
  /// Mostly paging back in: a victim, not a culprit.
  pub fn refaulting(&self) -> bool {
    self.refault > 0.0 && self.refault >= self.amount * REFAULT_SHARE
  }
}

/// Which consumers qualify as culprits.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Criteria {
  /// Only the top this many by consumption can qualify.
  pub top_k: usize,

  /// CPU and I/O: the least share of the system-wide delta.
  pub min_share: f64,

  /// Memory: the least growth over the window, bytes.
  pub min_growth: f64,

  /// I/O: the least bytes over the window. A large share of next to
  /// nothing is not contention.
  pub min_io: f64,
}

/// A consumer that qualified, with its rank (1-based).
#[derive(Debug, Clone, PartialEq)]
pub struct Qualified {
  /// Rank by consumption, from 1.
  pub rank: usize,

  /// The consumer.
  pub consumer: Consumer,
}

/// Per-leaf usage histories and the system-wide one.
#[derive(Debug, Clone)]
pub struct Attributor {
  /// The culprit window, ns.
  window_ns: u64,

  /// The whole system (the root cgroup).
  system: History,

  /// Every leaf seen on the last tick.
  leaves: HashMap<PathBuf, History>,
}

impl Attributor {
  /// An empty attributor comparing over `window_ns`.
  pub fn new(window_ns: u64) -> Self {
    Attributor {
      window_ns,
      system: History::default(),
      leaves: HashMap::new(),
    }
  }

  /// Forget everything, for example when the usage tick stops.
  pub fn clear(&mut self) {
    self.system = History::default();
    self.leaves.clear();
  }

  /// Feed one tick's samples, taken at `now`. Leaves missing from this
  /// tick are forgotten.
  pub fn update(
    &mut self,
    now: u64,
    system: Usage,
    leaves: impl IntoIterator<Item = (PathBuf, Usage)>,
  ) {
    let mut next = HashMap::with_capacity(self.leaves.len());

    self.system.push(now, system);

    for (path, u) in leaves {
      let mut h = self.leaves.remove(&path).unwrap_or_default();

      h.push(now, u);
      next.insert(path, h);
    }

    self.leaves = next;
  }

  /// Every leaf with a full window of history, ranked by consumption of
  /// `r`, largest first. Empty until the system history covers a window.
  pub fn rank(&self, r: Resource) -> Vec<Consumer> {
    let Some((sys_old, sys_cur, _)) = self.system.span(self.window_ns) else {
      return Vec::new();
    };
    let field = |u: &Usage| match r {
      Resource::Cpu => u.cpu_usec,
      Resource::Io => u.io_bytes,
      Resource::Memory => u.footprint(),
    };
    let sys_delta = match (field(&sys_old), field(&sys_cur)) {
      (Some(a), Some(b)) => Some(b.saturating_sub(a) as f64),
      _ => None,
    };
    let mut out: Vec<Consumer> = self
      .leaves
      .iter()
      .filter_map(|(path, h)| {
        let (old, cur, span) = h.span(self.window_ns)?;
        let (a, b) = (field(&old)?, field(&cur)?);
        let faults = match (old.majfault, cur.majfault) {
          (Some(x), Some(y)) => y.saturating_sub(x) as f64,
          _ => 0.0,
        };
        let per_fault = match r {
          Resource::Memory => FAULT_BYTES_MEMORY,
          Resource::Io => FAULT_BYTES_IO,
          Resource::Cpu => 0.0,
        };
        let scale = self.window_ns as f64 / span as f64;
        let refault = faults * per_fault * scale;
        let (amount, share) = if r == Resource::Memory {
          let growth = b as f64 - a as f64;

          (growth * scale, None)
        } else {
          let d = b.saturating_sub(a) as f64;
          let share = sys_delta.filter(|s| *s > 0.0).map(|s| (d / s).min(1.0));

          (d * scale, share)
        };

        Some(Consumer {
          path: path.clone(),
          amount,
          share,
          refault,
        })
      })
      .collect();

    out.sort_by(|a, b| b.amount.total_cmp(&a.amount));

    out
  }

  /// The leaf with the most `anon + shmem` plus swap, with its share of
  /// the system-wide total: the memory fallback when nobody is growing.
  pub fn largest_resident(&self) -> Option<Consumer> {
    let total = self.system.latest()?.unreclaimable()? as f64;
    let (path, amount) = self
      .leaves
      .iter()
      .filter_map(|(p, h)| Some((p, h.latest()?.unreclaimable()? as f64)))
      .max_by(|a, b| a.1.total_cmp(&b.1))?;

    Some(Consumer {
      path: path.clone(),
      amount,
      share: (total > 0.0).then(|| (amount / total).min(1.0)),
      refault: 0.0,
    })
  }

  /// The `n` leaves with the most `anon + shmem` plus swap, largest first,
  /// with their shares of the system-wide total.
  pub fn top_resident(&self, n: usize) -> Vec<Consumer> {
    let Some(total) = self.system.latest().and_then(|u| u.unreclaimable())
    else {
      return Vec::new();
    };
    let total = total as f64;
    let mut v: Vec<Consumer> = self
      .leaves
      .iter()
      .filter_map(|(p, h)| {
        let amount = h.latest()?.unreclaimable()? as f64;

        Some(Consumer {
          path: p.clone(),
          amount,
          share: (total > 0.0).then(|| (amount / total).min(1.0)),
          refault: 0.0,
        })
      })
      .collect();

    v.sort_by(|a, b| b.amount.total_cmp(&a.amount));
    v.truncate(n);

    v
  }

  /// The latest usage of `path`, if it's a known leaf.
  pub fn latest(&self, path: &Path) -> Option<Usage> {
    self.leaves.get(path)?.latest()
  }
}

/// The consumers among the top `c.top_k` of `ranked` that qualify for `r`.
pub fn qualify(
  r: Resource,
  ranked: &[Consumer],
  c: &Criteria,
) -> Vec<Qualified> {
  ranked
    .iter()
    .take(c.top_k)
    .enumerate()
    .filter(|(_, x)| match r {
      Resource::Memory => x.amount >= c.min_growth && !x.refaulting(),
      Resource::Io => {
        x.share.is_some_and(|s| s >= c.min_share)
          && x.amount >= c.min_io
          && !x.refaulting()
      }
      Resource::Cpu => x.share.is_some_and(|s| s >= c.min_share),
    })
    .map(|(i, x)| Qualified {
      rank: i + 1,
      consumer: x.clone(),
    })
    .collect()
}

/// Attribution tests.
#[cfg(test)]
mod tests {
  use super::*;

  /// One second, ns.
  const S: u64 = 1_000_000_000;

  /// One MiB.
  const MIB: u64 = 1 << 20;

  /// Usage with only CPU set.
  fn cpu(usec: u64) -> Usage {
    Usage {
      cpu_usec: Some(usec),
      ..Usage::default()
    }
  }

  /// Usage with only memory set.
  fn mem(current: u64, anon_shmem: u64) -> Usage {
    Usage {
      memory: Some(current),
      anon_shmem: Some(anon_shmem),
      ..Usage::default()
    }
  }

  /// Feed three ticks, one second apart, of CPU totals for the system and
  /// two leaves.
  fn cpu_attributor(sys: [u64; 3], a: [u64; 3], b: [u64; 3]) -> Attributor {
    let mut at = Attributor::new(2 * S);

    for i in 0..3 {
      at.update(
        i as u64 * S,
        cpu(sys[i]),
        [
          (PathBuf::from("/a"), cpu(a[i])),
          (PathBuf::from("/b"), cpu(b[i])),
        ],
      );
    }

    at
  }

  /// Nothing ranks until a quarter of a window is covered; then amounts
  /// are scaled to the full window.
  #[test]
  fn needs_a_quarter_window() {
    let mut at = Attributor::new(2 * S);

    at.update(0, cpu(0), [(PathBuf::from("/a"), cpu(0))]);
    at.update(S / 4, cpu(10), [(PathBuf::from("/a"), cpu(5))]);

    assert!(at.rank(Resource::Cpu).is_empty());

    at.update(S / 2, cpu(20), [(PathBuf::from("/a"), cpu(10))]);

    let r = at.rank(Resource::Cpu);

    assert_eq!(r.len(), 1);
    assert_eq!(r[0].share, Some(0.5));
  }

  /// CPU ranks by delta, with shares of the system delta.
  #[test]
  fn ranks_cpu_by_share() {
    let at = cpu_attributor(
      [0, 1_000_000, 2_000_000],
      [0, 600_000, 1_200_000],
      [0, 100_000, 200_000],
    );
    let r = at.rank(Resource::Cpu);

    assert_eq!(r[0].path, PathBuf::from("/a"));
    assert_eq!(r[0].share, Some(0.6));
    assert_eq!(r[1].share, Some(0.1));
  }

  /// Only the top k can qualify, and only at the minimum share.
  #[test]
  fn qualifies_top_k_over_min_share() {
    let at = cpu_attributor(
      [0, 1_000_000, 2_000_000],
      [0, 600_000, 1_200_000],
      [0, 100_000, 200_000],
    );
    let ranked = at.rank(Resource::Cpu);
    let c = Criteria {
      top_k: 2,
      min_share: 0.25,
      min_growth: 0.0,
      min_io: 0.0,
    };
    let q = qualify(Resource::Cpu, &ranked, &c);

    assert_eq!(q.len(), 1);
    assert_eq!(q[0].rank, 1);
    assert_eq!(q[0].consumer.path, PathBuf::from("/a"));

    let one = Criteria { top_k: 0, ..c };

    assert!(qualify(Resource::Cpu, &ranked, &one).is_empty());
  }

  /// Memory ranks by growth, and shrinking counts as negative.
  #[test]
  fn memory_growth() {
    let mut at = Attributor::new(2 * S);

    for i in 0..3u64 {
      at.update(
        i * S,
        mem(0, 1000 * MIB),
        [
          (PathBuf::from("/grow"), mem(i * 100 * MIB, 0)),
          (PathBuf::from("/shrink"), mem(500 * MIB - i * 10 * MIB, 0)),
        ],
      );
    }

    let r = at.rank(Resource::Memory);
    let c = Criteria {
      top_k: 2,
      min_share: 0.25,
      min_growth: (64 * MIB) as f64,
      min_io: 0.0,
    };

    assert_eq!(r[0].path, PathBuf::from("/grow"));
    assert_eq!(r[0].amount, (200 * MIB) as f64);
    assert_eq!(r[1].amount, -((20 * MIB) as f64));
    assert_eq!(qualify(Resource::Memory, &r, &c).len(), 1);
  }

  /// A leaf whose growth is mostly major faults is paging back in: it
  /// ranks, but doesn't qualify.
  #[test]
  fn refaulting_victims_dont_qualify() {
    let mut at = Attributor::new(2 * S);
    let leaf = |mib: u64, faults: u64| Usage {
      majfault: Some(faults),
      ..mem(mib * MIB, 0)
    };

    for i in 0..3u64 {
      at.update(
        i * S,
        mem(0, 1000 * MIB),
        [
          (PathBuf::from("/hog"), leaf(i * 100, 0)),
          (PathBuf::from("/victim"), leaf(i * 80, i * 15_000)),
        ],
      );
    }

    let r = at.rank(Resource::Memory);
    let c = Criteria {
      top_k: 2,
      min_share: 0.25,
      min_growth: (64 * MIB) as f64,
      min_io: 0.0,
    };
    let q = qualify(Resource::Memory, &r, &c);

    assert_eq!(r.len(), 2);
    assert!(
      r.iter()
        .any(|x| x.path == Path::new("/victim") && x.refaulting())
    );
    assert_eq!(q.len(), 1);
    assert_eq!(q[0].consumer.path, PathBuf::from("/hog"));
  }

  /// Under thrashing the hog grows only in swap and the victim pages back
  /// in: the footprint blames the hog, not the victim.
  #[test]
  fn footprint_blames_the_swapping_hog() {
    let mut at = Attributor::new(2 * S);

    for i in 0..3u64 {
      let hog = Usage {
        swap: Some(i * 500 * MIB),
        ..mem(2000 * MIB, 2000 * MIB)
      };
      let victim = Usage {
        swap: Some(300 * MIB - i * 100 * MIB),
        ..mem(200 * MIB + i * 100 * MIB, 0)
      };

      at.update(
        i * S,
        mem(0, 0),
        [
          (PathBuf::from("/hog"), hog),
          (PathBuf::from("/victim"), victim),
        ],
      );
    }

    let r = at.rank(Resource::Memory);

    assert_eq!(r[0].path, PathBuf::from("/hog"));
    assert_eq!(r[0].amount, (1000 * MIB) as f64);
    assert_eq!(r[1].amount, 0.0);
  }

  /// The fallback picks the largest resident leaf, with its share.
  #[test]
  fn largest_resident() {
    let mut at = Attributor::new(2 * S);

    at.update(
      0,
      mem(0, 1000 * MIB),
      [
        (PathBuf::from("/big"), mem(0, 400 * MIB)),
        (PathBuf::from("/small"), mem(0, 10 * MIB)),
      ],
    );

    let c = at.largest_resident().unwrap();

    assert_eq!(c.path, PathBuf::from("/big"));
    assert_eq!(c.share, Some(0.4));
  }

  /// Leaves that vanish are forgotten; new ones need their own window.
  #[test]
  fn forgets_vanished() {
    let mut at = cpu_attributor([0, 10, 20], [0, 5, 10], [0, 1, 2]);

    at.update(3 * S, cpu(30), [(PathBuf::from("/a"), cpu(15))]);

    assert_eq!(at.latest(Path::new("/b")), None);
    assert_eq!(at.rank(Resource::Cpu).len(), 1);
  }

  /// I/O needs an amount as well as a share: most of next to nothing is
  /// not contention. Amounts are scaled to the window.
  #[test]
  fn io_needs_an_amount() {
    let io = |bytes: u64| Usage {
      io_bytes: Some(bytes),
      ..Usage::default()
    };
    let run = |per_s: u64| {
      let mut at = Attributor::new(2 * S);

      for i in 0..3u64 {
        at.update(
          i * S,
          io(i * per_s * 2),
          [(PathBuf::from("/a"), io(i * per_s))],
        );
      }

      at.rank(Resource::Io)
    };
    let c = Criteria {
      top_k: 2,
      min_share: 0.25,
      min_growth: 0.0,
      min_io: (2 * MIB) as f64,
    };
    let trickle = run(4096);
    let hog = run(50 * MIB);

    assert_eq!(trickle[0].share, Some(0.5));
    assert!(qualify(Resource::Io, &trickle, &c).is_empty());
    assert_eq!(hog[0].amount, (100 * MIB) as f64);
    assert_eq!(qualify(Resource::Io, &hog, &c).len(), 1);
  }
}
