// SPDX-License-Identifier: GPL-3.0-or-later
//! The three ladders: what each level means, where each victim class
//! enters, and the limits a set of levels adds up to.
//!
//! - CPU: L1 weight 20, L2 weight idle, L3 ◆ quota 50% of basis, L4 quota
//!   25% (at least 10% of a CPU), L5 freeze, L6 kill.
//! - Memory: L1 ◆ high = current, L2 high 80%, L3 high 60%, L4 freeze.
//! - I/O: L1 weight 20, L2 ◆ bandwidth 50% of basis, L3 bandwidth 25% (at
//!   least 1 MiB/s).
//!
//! ◆ marks the first absolute rung: where a session victim enters.
//! Weights only relieve siblings; only absolute limits relieve the
//! session.

use crate::cgroup::usage::DevNo;
use crate::enforce::props::CPU_WEIGHT_IDLE;
use crate::psi::Resource;

/// Who is stalling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Victim {
  /// The session (`session.slice`, the compositor).
  Session,

  /// The focused app, while the session is fine.
  Focused,
}

/// The highest level of each ladder.
pub fn top(r: Resource) -> u8 {
  match r {
    Resource::Cpu => 6,
    Resource::Memory => 4,
    Resource::Io => 3,
  }
}

/// The first absolute rung, where a session victim enters.
pub fn first_absolute(r: Resource) -> u8 {
  match r {
    Resource::Cpu => 3,
    Resource::Memory => 1,
    Resource::Io => 2,
  }
}

/// The highest weight-only rung (0 when the ladder has none).
pub fn last_weight(r: Resource) -> u8 {
  match r {
    Resource::Cpu => 2,
    Resource::Memory => 0,
    Resource::Io => 1,
  }
}

/// Where victim `v` enters ladder `r`.
pub fn entry(r: Resource, v: Victim) -> u8 {
  match v {
    Victim::Session => first_absolute(r),
    Victim::Focused => 1,
  }
}

/// The level at which a ladder freezes, if it has one.
pub fn freeze_level(r: Resource) -> Option<u8> {
  match r {
    Resource::Cpu => Some(5),
    Resource::Memory => Some(4),
    Resource::Io => None,
  }
}

/// Usage measured just before an absolute rung, that its limits are
/// relative to.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Basis {
  /// CPU: mean usage, µs of CPU per second (1 CPU = 1 000 000).
  pub cpu_us_per_s: Option<f64>,

  /// Memory: `memory.current` at L1, bytes.
  pub memory: Option<u64>,

  /// I/O: mean (read, write) bytes/s per device.
  pub io: Vec<(DevNo, u64, u64)>,
}

/// The limits a set of levels adds up to. `None` and empty mean "leave as
/// the user had it".
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Desired {
  /// `CPUWeight` (0 is idle).
  pub cpu_weight: Option<u64>,

  /// `CPUQuotaPerSecUSec`.
  pub cpu_quota: Option<u64>,

  /// `MemoryHigh`, bytes.
  pub memory_high: Option<u64>,

  /// `IOWeight`.
  pub io_weight: Option<u64>,

  /// `IOReadBandwidthMax` per device, bytes/s.
  pub io_read: Vec<(DevNo, u64)>,

  /// `IOWriteBandwidthMax` per device, bytes/s.
  pub io_write: Vec<(DevNo, u64)>,

  /// Freeze the cgroup.
  pub freeze: bool,

  /// Kill the cgroup.
  pub kill: bool,
}

/// Inputs to [`desired`] beyond the levels and basis.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Limits {
  /// The memory clamp: `MemoryHigh` never goes below this, bytes.
  pub memory_floor: u64,

  /// I/O weights mean something (io.cost or BFQ on the device).
  pub io_weight_works: bool,

  /// Freezing is allowed.
  pub freeze_ok: bool,

  /// Killing is allowed (both opt-ins).
  pub kill_ok: bool,
}

/// One CPU, µs per second.
const ONE_CPU: f64 = 1_000_000.0;

/// One MiB.
const MIB: u64 = 1 << 20;

/// The limits for `level` (per resource, in [`Resource::ALL`] order).
pub fn desired(level: [u8; 3], basis: &Basis, lim: &Limits) -> Desired {
  let mut d = Desired::default();
  let [cpu, mem, io] = level;

  match cpu {
    0 => {}
    1 => d.cpu_weight = Some(20),
    _ => d.cpu_weight = Some(CPU_WEIGHT_IDLE),
  }

  if cpu >= 3
    && let Some(b) = basis.cpu_us_per_s
  {
    let q = if cpu == 3 {
      b * 0.5
    } else {
      (b * 0.25).max(ONE_CPU * 0.10)
    };

    d.cpu_quota = Some(q.max(ONE_CPU * 0.01) as u64);
  }

  d.freeze |= cpu >= 5 && lim.freeze_ok;
  d.kill = cpu >= 6 && lim.kill_ok;

  if mem >= 1
    && let Some(l1) = basis.memory
  {
    let share = match mem {
      1 => 1.0,
      2 => 0.8,
      _ => 0.6,
    };

    d.memory_high = Some(((l1 as f64 * share) as u64).max(lim.memory_floor));
  }

  d.freeze |= mem >= 4 && lim.freeze_ok;

  if io == 1 && lim.io_weight_works {
    d.io_weight = Some(20);
  }

  if io >= 2 {
    let (share, floor) = if io == 2 { (0.5, 0) } else { (0.25, MIB) };
    let cap = |bps: u64| ((bps as f64 * share) as u64).max(floor).max(1);

    for (dev, r, w) in &basis.io {
      if *r > 0 {
        d.io_read.push((*dev, cap(*r)));
      }

      if *w > 0 {
        d.io_write.push((*dev, cap(*w)));
      }
    }
  }

  d
}

/// Short description of what level `l` of ladder `r` does, for logs.
pub fn describe(r: Resource, l: u8) -> &'static str {
  match (r, l) {
    (_, 0) => "observe",
    (Resource::Cpu, 1) => "CPUWeight=20",
    (Resource::Cpu, 2) => "CPUWeight=idle",
    (Resource::Cpu, 3) => "CPUQuota 50% of basis",
    (Resource::Cpu, 4) => "CPUQuota 25% of basis",
    (Resource::Cpu, 5) => "freeze",
    (Resource::Cpu, _) => "kill",
    (Resource::Memory, 1) => "MemoryHigh = current (stop growth)",
    (Resource::Memory, 2) => "MemoryHigh 80% of L1",
    (Resource::Memory, 3) => "MemoryHigh 60% of L1",
    (Resource::Memory, _) => "freeze",
    (Resource::Io, 1) => "IOWeight=20",
    (Resource::Io, 2) => "I/O bandwidth 50% of basis",
    (Resource::Io, _) => "I/O bandwidth 25% of basis",
  }
}

/// Ladder tests.
#[cfg(test)]
mod tests {
  use super::*;

  /// Limits with nothing special.
  const LIM: Limits = Limits {
    memory_floor: 0,
    io_weight_works: true,
    freeze_ok: false,
    kill_ok: false,
  };

  /// Session victims enter at the first absolute rung.
  #[test]
  fn entries() {
    assert_eq!(entry(Resource::Cpu, Victim::Session), 3);
    assert_eq!(entry(Resource::Memory, Victim::Session), 1);
    assert_eq!(entry(Resource::Io, Victim::Session), 2);
    assert_eq!(entry(Resource::Cpu, Victim::Focused), 1);
  }

  /// CPU quotas are per CPU, relative to the basis, with a floor.
  #[test]
  fn cpu_quota() {
    let b = Basis {
      cpu_us_per_s: Some(12.0 * ONE_CPU),
      ..Basis::default()
    };

    assert_eq!(desired([3, 0, 0], &b, &LIM).cpu_quota, Some(6_000_000));
    assert_eq!(desired([4, 0, 0], &b, &LIM).cpu_quota, Some(3_000_000));
    assert_eq!(desired([3, 0, 0], &b, &LIM).cpu_weight, Some(0));

    let small = Basis {
      cpu_us_per_s: Some(0.2 * ONE_CPU),
      ..Basis::default()
    };

    assert_eq!(desired([4, 0, 0], &small, &LIM).cpu_quota, Some(100_000));
  }

  /// Memory steps are relative to L1 and respect the clamp.
  #[test]
  fn memory_steps_and_clamp() {
    let b = Basis {
      memory: Some(1000 * MIB),
      ..Basis::default()
    };

    assert_eq!(desired([0, 1, 0], &b, &LIM).memory_high, Some(1000 * MIB));
    assert_eq!(desired([0, 2, 0], &b, &LIM).memory_high, Some(800 * MIB));

    let clamped = Limits {
      memory_floor: 900 * MIB,
      ..LIM
    };

    assert_eq!(
      desired([0, 3, 0], &b, &clamped).memory_high,
      Some(900 * MIB)
    );
  }

  /// Freeze and kill need their opt-ins.
  #[test]
  fn opt_ins() {
    let b = Basis::default();

    assert!(!desired([5, 0, 0], &b, &LIM).freeze);
    assert!(
      desired(
        [5, 0, 0],
        &b,
        &Limits {
          freeze_ok: true,
          ..LIM
        }
      )
      .freeze
    );
    assert!(!desired([6, 0, 0], &b, &LIM).kill);
    assert!(
      desired(
        [0, 4, 0],
        &b,
        &Limits {
          freeze_ok: true,
          ..LIM
        }
      )
      .freeze
    );
  }

  /// I/O bandwidth per device and direction, with the L3 floor; the
  /// weight rung only where weights work.
  #[test]
  fn io() {
    let b = Basis {
      io: vec![((259, 0), 0, 100 * MIB), ((8, 0), 2 * MIB, 0)],
      ..Basis::default()
    };
    let d2 = desired([0, 0, 2], &b, &LIM);
    let d3 = desired([0, 0, 3], &b, &LIM);

    assert_eq!(d2.io_write, vec![((259, 0), 50 * MIB)]);
    assert_eq!(d2.io_read, vec![((8, 0), MIB)]);
    assert_eq!(d3.io_read, vec![((8, 0), MIB)]);
    assert_eq!(desired([0, 0, 1], &b, &LIM).io_weight, Some(20));
    assert_eq!(
      desired(
        [0, 0, 1],
        &b,
        &Limits {
          io_weight_works: false,
          ..LIM
        }
      )
      .io_weight,
      None
    );
  }
}
