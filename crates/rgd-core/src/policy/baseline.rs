// SPDX-License-Identifier: GPL-3.0-or-later
//! Baseline protection: high weights and a memory floor on `session.slice`,
//! low weights on `background.slice`, applied once at startup through the
//! user manager (runtime only, originals in the ledger).
//!
//! Also the checks that say how much of it can work: `memory.low` up the
//! ancestor chain (a child's protection is capped by its parents'), I/O
//! weight support (io.cost or BFQ), and other tools that own the weights.

use std::fs;
use std::path::Path;

use crate::config::Config;
use crate::enforce::props::{
  CPU_WEIGHT, INFINITY, IO_WEIGHT, MEMORY_LOW, PropValue,
};

/// One baseline property change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
  /// The slice.
  pub unit: String,

  /// The property.
  pub prop: &'static str,

  /// The value to set.
  pub want: u64,

  /// What it has now.
  pub have: u64,
}

/// What stands in the way of parts of the baseline.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Coexistence {
  /// Another tool owns `CPUWeight`/`IOWeight` (its name).
  pub weights_owned_by: Option<String>,
}

/// The baseline changes to make, given what each slice has now (`have`
/// returns the current value of a property, `u64::MAX` when unset).
pub fn plan(
  cfg: &Config,
  ram: u64,
  co: &Coexistence,
  have: impl Fn(&str, &str) -> u64,
) -> Vec<Item> {
  let b = &cfg.baseline;
  let weights = co.weights_owned_by.is_none();
  let mut out = Vec::new();
  let mut push = |unit: &str, prop: &'static str, want: u64| {
    let now = have(unit, prop);
    // The kernel rounds memory.low to a page, so a value set before reads
    // back a little under what was asked (within 0.1%).
    let same = now == want
      || (prop == MEMORY_LOW
        && now != INFINITY
        && now.abs_diff(want).saturating_mul(1000) < want);
    let low_enough = prop == MEMORY_LOW && now != INFINITY && now >= want;

    if !same && !low_enough {
      out.push(Item {
        unit: unit.to_owned(),
        prop,
        want,
        have: now,
      });
    }
  };

  if weights {
    push("session.slice", CPU_WEIGHT, b.session_cpu_weight);
    push("session.slice", IO_WEIGHT, b.session_io_weight);
  }

  let low = (ram as f64 * b.session_memory_low) as u64;
  let session_low = have("session.slice", MEMORY_LOW);
  let has_low = session_low != 0 && session_low != INFINITY;

  if weights || !has_low {
    push("session.slice", MEMORY_LOW, low);
  }

  if weights {
    push("background.slice", CPU_WEIGHT, b.background_cpu_weight);
    push("background.slice", IO_WEIGHT, b.background_io_weight);
  }

  out
}

/// The items as `(property, value)` pairs for one unit.
pub fn props_for(items: &[Item], unit: &str) -> Vec<(String, PropValue)> {
  items
    .iter()
    .filter(|i| i.unit == unit)
    .map(|i| (i.prop.to_owned(), PropValue::U64(i.want)))
    .collect()
}

/// `memory.low` of each cgroup from the user slice down to the user's
/// manager: `(name, bytes)`. These belong to the system manager, so rgd
/// can only report them.
pub fn ancestor_memory_low(root: &Path, manager: &Path) -> Vec<(String, u64)> {
  let mut out = Vec::new();
  let mut p = manager.to_owned();

  while p != root && p.starts_with(root) {
    let name = p
      .file_name()
      .map(|n| n.to_string_lossy().into_owned())
      .unwrap_or_default();
    let low = fs::read_to_string(p.join("memory.low"))
      .ok()
      .and_then(|s| parse_low(&s))
      .unwrap_or(0);

    out.push((name, low));

    if !p.pop() {
      break;
    }
  }

  out.reverse();

  out
}

/// A `memory.low` value: bytes, or `max`.
pub fn parse_low(s: &str) -> Option<u64> {
  let s = s.trim();

  if s == "max" {
    Some(INFINITY)
  } else {
    s.parse().ok()
  }
}

/// Devices with io.cost enabled, from `io.cost.qos` text.
pub fn iocost_devices(qos: &str) -> Vec<String> {
  qos
    .lines()
    .filter(|l| l.split_whitespace().any(|w| w == "enable=1"))
    .filter_map(|l| l.split_whitespace().next().map(str::to_owned))
    .collect()
}

/// The value of `key=` on an `io.cost.qos` line, as a number.
fn qos_value(line: &str, key: &str) -> Option<f64> {
  line
    .split_whitespace()
    .find_map(|w| w.strip_prefix(key)?.strip_prefix('='))
    .and_then(|v| v.parse().ok())
}

/// Devices with io.cost enabled and a latency target, from `io.cost.qos`
/// text. With `rpct=0 wpct=0` (what `ctrl=auto` picks for a fast SSD)
/// io.cost has no latency signal to slow anyone down for: against the
/// stock cost model the device never looks saturated, and the weights
/// arbitrate nothing.
pub fn iocost_with_targets(qos: &str) -> Vec<String> {
  qos
    .lines()
    .filter(|l| l.split_whitespace().any(|w| w == "enable=1"))
    .filter(|l| {
      ["rpct", "wpct"]
        .iter()
        .any(|k| qos_value(l, k).is_some_and(|v| v > 0.0))
    })
    .filter_map(|l| l.split_whitespace().next().map(str::to_owned))
    .collect()
}

/// Block devices whose active scheduler is BFQ.
pub fn bfq_devices() -> Vec<String> {
  let Ok(rd) = fs::read_dir("/sys/block") else {
    return Vec::new();
  };

  rd.flatten()
    .filter(|e| {
      fs::read_to_string(e.path().join("queue/scheduler"))
        .is_ok_and(|s| s.contains("[bfq]"))
    })
    .map(|e| e.file_name().to_string_lossy().into_owned())
    .collect()
}

/// Whether I/O weights mean something somewhere: io.cost on a device, or
/// BFQ. Returns a description of what was found.
pub fn io_weights(root: &Path) -> (bool, String) {
  let qos = fs::read_to_string(root.join("io.cost.qos")).unwrap_or_default();
  let cost = iocost_devices(&qos);
  let aimed = iocost_with_targets(&qos);
  let bfq = bfq_devices();

  match (cost.is_empty(), bfq.is_empty()) {
    (false, _) if !aimed.is_empty() => (
      true,
      format!("io.cost with latency targets on {}", aimed.join(", ")),
    ),
    (_, false) => (true, format!("BFQ on {}", bfq.join(", "))),
    (false, true) => (
      false,
      format!(
        "io.cost is on for {} with no latency targets (rpct=0 wpct=0): \
         IOWeight arbitrates nothing, and the bench measured this as worse \
         for the session than io.cost off. Give io.cost.qos real targets, \
         or disable rgd-iocost.service",
        cost.join(", ")
      ),
    ),
    (true, true) => (
      false,
      "no io.cost and no BFQ: IOWeight does nothing, and the I/O ladder \
       enters at its bandwidth rung"
        .to_owned(),
    ),
  }
}

/// True when a sched_ext scheduler is loaded.
pub fn sched_ext_enabled() -> bool {
  fs::read_to_string("/sys/kernel/sched_ext/state")
    .is_ok_and(|s| s.trim() == "enabled")
}

/// Baseline tests.
#[cfg(test)]
mod tests {
  use super::*;

  /// Stock slices get everything; values already in place are skipped.
  #[test]
  fn full_plan() {
    let cfg = Config::default();
    let items =
      plan(&cfg, 1000, &Coexistence::default(), |u, p| match (u, p) {
        ("background.slice", CPU_WEIGHT) => 20,
        _ => INFINITY,
      });
    let names: Vec<(&str, &str)> =
      items.iter().map(|i| (i.unit.as_str(), i.prop)).collect();

    assert_eq!(
      names,
      [
        ("session.slice", CPU_WEIGHT),
        ("session.slice", IO_WEIGHT),
        ("session.slice", MEMORY_LOW),
        ("background.slice", IO_WEIGHT),
      ]
    );
    assert_eq!(items[2].want, 150);
  }

  /// With another tool owning the weights, only a missing MemoryLow is
  /// set.
  #[test]
  fn coexistence() {
    let cfg = Config::default();
    let co = Coexistence {
      weights_owned_by: Some("uresourced".into()),
    };
    let none =
      plan(
        &cfg,
        1000,
        &co,
        |_, p| {
          if p == MEMORY_LOW { 0 } else { INFINITY }
        },
      );
    let some =
      plan(
        &cfg,
        1000,
        &co,
        |_, p| {
          if p == MEMORY_LOW { 10 } else { INFINITY }
        },
      );

    assert_eq!(none.len(), 1);
    assert_eq!(none[0].prop, MEMORY_LOW);
    assert!(some.is_empty());
  }

  /// io.cost.qos lines with enable=1 count.
  #[test]
  fn iocost() {
    let qos = "259:0 enable=1 ctrl=auto rpct=0.00\n8:0 enable=0 ctrl=auto\n";

    assert_eq!(iocost_devices(qos), ["259:0"]);
  }

  /// io.cost only arbitrates with a latency target: the kernel's
  /// automatic choice for a fast SSD has none.
  #[test]
  fn iocost_targets() {
    let auto = "259:0 enable=1 ctrl=auto rpct=0.00 rlat=5000 wpct=0.00 \
                wlat=5000 min=1.00 max=10000.00\n";
    let tuned = "259:0 enable=1 ctrl=user rpct=95.00 rlat=5000 wpct=95.00 \
                 wlat=10000 min=50.00 max=150.00\n\
                 8:0 enable=0 ctrl=user rpct=95.00\n";

    assert!(iocost_with_targets(auto).is_empty());
    assert_eq!(iocost_with_targets(tuned), ["259:0"]);
  }
}
