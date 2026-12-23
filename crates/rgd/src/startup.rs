// SPDX-License-Identifier: GPL-3.0-or-later
//! Startup checks and the baseline: is the layout one rgd supports, who
//! the compositor is, what other tools own, what protection the ancestors
//! allow, and the static baseline on the session and background slices.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rgd_core::cgroup::pid_cgroup;
use rgd_core::config::Config;
use rgd_core::enforce::props::{INFINITY, PropValue};
use rgd_core::enforce::{Done, Enforcer, Systemd};
use rgd_core::policy::baseline::{
  Coexistence, Item, ancestor_memory_low, plan, props_for,
};
use rgd_core::policy::coredump;
use rgd_core::protect::bus::{SESSION_NAMES, owner_pid};
use rgd_core::protect::wayland;
use tracing::{info, warn};
use zbus::Connection;

/// Where the compositor is, and whether rgd may act.
#[derive(Debug, Clone, Default)]
pub struct Layout {
  /// The compositor's unit cgroup, when found in `session.slice`.
  pub compositor: Option<PathBuf>,

  /// Why rgd runs observe-only, if it does.
  pub observe_only: Option<String>,
}

/// Check the layout: the Wayland socket's peer must be in a unit under
/// `session.slice`.
pub fn layout(root: &Path, session: &Path) -> Layout {
  let found = match wayland::find(root) {
    Ok(c) => c,
    Err(e) => {
      return Layout {
        compositor: None,
        observe_only: Some(format!(
          "cannot find the compositor through the Wayland socket ({e})"
        )),
      };
    }
  };
  let Some(unit) = found.unit else {
    return Layout {
      compositor: None,
      observe_only: Some(format!(
        "the compositor (PID {}) is in {}, not in a unit",
        found.pid,
        found.cgroup.display()
      )),
    };
  };

  if !unit.starts_with(session) {
    return Layout {
      compositor: None,
      observe_only: Some(format!(
        "the compositor's unit {} is not in session.slice: not a \
         systemd-managed session",
        unit.display()
      )),
    };
  }

  info!(
    compositor = %unit.display(),
    pid = found.pid,
    "compositor unit: {}",
    unit.file_name().unwrap_or_default().to_string_lossy()
  );

  Layout {
    compositor: Some(unit),
    observe_only: None,
  }
}

/// Log the session's bus names that live outside `session.slice`.
pub async fn name_diagnostics(
  conn: &Connection,
  session: &Path,
  timeout: Duration,
) {
  for name in SESSION_NAMES {
    let Some(pid) = owner_pid(conn, name, timeout).await else {
      continue;
    };
    let Ok(cg) = pid_cgroup(pid) else {
      continue;
    };

    if !cg.starts_with(session) {
      warn!(
        name,
        cgroup = %cg.display(),
        "{name} is owned by PID {pid} in {}, outside session.slice: it is \
         not protected (add its unit to protect.extra_units)",
        cg.display()
      );
    }
  }
}

/// Other tools that own the weights, from the system manager.
pub async fn coexistence(system: Option<&Systemd>) -> Coexistence {
  let Some(sd) = system else {
    return Coexistence::default();
  };

  for unit in [
    "uresourced.service",
    "system76-scheduler.service",
    "com.system76.Scheduler.service",
  ] {
    if sd.active_state(unit).await.is_ok_and(|s| s == "active") {
      return Coexistence {
        weights_owned_by: Some(unit.trim_end_matches(".service").to_owned()),
      };
    }
  }

  Coexistence::default()
}

/// Report the ancestors' `memory.low`: a child's protection is capped by
/// every parent's.
pub fn report_ancestors(root: &Path, manager: &Path) {
  let chain = ancestor_memory_low(root, manager);
  let missing: Vec<&str> = chain
    .iter()
    .filter(|(_, low)| *low == 0)
    .map(|(n, _)| n.as_str())
    .collect();

  if missing.is_empty() {
    info!("memory.low is set up the ancestor chain");
  } else {
    warn!(
      "memory.low is 0 on {}: session.slice's MemoryLow is capped to \
       nothing until the rgd drop-ins are installed",
      missing.join(", ")
    );
  }
}

/// `bytes` for the report: `1GiB`, `767MiB`, or `unlimited`.
fn dump_size(bytes: u64) -> String {
  if bytes == u64::MAX {
    "unlimited".to_owned()
  } else if bytes >= 1 << 30 {
    format!("{}GiB", bytes >> 30)
  } else {
    format!("{}MiB", bytes >> 20)
  }
}

/// Report whether core dumps are capped. systemd-coredump runs in
/// `system.slice`, out of rgd's reach, so a cap in `coredump.conf` is the
/// only protection against a large dump.
pub fn report_coredump(ram: u64) {
  let pattern = std::fs::read_to_string("/proc/sys/kernel/core_pattern")
    .unwrap_or_default();

  if !coredump::handled_by_systemd(&pattern) {
    return;
  }

  let max = coredump::configured(Path::new("/")).max_bytes();

  if coredump::too_large(max, ram) {
    warn!(
      event = "coredump_uncapped",
      max_bytes = max,
      "core dumps are written up to {}: dumping a large crashed app can \
       stall the session for minutes, from system.slice where rgd cannot \
       act. Install the rgd coredump.conf.d drop-in to cap them",
      dump_size(max)
    );
  } else if max == 0 {
    info!("core dumps are not written");
  } else {
    info!("core dumps are capped at {}", dump_size(max));
  }
}

/// Report whether the cgroups under the enforcement slices have I/O
/// accounting. systemd only turns the io controller on inside a slice
/// while some unit there asks for it, so without `DefaultIOAccounting=yes`
/// in the user manager the apps have no `io.stat`: rgd then sees how much
/// I/O a whole slice does, and cannot tell which app is doing it.
pub fn report_io_accounting(manager: &Path, slices: &[String]) {
  let blind: Vec<&str> = slices
    .iter()
    .filter(|s| {
      std::fs::read_dir(manager.join(s)).is_ok_and(|rd| {
        rd.flatten()
          .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
          .any(|e| !e.path().join("io.stat").exists())
      })
    })
    .map(String::as_str)
    .collect();

  if blind.is_empty() {
    info!("per-unit I/O accounting is on in the enforcement slices");
  } else {
    warn!(
      event = "io_unaccounted",
      "no per-unit I/O accounting under {}: rgd cannot tell which app \
       there does the I/O, so the I/O ladder has nobody to act on. \
       Install the rgd user.conf.d drop-in (DefaultIOAccounting=yes) and \
       log in again",
      blind.join(", ")
    );
  }
}

/// A scalar property's value, `u64::MAX` when unreadable.
async fn scalar(sd: &Systemd, unit: &str, prop: &str) -> u64 {
  match sd.get(unit, prop).await {
    Ok(PropValue::U64(v)) => v,
    _ => INFINITY,
  }
}

/// Work out and apply (or show) the baseline.
pub async fn baseline(
  cfg: &Config,
  enforcer: &Enforcer,
  ram: u64,
  co: &Coexistence,
  observe_only: bool,
) {
  let Some(sd) = enforcer.systemd() else {
    warn!("baseline skipped: the user manager is not reachable");

    return;
  };

  if let Some(owner) = &co.weights_owned_by {
    info!("{owner} is active: leaving CPUWeight and IOWeight to it");
  }

  let mut have: BTreeMap<(String, String), u64> = BTreeMap::new();

  for unit in ["session.slice", "background.slice"] {
    for prop in ["CPUWeight", "IOWeight", "MemoryLow"] {
      let v = scalar(sd, unit, prop).await;

      have.insert((unit.to_owned(), prop.to_owned()), v);
    }
  }

  let items = plan(cfg, ram, co, |u, p| {
    have
      .get(&(u.to_owned(), p.to_owned()))
      .copied()
      .unwrap_or(INFINITY)
  });

  if items.is_empty() {
    info!("baseline already in place");

    return;
  }

  for unit in ["session.slice", "background.slice"] {
    let mine: Vec<&Item> = items.iter().filter(|i| i.unit == unit).collect();

    if mine.is_empty() {
      continue;
    }

    let shown: Vec<String> = mine
      .iter()
      .map(|i| format!("{}={}", i.prop, i.want))
      .collect();
    let orig: BTreeMap<String, PropValue> = mine
      .iter()
      .map(|i| (i.prop.to_owned(), PropValue::U64(i.have)))
      .collect();

    if enforcer.dry_run() || observe_only {
      info!(
        event = "baseline",
        unit,
        "[DRY-RUN] would: set {} on {unit}",
        shown.join(" ")
      );

      continue;
    }

    info!(
      event = "baseline",
      unit,
      "applying: {} on {unit}",
      shown.join(" ")
    );

    match enforcer
      .set_unit(unit, &props_for(&items, unit), &orig)
      .await
    {
      Done::Systemd => info!("baseline applied on {unit}"),
      other => warn!("baseline on {unit} failed: {other:?}"),
    }
  }
}
