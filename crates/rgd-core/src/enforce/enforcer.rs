// SPDX-License-Identifier: GPL-3.0-or-later
//! Turns the limits a target's levels add up to into changes on the
//! system, and takes them back.
//!
//! Order for every change: capture the original, write the breadcrumbs
//! (xattrs, and the ledger for systemd properties), then apply. systemd
//! first, with the bus timeout; if it doesn't answer, the same value goes
//! straight to cgroupfs and that write is recorded too.
//!
//! In dry-run nothing is touched: every change is reported as what it
//! would have been.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::path::{Path, PathBuf};

use super::ledger::{Ledger, unix_now};
use super::props::{
  CPU_QUOTA, CPU_WEIGHT, CPU_WEIGHT_IDLE, INFINITY, IO_READ_BW, IO_WEIGHT,
  IO_WRITE_BW, MEMORY_HIGH, MEMORY_SWAP_MAX, PropValue, dev_path, files_for,
  restore_file, settle_unset, write_cgroupfs,
};
use super::restore::{Outcome, Restorer};
use super::systemd::Systemd;
use crate::cgroup::control;
use crate::cgroup::usage::DevNo;
use crate::cgroup::xattr::Crumbs;
use crate::policy::ladder::{Basis, Desired};
use crate::policy::target::{Target, Via};

/// How a change was carried out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Done {
  /// Not carried out: dry-run.
  DryRun,

  /// Not carried out: the rung is retired by configuration.
  Retired,

  /// Through systemd.
  Systemd,

  /// Straight to cgroupfs, because systemd didn't answer (with why).
  FellBack(String),

  /// Straight to cgroupfs: the target isn't a unit.
  Cgroupfs,

  /// Failed, with why.
  Failed(String),
}

/// One change to a target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
  /// Set a property.
  Set {
    /// The property.
    prop: &'static str,

    /// The value.
    value: PropValue,
  },

  /// Put a property back to its original.
  Restore {
    /// The property.
    prop: &'static str,
  },

  /// Freeze.
  Freeze,

  /// Thaw.
  Thaw,

  /// Kill.
  Kill,
}

/// A scalar for logs: `max`, `idle` for a zero weight, bytes as MiB.
fn show_scalar(prop: &str, v: u64) -> String {
  match (prop, v) {
    (_, INFINITY) => "max".to_owned(),
    (CPU_WEIGHT, CPU_WEIGHT_IDLE) => "idle".to_owned(),
    (MEMORY_HIGH | MEMORY_SWAP_MAX, _) => format!("{}MiB", v >> 20),
    (CPU_QUOTA, _) => format!("{:.0}%", v as f64 / 10_000.0),
    _ => v.to_string(),
  }
}

impl fmt::Display for Change {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Change::Set {
        prop,
        value: PropValue::U64(v),
      } => {
        let shown = if *prop == CPU_QUOTA { "CPUQuota" } else { prop };

        write!(f, "{shown}={}", show_scalar(prop, *v))
      }
      Change::Set {
        prop,
        value: PropValue::Devices(d),
      } => {
        let list: Vec<String> = d
          .iter()
          .map(|(p, v)| format!("{p} {}MiB/s", v >> 20))
          .collect();

        write!(f, "{prop}={}", list.join(", "))
      }
      Change::Restore { prop } => write!(f, "{prop}=<original>"),
      Change::Freeze => write!(f, "freeze"),
      Change::Thaw => write!(f, "thaw"),
      Change::Kill => write!(f, "kill"),
    }
  }
}

/// One change and how it went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
  /// The change.
  pub change: Change,

  /// How it went.
  pub done: Done,
}

/// The device lists in `d` as systemd wants them: `/dev` path and bytes/s.
/// Devices without a `/dev` node are dropped.
fn device_list(list: &[(DevNo, u64)]) -> Vec<(String, u64)> {
  list
    .iter()
    .filter_map(|(dev, bps)| {
      let p = dev_path(*dev).ok()?;

      Some((p.to_string_lossy().into_owned(), *bps))
    })
    .collect()
}

/// The properties `d` sets, in a fixed order; `None` for left alone.
fn props_of(d: &Desired) -> [(&'static str, Option<PropValue>); 7] {
  let devices = |l: &[(DevNo, u64)]| {
    (!l.is_empty()).then(|| PropValue::Devices(device_list(l)))
  };

  [
    (CPU_WEIGHT, d.cpu_weight.map(PropValue::U64)),
    (CPU_QUOTA, d.cpu_quota.map(PropValue::U64)),
    (MEMORY_HIGH, d.memory_high.map(PropValue::U64)),
    (MEMORY_SWAP_MAX, d.memory_swap_max.map(PropValue::U64)),
    (IO_WEIGHT, d.io_weight.map(PropValue::U64)),
    (IO_READ_BW, devices(&d.io_read)),
    (IO_WRITE_BW, devices(&d.io_write)),
  ]
}

/// The text form of a basis, for `user.rgd.basis.*`.
fn basis_text(b: &Basis) -> [Option<String>; 3] {
  let io = (!b.io.is_empty()).then(|| {
    b.io
      .iter()
      .map(|((maj, min), r, w)| format!("{maj}:{min} {r} {w}"))
      .collect::<Vec<_>>()
      .join(",")
  });

  [
    b.cpu_us_per_s.map(|v| format!("{v:.0}")),
    b.memory.map(|v| v.to_string()),
    io,
  ]
}

/// What a target's breadcrumbs should say besides the changes.
#[derive(Debug, Clone, Default)]
pub struct State {
  /// Level per resource.
  pub level: [u8; 3],

  /// Bases.
  pub basis: Basis,

  /// Stable levels.
  pub stable_level: [Option<u8>; 3],
}

/// The enforcer.
#[derive(Debug)]
pub struct Enforcer {
  /// The user manager, if reachable.
  systemd: Option<Systemd>,

  /// The ledger.
  ledger: Ledger,

  /// The cgroup mount point.
  root: PathBuf,

  /// The user's manager.
  manager: PathBuf,

  /// Report only.
  dry_run: bool,

  /// Apply the CPU quota rungs (otherwise they stay dry-run).
  enforce_quota: bool,

  /// What each target has now, as far as rgd knows.
  current: HashMap<PathBuf, Desired>,
}

impl Enforcer {
  /// A new enforcer.
  pub fn new(
    systemd: Option<Systemd>,
    ledger: Ledger,
    root: &Path,
    manager: &Path,
    dry_run: bool,
    enforce_quota: bool,
  ) -> Self {
    Enforcer {
      systemd,
      ledger,
      root: root.to_owned(),
      manager: manager.to_owned(),
      dry_run,
      enforce_quota,
      current: HashMap::new(),
    }
  }

  /// True in dry-run.
  pub fn dry_run(&self) -> bool {
    self.dry_run
  }

  /// The user manager, if reachable.
  pub fn systemd(&self) -> Option<&Systemd> {
    self.systemd.as_ref()
  }

  /// The ledger.
  pub fn ledger(&self) -> &Ledger {
    &self.ledger
  }

  /// A restorer over the same state.
  pub fn restorer(&self) -> Restorer<'_> {
    Restorer {
      systemd: self.systemd.as_ref(),
      ledger: &self.ledger,
      root: self.root.clone(),
      manager: self.manager.clone(),
    }
  }

  /// The changes that take `t` from what it has to `want`.
  pub fn plan(&self, t: &Target, want: &Desired) -> Vec<Change> {
    let have = self.current.get(&t.path).cloned().unwrap_or_default();
    let mut out = Vec::new();

    for ((prop, now), (_, before)) in
      props_of(want).into_iter().zip(props_of(&have))
    {
      match (now, before) {
        (Some(v), b) if b.as_ref() != Some(&v) => {
          out.push(Change::Set { prop, value: v });
        }
        (None, Some(_)) => out.push(Change::Restore { prop }),
        _ => {}
      }
    }

    if want.freeze && !have.freeze {
      out.push(Change::Freeze);
    }

    if !want.freeze && have.freeze {
      out.push(Change::Thaw);
    }

    if want.kill && !have.kill {
      out.push(Change::Kill);
    }

    out
  }

  /// Bring `t` to `want`, recording `state` in its breadcrumbs. Returns
  /// every change made (or that would have been).
  pub async fn apply(
    &mut self,
    t: &Target,
    want: &Desired,
    state: &State,
  ) -> Vec<Applied> {
    let changes = self.plan(t, want);

    if changes.is_empty() {
      return Vec::new();
    }

    let mut out = Vec::new();

    for change in changes {
      let retired = matches!(
        &change,
        Change::Set {
          prop: CPU_QUOTA,
          ..
        } | Change::Restore { prop: CPU_QUOTA }
      ) && !self.enforce_quota;
      let done = if self.dry_run {
        Done::DryRun
      } else if retired {
        Done::Retired
      } else {
        self.carry_out(t, &change, state).await
      };

      out.push(Applied { change, done });
    }

    self.current.insert(t.path.clone(), want.clone());

    out
  }

  /// Read or start the breadcrumbs of `path`, with `state` filled in.
  fn crumbs(path: &Path, state: &State) -> Crumbs {
    let mut c = Crumbs::read(path).ok().flatten().unwrap_or_default();

    c.level = state.level;
    c.applied_at = unix_now();
    c.basis = basis_text(&state.basis);
    c.stable_level = state.stable_level;

    c
  }

  /// Record the raw contents of `prop`'s files on `path` as originals,
  /// unless already recorded.
  fn capture_files(path: &Path, prop: &str, c: &mut Crumbs) {
    for file in files_for(prop) {
      if c.cgfs.iter().any(|f| f == file) {
        continue;
      }

      let Ok(orig) = control::read(path, file) else {
        continue;
      };

      c.cgfs.push((*file).to_owned());
      c.orig.insert((*file).to_owned(), orig);
    }
  }

  /// Carry out one change on `t`.
  async fn carry_out(
    &mut self,
    t: &Target,
    change: &Change,
    state: &State,
  ) -> Done {
    let path = &t.path;
    let mut c = Self::crumbs(path, state);

    match change {
      Change::Set { prop, value } => self.set(t, &mut c, prop, value).await,
      Change::Restore { prop } => self.put_back(t, &mut c, prop).await,
      Change::Freeze | Change::Thaw => {
        let freeze = *change == Change::Freeze;

        c.frozen = freeze || c.frozen;

        if let Err(e) = c.write(path) {
          return Done::Failed(format!("writing breadcrumbs: {e}"));
        }

        let via_sd = match (t.via, &self.systemd) {
          (Via::Systemd, Some(sd)) if freeze => {
            sd.freeze(&t.name).await.map_err(|e| e.to_string())
          }
          (Via::Systemd, Some(sd)) => {
            sd.thaw(&t.name).await.map_err(|e| e.to_string())
          }
          (Via::Systemd, None) => Err("user manager not reachable".into()),
          (Via::Cgroupfs, _) => Err(String::new()),
        };
        let done = match via_sd {
          Ok(()) => Done::Systemd,
          Err(why) => match control::freeze(path, freeze) {
            Ok(()) if why.is_empty() => Done::Cgroupfs,
            Ok(()) => Done::FellBack(why),
            Err(e) => Done::Failed(e.to_string()),
          },
        };

        if !freeze && !matches!(done, Done::Failed(_)) {
          c.frozen = false;

          let _ = c.write(path);
        }

        done
      }
      Change::Kill => match control::kill(path) {
        Ok(()) => Done::Cgroupfs,
        Err(e) => Done::Failed(e.to_string()),
      },
    }
  }

  /// Set `prop` = `value` on `t`, breadcrumbs first.
  async fn set(
    &mut self,
    t: &Target,
    c: &mut Crumbs,
    prop: &'static str,
    value: &PropValue,
  ) -> Done {
    let path = &t.path;

    if t.via == Via::Cgroupfs {
      Self::capture_files(path, prop, c);

      if let Err(e) = c.write(path) {
        return Done::Failed(format!("writing breadcrumbs: {e}"));
      }

      return match write_cgroupfs(path, prop, value) {
        Ok(()) => Done::Cgroupfs,
        Err(e) => Done::Failed(e.to_string()),
      };
    }

    let original = match &self.systemd {
      Some(sd) if !c.props.iter().any(|p| p == prop) => {
        sd.get(&t.name, prop).await.ok()
      }
      _ => None,
    };

    if let Some(orig) = &original {
      if let Err(e) = self.ledger.record(&t.name, prop, orig) {
        return Done::Failed(format!("writing the ledger: {e}"));
      }

      c.props.push(prop.to_owned());
      c.orig.insert(prop.to_owned(), orig.to_text());
    }

    let known = c.props.iter().any(|p| p == prop);

    if !known {
      // No original from systemd: the bus is likely stuck. Only a direct
      // write, with the files' originals, can be undone safely.
      Self::capture_files(path, prop, c);

      if let Err(e) = c.write(path) {
        return Done::Failed(format!("writing breadcrumbs: {e}"));
      }

      return match write_cgroupfs(path, prop, value) {
        Ok(()) => Done::FellBack("could not read the original".into()),
        Err(e) => Done::Failed(e.to_string()),
      };
    }

    if let Err(e) = c.write(path) {
      return Done::Failed(format!("writing breadcrumbs: {e}"));
    }

    let sd = self
      .systemd
      .as_ref()
      .expect("an original came from systemd");
    let list = [(prop.to_owned(), value.clone())];

    match sd.set(&t.name, &list).await {
      Ok(()) => Done::Systemd,
      Err(e) => {
        Self::capture_files(path, prop, c);

        if let Err(e) = c.write(path) {
          return Done::Failed(format!("writing breadcrumbs: {e}"));
        }

        match write_cgroupfs(path, prop, value) {
          Ok(()) => Done::FellBack(e.to_string()),
          Err(w) => Done::Failed(format!("{e}; then cgroupfs: {w}")),
        }
      }
    }
  }

  /// Put `prop` back to its original on `t`.
  async fn put_back(
    &mut self,
    t: &Target,
    c: &mut Crumbs,
    prop: &'static str,
  ) -> Done {
    let path = &t.path;
    let mut done = Done::Cgroupfs;

    if t.via == Via::Systemd && c.props.iter().any(|p| p == prop) {
      let orig = self
        .ledger
        .get(&t.name)
        .ok()
        .flatten()
        .and_then(|e| e.props.get(prop).cloned())
        .or_else(|| {
          c.orig.get(prop).and_then(|s| PropValue::from_text(prop, s))
        });
      let Some(orig) = orig else {
        return Done::Failed("no original recorded".into());
      };
      let list = [(prop.to_owned(), orig.clone())];

      done = match &self.systemd {
        Some(sd) => match sd.put_back(&t.name, &list).await {
          Ok(()) => {
            settle_unset(path, prop, &orig);

            Done::Systemd
          }
          Err(e) => match write_cgroupfs(path, prop, &orig) {
            Ok(()) => Done::FellBack(e.to_string()),
            Err(w) => return Done::Failed(format!("{e}; then cgroupfs: {w}")),
          },
        },
        None => match write_cgroupfs(path, prop, &orig) {
          Ok(()) => Done::FellBack("user manager not reachable".into()),
          Err(w) => return Done::Failed(w.to_string()),
        },
      };
    }

    for file in files_for(prop) {
      if !c.cgfs.iter().any(|f| f == file) {
        continue;
      }

      let orig = c.orig.get(*file).map(String::as_str).unwrap_or("");

      if let Err(e) = restore_file(path, file, orig) {
        return Done::Failed(format!("{file}: {e}"));
      }
    }

    let _ = c.write(path);

    done
  }

  /// Restore everything on `t` and clear its breadcrumbs and ledger
  /// entry; `gone` when its cgroup no longer exists.
  pub async fn release(&mut self, t: &Target, gone: bool) -> Outcome {
    self.current.remove(&t.path);

    if self.dry_run {
      return Outcome::default();
    }

    let r = self.restorer();
    let mut out = Outcome::default();

    if !gone {
      out.merge(r.restore_cgroup(&t.path).await);
    }

    if t.via == Via::Systemd {
      out.merge(r.restore_unit(&t.name).await);
    }

    out
  }

  /// Restore every target rgd has touched.
  pub async fn release_all(&mut self) -> Outcome {
    self.current.clear();

    if self.dry_run {
      return Outcome::default();
    }

    self.restorer().restore_all().await
  }

  /// Set unit-level properties (the baseline), recording originals in the
  /// ledger first. `orig` is what each property had.
  pub async fn set_unit(
    &self,
    unit: &str,
    props: &[(String, PropValue)],
    orig: &BTreeMap<String, PropValue>,
  ) -> Done {
    if self.dry_run {
      return Done::DryRun;
    }

    let Some(sd) = &self.systemd else {
      return Done::Failed("user manager not reachable".into());
    };

    for (prop, v) in orig {
      if let Err(e) = self.ledger.record(unit, prop, v) {
        return Done::Failed(format!("writing the ledger: {e}"));
      }
    }

    match sd.set(unit, props).await {
      Ok(()) => Done::Systemd,
      Err(e) => Done::Failed(e.to_string()),
    }
  }
}

/// Enforcer tests that need no system.
#[cfg(test)]
mod tests {
  use super::*;

  /// An enforcer in dry-run over a scratch ledger.
  fn enforcer() -> Enforcer {
    Enforcer::new(
      None,
      Ledger::at(Path::new("/nonexistent")),
      Path::new("/sys/fs/cgroup"),
      Path::new("/sys/fs/cgroup/user.slice"),
      true,
      false,
    )
  }

  /// A target.
  fn target() -> Target {
    Target {
      path: PathBuf::from("/sys/fs/cgroup/x.scope"),
      name: "x.scope".into(),
      via: Via::Systemd,
    }
  }

  /// Only what changed is planned, and dropped limits are restored.
  #[tokio::test]
  async fn plans_differences() {
    let mut e = enforcer();
    let t = target();
    let mut want = Desired {
      memory_high: Some(1 << 30),
      ..Desired::default()
    };
    let first = e.apply(&t, &want, &State::default()).await;

    assert_eq!(first.len(), 1);
    assert_eq!(first[0].done, Done::DryRun);
    assert!(e.plan(&t, &want).is_empty());

    want.memory_high = None;
    want.cpu_weight = Some(20);

    assert_eq!(
      e.plan(&t, &want),
      vec![
        Change::Set {
          prop: CPU_WEIGHT,
          value: PropValue::U64(20)
        },
        Change::Restore { prop: MEMORY_HIGH },
      ]
    );
  }

  /// Changes read well in logs.
  #[test]
  fn display() {
    let set = |prop, v| Change::Set {
      prop,
      value: PropValue::U64(v),
    };

    assert_eq!(set(CPU_WEIGHT, 0).to_string(), "CPUWeight=idle");
    assert_eq!(set(MEMORY_HIGH, 3 << 29).to_string(), "MemoryHigh=1536MiB");
    assert_eq!(set(CPU_QUOTA, 6_000_000).to_string(), "CPUQuota=600%");
  }
}
