// SPDX-License-Identifier: GPL-3.0-or-later
//! The restore path, shared by `rgctl panic`, startup reconciliation and
//! shutdown: put back the *original* value of everything rgd changed,
//! through systemd first and by direct cgroupfs writes when the bus
//! doesn't answer, then clear the breadcrumbs.
//!
//! It walks both kinds of state: the xattrs on cgroups (cgroup lifetime)
//! and the ledger (unit lifetime), so a service restarted after being
//! limited (xattrs gone, drop-in still there) is restored too.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use super::ledger::Ledger;
use super::props::{PropValue, restore_file, settle_unset, write_cgroupfs};
use super::systemd::Systemd;
use crate::cgroup::control;
use crate::cgroup::unit::Placement;
use crate::cgroup::xattr::{self, Crumbs};

/// What a restore did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Outcome {
  /// Restored fully, by name.
  pub restored: Vec<String>,

  /// Restored by direct cgroupfs writes because systemd didn't answer.
  /// Their runtime drop-ins still carry rgd's values, so the ledger entry
  /// is kept for the next restore.
  pub fell_back: Vec<String>,

  /// Not restored, with why.
  pub failed: Vec<String>,
}

impl Outcome {
  /// Fold `other` into this one.
  pub fn merge(&mut self, other: Outcome) {
    self.restored.extend(other.restored);
    self.fell_back.extend(other.fell_back);
    self.failed.extend(other.failed);
  }

  /// True when nothing failed or fell back.
  pub fn clean(&self) -> bool {
    self.fell_back.is_empty() && self.failed.is_empty()
  }
}

/// Everything a restore needs.
#[derive(Debug)]
pub struct Restorer<'a> {
  /// The user manager, if reachable.
  pub systemd: Option<&'a Systemd>,

  /// The ledger.
  pub ledger: &'a Ledger,

  /// The cgroup mount point.
  pub root: PathBuf,

  /// The user's manager, `…/user@UID.service`.
  pub manager: PathBuf,
}

/// Every cgroup under `dir`, `dir` included.
fn all_cgroups(dir: &Path) -> Vec<PathBuf> {
  let mut out = vec![dir.to_owned()];
  let mut i = 0;

  while i < out.len() {
    if let Ok(entries) = fs::read_dir(&out[i]) {
      for e in entries.flatten() {
        if e.file_type().is_ok_and(|t| t.is_dir()) {
          out.push(e.path());
        }
      }
    }

    i += 1;
  }

  out
}

/// The cgroup of unit `unit` under `manager`: the directory of that name.
/// Unit names are unique within a manager.
fn find_unit(manager: &Path, unit: &str) -> Option<PathBuf> {
  let mut stack = vec![manager.to_owned()];

  while let Some(dir) = stack.pop() {
    let Ok(entries) = std::fs::read_dir(&dir) else {
      continue;
    };

    for e in entries.flatten() {
      if !e.file_type().is_ok_and(|t| t.is_dir()) {
        continue;
      }

      if e.file_name().to_str() == Some(unit) {
        return Some(e.path());
      }

      stack.push(e.path());
    }
  }

  None
}

impl Restorer<'_> {
  /// The display name of `path`: its unit name or child cgroup name.
  fn name(&self, path: &Path) -> String {
    path
      .strip_prefix(&self.manager)
      .unwrap_or(path)
      .display()
      .to_string()
  }

  /// Set `props` on `unit` through systemd, then make the kernel agree
  /// where systemd leaves an unset property's files alone
  /// ([`settle_unset`]). `path`: the unit's cgroup, searched for under
  /// the manager when not given. Errors as text.
  async fn set_systemd(
    &self,
    unit: &str,
    path: Option<&Path>,
    props: &BTreeMap<String, PropValue>,
  ) -> Result<(), String> {
    let Some(sd) = self.systemd else {
      return Err("user manager not reachable".into());
    };
    let list: Vec<(String, PropValue)> =
      props.iter().map(|(k, v)| (k.clone(), v.clone())).collect();

    sd.put_back(unit, &list).await.map_err(|e| e.to_string())?;

    let found = match path {
      Some(p) => Some(p.to_owned()),
      None => find_unit(&self.manager, unit),
    };

    if let Some(p) = found {
      for (prop, value) in &list {
        settle_unset(&p, prop, value);
      }
    }

    Ok(())
  }

  /// Restore one cgroup that carries breadcrumbs.
  pub async fn restore_cgroup(&self, path: &Path) -> Outcome {
    let mut out = Outcome::default();
    let name = self.name(path);
    let crumbs = match Crumbs::read(path) {
      Ok(Some(c)) => c,
      Ok(None) => return out,
      Err(e) => {
        out.failed.push(format!("{name}: reading breadcrumbs: {e}"));

        return out;
      }
    };
    let placement = Placement::of(&self.root, path);
    let unit = placement.is_unit().then(|| placement.unit_name()).flatten();

    if crumbs.frozen {
      let thawed = match (&unit, self.systemd) {
        (Some(u), Some(sd)) => sd.thaw(u).await.is_ok(),
        _ => false,
      };

      if !thawed && let Err(e) = control::freeze(path, false) {
        out.failed.push(format!("{name}: thawing: {e}"));
      }
    }

    let mut fell_back = false;

    if !crumbs.props.is_empty() {
      let from_ledger = unit
        .as_deref()
        .and_then(|u| self.ledger.get(u).ok().flatten())
        .map(|e| e.props);
      let originals: BTreeMap<String, PropValue> = match from_ledger {
        Some(p) => p,
        None => crumbs
          .props
          .iter()
          .filter_map(|p| {
            let text = crumbs.orig.get(p)?;

            Some((p.clone(), PropValue::from_text(p, text)?))
          })
          .collect(),
      };
      let via_systemd = match &unit {
        Some(u) => self.set_systemd(u, Some(path), &originals).await,
        None => Err("not a unit".into()),
      };

      match via_systemd {
        Ok(()) => {
          if let Some(u) = &unit {
            let _ = self.ledger.remove(u);
          }
        }
        Err(why) => {
          fell_back = true;

          for (prop, value) in &originals {
            if let Err(e) = write_cgroupfs(path, prop, value) {
              out.failed.push(format!("{name}: {prop} ({why}): {e}"));
            }
          }
        }
      }
    }

    for file in &crumbs.cgfs {
      let orig = crumbs.orig.get(file).map(String::as_str).unwrap_or("");

      if let Err(e) = restore_file(path, file, orig) {
        out.failed.push(format!("{name}: {file}: {e}"));
      }
    }

    if let Err(e) = xattr::clear(path) {
      out
        .failed
        .push(format!("{name}: clearing breadcrumbs: {e}"));
    }

    if fell_back {
      out.fell_back.push(name);
    } else {
      out.restored.push(name);
    }

    out
  }

  /// Restore a unit from its ledger entry alone (its cgroup is gone or has
  /// no breadcrumbs: a restarted service, a baseline slice).
  pub async fn restore_unit(&self, unit: &str) -> Outcome {
    let mut out = Outcome::default();
    let Ok(Some(entry)) = self.ledger.get(unit) else {
      return out;
    };
    let Some(sd) = self.systemd else {
      out
        .failed
        .push(format!("{unit}: user manager not reachable"));

      return out;
    };

    match sd.load_state(unit).await.as_deref() {
      Ok("loaded") => match self.set_systemd(unit, None, &entry.props).await {
        Ok(()) => {
          let _ = self.ledger.remove(unit);

          out.restored.push(unit.to_owned());
        }
        Err(e) => out.failed.push(format!("{unit}: {e}")),
      },
      Ok(_) => {
        // Gone for good (a transient scope that exited): nothing applies.
        let _ = self.ledger.remove(unit);

        out.restored.push(format!("{unit} (gone)"));
      }
      Err(e) => out.failed.push(format!("{unit}: {e}")),
    }

    out
  }

  /// Restore everything: every cgroup under the user's manager with
  /// breadcrumbs, then every ledger entry left.
  pub async fn restore_all(&self) -> Outcome {
    let mut out = Outcome::default();

    for path in all_cgroups(&self.manager) {
      if xattr::has_state(&path) {
        out.merge(self.restore_cgroup(&path).await);
      }
    }

    for entry in self.ledger.list() {
      out.merge(self.restore_unit(&entry.unit).await);
    }

    out
  }
}
