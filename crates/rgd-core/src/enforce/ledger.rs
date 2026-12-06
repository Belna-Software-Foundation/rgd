// SPDX-License-Identifier: GPL-3.0-or-later
//! The ledger: unit-lifetime state, one JSON file per unit in
//! `$XDG_RUNTIME_DIR/rgd/ledger/`.
//!
//! A runtime drop-in belongs to the unit, not its cgroup: when a service
//! restarts, its cgroup (and the xattrs on it) is recreated, but the
//! drop-in still applies. The ledger records the original value of every
//! property rgd sets through systemd. It lives under `/run/user/UID`, as
//! the drop-ins do, so both go away together.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::props::PropValue;

/// One unit's ledger entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
  /// The unit's name.
  pub unit: String,

  /// When rgd first changed it, unix s.
  pub since: u64,

  /// Original value of every property rgd set.
  pub props: BTreeMap<String, PropValue>,
}

/// The ledger directory.
#[derive(Debug, Clone)]
pub struct Ledger {
  /// `…/rgd/ledger`.
  dir: PathBuf,
}

/// Current unix time, s.
pub fn unix_now() -> u64 {
  std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .map(|d| d.as_secs())
    .unwrap_or(0)
}

impl Ledger {
  /// The ledger at `dir`.
  pub fn at(dir: &Path) -> Self {
    Ledger {
      dir: dir.to_owned(),
    }
  }

  /// The ledger under `$XDG_RUNTIME_DIR` (or `/run/user/UID`).
  pub fn default_location() -> io::Result<Self> {
    let runtime = std::env::var_os("XDG_RUNTIME_DIR")
      .map(PathBuf::from)
      .ok_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, "XDG_RUNTIME_DIR is not set")
      })?;

    Ok(Ledger::at(&runtime.join("rgd").join("ledger")))
  }

  /// The ledger directory.
  pub fn dir(&self) -> &Path {
    &self.dir
  }

  /// The file for `unit`. Unit names can't contain `/`, so they make safe
  /// file names as they are.
  fn file(&self, unit: &str) -> PathBuf {
    self.dir.join(format!("{unit}.json"))
  }

  /// The entry for `unit`, if any.
  pub fn get(&self, unit: &str) -> io::Result<Option<Entry>> {
    match fs::read_to_string(self.file(unit)) {
      Ok(s) => serde_json::from_str(&s).map(Some).map_err(io::Error::other),
      Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
      Err(e) => Err(e),
    }
  }

  /// Write `entry`, atomically.
  pub fn put(&self, entry: &Entry) -> io::Result<()> {
    fs::create_dir_all(&self.dir)?;

    let path = self.file(&entry.unit);
    let tmp = path.with_extension("json.tmp");
    let json = serde_json::to_string_pretty(entry).map_err(io::Error::other)?;

    fs::write(&tmp, json)?;
    fs::rename(&tmp, &path)
  }

  /// Record `orig` as the original of `prop` on `unit`, unless an original
  /// is already recorded (the first one is the real one).
  pub fn record(
    &self,
    unit: &str,
    prop: &str,
    orig: &PropValue,
  ) -> io::Result<()> {
    let mut entry = self.get(unit)?.unwrap_or_else(|| Entry {
      unit: unit.to_owned(),
      since: unix_now(),
      props: BTreeMap::new(),
    });

    if entry.props.contains_key(prop) {
      return Ok(());
    }

    entry.props.insert(prop.to_owned(), orig.clone());

    self.put(&entry)
  }

  /// Remove `unit`'s entry; a missing one is fine.
  pub fn remove(&self, unit: &str) -> io::Result<()> {
    match fs::remove_file(self.file(unit)) {
      Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
      other => other,
    }
  }

  /// Every entry. Unreadable files are skipped.
  pub fn list(&self) -> Vec<Entry> {
    let Ok(dir) = fs::read_dir(&self.dir) else {
      return Vec::new();
    };
    let mut out: Vec<Entry> = dir
      .flatten()
      .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
      .filter_map(|e| fs::read_to_string(e.path()).ok())
      .filter_map(|s| serde_json::from_str(&s).ok())
      .collect();

    out.sort_by(|a, b| a.unit.cmp(&b.unit));

    out
  }
}

/// Ledger tests, in a scratch directory.
#[cfg(test)]
mod tests {
  use super::*;

  /// A fresh scratch ledger.
  fn scratch(name: &str) -> Ledger {
    let dir = std::env::temp_dir()
      .join(format!("rgd-ledger-test-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);

    Ledger::at(&dir)
  }

  /// The first original wins; later records don't overwrite it.
  #[test]
  fn first_original_wins() {
    let l = scratch("first");

    l.record("a.scope", "CPUWeight", &PropValue::U64(100))
      .unwrap();
    l.record("a.scope", "CPUWeight", &PropValue::U64(20))
      .unwrap();
    l.record("a.scope", "MemoryHigh", &PropValue::U64(5))
      .unwrap();

    let e = l.get("a.scope").unwrap().unwrap();

    assert_eq!(e.props["CPUWeight"], PropValue::U64(100));
    assert_eq!(e.props.len(), 2);

    let _ = fs::remove_dir_all(l.dir());
  }

  /// Entries list, and removal is idempotent.
  #[test]
  fn list_and_remove() {
    let l = scratch("list");

    l.record("b.service", "IOWeight", &PropValue::U64(1))
      .unwrap();
    l.record("a.slice", "MemoryLow", &PropValue::U64(0))
      .unwrap();

    let units: Vec<String> = l.list().into_iter().map(|e| e.unit).collect();

    assert_eq!(units, ["a.slice", "b.service"]);

    l.remove("a.slice").unwrap();
    l.remove("a.slice").unwrap();

    assert_eq!(l.list().len(), 1);

    let _ = fs::remove_dir_all(l.dir());
  }
}
