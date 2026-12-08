// SPDX-License-Identifier: GPL-3.0-or-later
//! The core dump size check.
//!
//! systemd-coredump writes a crashed process's whole memory to disk and
//! then compresses it, as a root service in `system.slice`. rgd cannot
//! act on it, and the crashed process keeps its memory until the dump
//! ends. So the only protection is static: a cap on the dump's size in
//! `coredump.conf`, shipped as a packaged drop-in. This module reads the
//! configuration so the startup report can say whether a cap is in place.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// systemd's default `ProcessSizeMax` and `ExternalSizeMax` on 64-bit.
pub const DEFAULT_MAX: u64 = 32 << 30;

/// systemd's default `JournalSizeMax`.
pub const DEFAULT_JOURNAL_MAX: u64 = 767 << 20;

/// The cap rgd's drop-in sets, bytes. A larger one is never reported as
/// too large, however little RAM there is.
pub const SHIPPED_MAX: u64 = 1 << 30;

/// The directories systemd reads configuration from, lowest priority
/// first, relative to the root.
const CONF_DIRS: [&str; 4] = [
  "usr/lib/systemd",
  "usr/local/lib/systemd",
  "run/systemd",
  "etc/systemd",
];

/// Where systemd-coredump keeps cores: `Storage=`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Storage {
  /// Not kept. A core is still written for processing.
  None,

  /// In `/var/lib/systemd/coredump/` (the default).
  #[default]
  External,

  /// In the journal.
  Journal,
}

/// The `[Coredump]` settings that bound how much of a core is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Conf {
  /// `Storage=`.
  pub storage: Storage,

  /// `ProcessSizeMax=`, bytes.
  pub process_max: u64,

  /// `ExternalSizeMax=`, bytes.
  pub external_max: u64,

  /// `JournalSizeMax=`, bytes.
  pub journal_max: u64,
}

impl Default for Conf {
  fn default() -> Self {
    Self {
      storage: Storage::default(),
      process_max: DEFAULT_MAX,
      external_max: DEFAULT_MAX,
      journal_max: DEFAULT_JOURNAL_MAX,
    }
  }
}

impl Conf {
  /// Apply one configuration file's text over these settings. Lines that
  /// don't parse are skipped, as systemd skips them.
  pub fn apply(&mut self, text: &str) {
    let mut in_section = false;

    for line in text.lines().map(str::trim) {
      if line.starts_with('[') {
        in_section = line == "[Coredump]";

        continue;
      }

      let Some((k, v)) = line.split_once('=') else {
        continue;
      };

      if !in_section {
        continue;
      }

      let v = v.trim();

      match k.trim() {
        "Storage" => match v {
          "none" => self.storage = Storage::None,
          "external" => self.storage = Storage::External,
          "journal" => self.storage = Storage::Journal,
          _ => {}
        },
        "ProcessSizeMax" => set(&mut self.process_max, v),
        "ExternalSizeMax" => set(&mut self.external_max, v),
        "JournalSizeMax" => set(&mut self.journal_max, v),
        _ => {}
      }
    }
  }

  /// The most systemd-coredump writes for one crash, bytes: the larger of
  /// what it processes and what it stores. 0 means nothing is written.
  pub fn max_bytes(&self) -> u64 {
    let stored = match self.storage {
      Storage::None => 0,
      Storage::External => self.external_max,
      Storage::Journal => self.journal_max,
    };

    self.process_max.max(stored)
  }
}

/// Set `slot` to the size in `v`, if it parses.
fn set(slot: &mut u64, v: &str) {
  if let Some(n) = parse_size(v) {
    *slot = n;
  }
}

/// A size as `coredump.conf` writes it: bytes, with an optional suffix to
/// the base of 1024 (`B`, `K`, `M`, `G`, `T`, `P`, `E`), or `infinity`.
pub fn parse_size(s: &str) -> Option<u64> {
  let s = s.trim();

  if s == "infinity" {
    return Some(u64::MAX);
  }

  let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
  let (num, unit) = s.split_at(split);
  let n: u64 = num.parse().ok()?;
  let shift = match unit.trim() {
    "" | "B" => 0,
    "K" => 10,
    "M" => 20,
    "G" => 30,
    "T" => 40,
    "P" => 50,
    "E" => 60,
    _ => return None,
  };

  n.checked_mul(1u64 << shift)
}

/// The files systemd-coredump reads under `root` (`/` outside tests), in
/// the order it applies them: the first `coredump.conf` found, then the
/// drop-ins by file name, where a name in `/etc` replaces the same name in
/// `/run`, and that one in `/usr`.
pub fn conf_files(root: &Path) -> Vec<PathBuf> {
  let mut main = None;
  let mut dropins = BTreeMap::new();

  for dir in CONF_DIRS.map(|d| root.join(d)) {
    let file = dir.join("coredump.conf");

    if file.is_file() {
      main = Some(file);
    }

    let Ok(rd) = fs::read_dir(dir.join("coredump.conf.d")) else {
      continue;
    };

    for entry in rd.flatten() {
      let path = entry.path();

      if path.extension().is_some_and(|x| x == "conf") {
        dropins.insert(entry.file_name(), path);
      }
    }
  }

  main.into_iter().chain(dropins.into_values()).collect()
}

/// The configuration in effect under `root` (`/` outside tests).
pub fn configured(root: &Path) -> Conf {
  let mut conf = Conf::default();

  for text in conf_files(root)
    .iter()
    .filter_map(|p| fs::read_to_string(p).ok())
  {
    conf.apply(&text);
  }

  conf
}

/// True when the kernel hands core dumps to systemd-coredump, from the
/// text of `/proc/sys/kernel/core_pattern`.
pub fn handled_by_systemd(core_pattern: &str) -> bool {
  let p = core_pattern.trim();

  p.starts_with('|') && p.contains("systemd-coredump")
}

/// True when a dump of `max` bytes is large enough to stall a machine
/// with `ram` bytes of memory: over a quarter of RAM, and over the cap
/// rgd ships.
pub fn too_large(max: u64, ram: u64) -> bool {
  max > (ram / 4).max(SHIPPED_MAX)
}

/// Core dump check tests.
#[cfg(test)]
mod tests {
  use super::*;

  /// The drop-in rgd ships.
  const SHIPPED: &str =
    include_str!("../../../../contrib/systemd/coredump.conf.d/50-rgd.conf");

  /// 16 GiB, a typical desktop.
  const RAM: u64 = 16 << 30;

  /// Sizes take 1024-based suffixes and `infinity`; junk is refused.
  #[test]
  fn sizes() {
    assert_eq!(parse_size("0"), Some(0));
    assert_eq!(parse_size("4096"), Some(4096));
    assert_eq!(parse_size("767M"), Some(767 << 20));
    assert_eq!(parse_size(" 32G "), Some(32 << 30));
    assert_eq!(parse_size("infinity"), Some(u64::MAX));
    assert_eq!(parse_size("1.5G"), None);
    assert_eq!(parse_size("G"), None);
    assert_eq!(parse_size("99E"), None);
  }

  /// The stock file is all comments: systemd's defaults, which are too
  /// large for any desktop.
  #[test]
  fn stock_is_uncapped() {
    let mut conf = Conf::default();

    conf.apply("[Coredump]\n#Storage=external\n#ProcessSizeMax=32G\n");

    assert_eq!(conf, Conf::default());
    assert_eq!(conf.max_bytes(), 32 << 30);
    assert!(too_large(conf.max_bytes(), RAM));
  }

  /// rgd's drop-in caps both limits at `SHIPPED_MAX`, which is never
  /// reported, even on a machine with little RAM.
  #[test]
  fn shipped_dropin_caps() {
    let mut conf = Conf::default();

    conf.apply(SHIPPED);

    assert_eq!(conf.process_max, SHIPPED_MAX);
    assert_eq!(conf.external_max, SHIPPED_MAX);
    assert_eq!(conf.max_bytes(), SHIPPED_MAX);
    assert!(!too_large(conf.max_bytes(), RAM));
    assert!(!too_large(conf.max_bytes(), 2 << 30));
  }

  /// Both limits count: lowering only one leaves the dump as large as
  /// the other. Settings outside `[Coredump]` are ignored.
  #[test]
  fn larger_limit_wins() {
    let mut conf = Conf::default();

    conf.apply("[Other]\nProcessSizeMax=1G\n[Coredump]\nExternalSizeMax=1G\n");

    assert_eq!(conf.process_max, DEFAULT_MAX);
    assert_eq!(conf.max_bytes(), DEFAULT_MAX);
  }

  /// `Storage=` picks which storage limit applies, and `Storage=none`
  /// with `ProcessSizeMax=0` writes nothing.
  #[test]
  fn storage() {
    let mut conf = Conf::default();

    conf.apply("[Coredump]\nStorage=journal\nProcessSizeMax=256M\n");

    assert_eq!(conf.max_bytes(), DEFAULT_JOURNAL_MAX);

    conf.apply("[Coredump]\nStorage=none\n");

    assert_eq!(conf.max_bytes(), 256 << 20);

    conf.apply("[Coredump]\nProcessSizeMax=0\n");

    assert_eq!(conf.max_bytes(), 0);
  }

  /// A quarter of RAM is the line, with the shipped cap as its floor.
  #[test]
  fn threshold() {
    assert!(!too_large(4 << 30, RAM));
    assert!(too_large((4 << 30) + 1, RAM));
    assert!(!too_large(2 << 30, RAM));
    assert!(too_large(2 << 30, 4 << 30));
  }

  /// Only a pipe to systemd-coredump counts.
  #[test]
  fn handler() {
    let sd = "|/usr/lib/systemd/systemd-coredump %P %u %g %s %t %c %h\n";

    assert!(handled_by_systemd(sd));
    assert!(!handled_by_systemd("|/usr/share/apport/apport -p%p\n"));
    assert!(!handled_by_systemd("core\n"));
  }

  /// Drop-ins apply after the main file in name order, and a name in
  /// `/etc` replaces the same name in `/usr`: a later drop-in raises the
  /// cap, and an empty file of the same name masks rgd's.
  #[test]
  fn file_order() {
    let root =
      std::env::temp_dir().join(format!("rgd-cd-{}", std::process::id()));
    let usr = root.join("usr/lib/systemd/coredump.conf.d");
    let etc = root.join("etc/systemd/coredump.conf.d");
    let _ = fs::remove_dir_all(&root);

    fs::create_dir_all(&usr).unwrap();
    fs::create_dir_all(&etc).unwrap();
    fs::write(
      root.join("etc/systemd/coredump.conf"),
      "[Coredump]\nProcessSizeMax=8G\nExternalSizeMax=8G\n",
    )
    .unwrap();
    fs::write(usr.join("50-rgd.conf"), SHIPPED).unwrap();
    fs::write(usr.join("70-other.conf"), "[Coredump]\nStorage=none\n").unwrap();

    let capped = configured(&root);

    fs::write(etc.join("60-local.conf"), "[Coredump]\nProcessSizeMax=4G\n")
      .unwrap();

    let raised = configured(&root);

    fs::write(etc.join("50-rgd.conf"), "").unwrap();

    let masked = configured(&root);
    let names: Vec<String> = conf_files(&root)
      .iter()
      .map(|p| p.strip_prefix(&root).unwrap().display().to_string())
      .collect();

    fs::remove_dir_all(&root).unwrap();

    assert_eq!(capped.max_bytes(), SHIPPED_MAX);
    assert_eq!(capped.storage, Storage::None);

    assert_eq!(raised.max_bytes(), 4 << 30);

    assert_eq!(masked.external_max, 8 << 30);
    assert_eq!(masked.max_bytes(), 4 << 30);

    assert_eq!(
      names,
      [
        "etc/systemd/coredump.conf",
        "etc/systemd/coredump.conf.d/50-rgd.conf",
        "etc/systemd/coredump.conf.d/60-local.conf",
        "usr/lib/systemd/coredump.conf.d/70-other.conf",
      ]
    );
  }
}
