// SPDX-License-Identifier: GPL-3.0-or-later
//! Breadcrumbs: rgd's state for a cgroup, kept in `user.rgd.*` extended
//! attributes on the cgroup itself, so it dies with the cgroup.
//!
//! Schema version 1:
//!
//! | Key | Value |
//! |---|---|
//! | `user.rgd.v` | `1` |
//! | `user.rgd.level.{cpu,memory,io}` | `0`–`6` |
//! | `user.rgd.applied_at` | unix time, s |
//! | `user.rgd.props` | systemd properties set, comma-separated |
//! | `user.rgd.cgfs` | cgroupfs files written, comma-separated |
//! | `user.rgd.orig` | `name=value;…`, originals of all of the above |
//! | `user.rgd.basis.{cpu,memory,io}` | usage captured at entry |
//! | `user.rgd.frozen` | `1` if rgd froze it |
//! | `user.rgd.stable_level.{cpu,memory,io}` | hysteresis memory |
//! | `user.rgd.preference` | user-set: `intentional` or `omit` |
//! | `user.rgd.allow_kill` | user-set: `1` |

use std::collections::BTreeMap;
use std::io;
use std::path::Path;

use crate::psi::Resource;

/// Prefix of every rgd attribute.
pub const PREFIX: &str = "user.rgd.";

/// Schema version written to `user.rgd.v`.
pub const VERSION: u32 = 1;

/// Attributes the user sets, which rgd reads but never clears.
const USER_SET: [&str; 2] = ["user.rgd.preference", "user.rgd.allow_kill"];

/// Read attribute `name` as a string.
pub fn get(path: &Path, name: &str) -> io::Result<Option<String>> {
  Ok(
    xattr::get(path, name)?
      .map(|v| String::from_utf8_lossy(&v).trim().to_owned()),
  )
}

/// Write attribute `name`.
pub fn set(path: &Path, name: &str, value: &str) -> io::Result<()> {
  xattr::set(path, name, value.as_bytes())
}

/// Remove attribute `name`; a missing one is fine.
pub fn remove(path: &Path, name: &str) -> io::Result<()> {
  match xattr::remove(path, name) {
    // ENODATA (61): there was nothing to remove.
    Err(e) if e.raw_os_error() == Some(61) => Ok(()),
    other => other,
  }
}

/// Names of the rgd attributes on `path`.
pub fn names(path: &Path) -> io::Result<Vec<String>> {
  Ok(
    xattr::list(path)?
      .filter_map(|n| n.into_string().ok())
      .filter(|n| n.starts_with(PREFIX))
      .collect(),
  )
}

/// True when `path` carries rgd state (`user.rgd.v`).
pub fn has_state(path: &Path) -> bool {
  matches!(get(path, "user.rgd.v"), Ok(Some(_)))
}

/// Remove every rgd attribute rgd wrote, keeping the user-set ones.
pub fn clear(path: &Path) -> io::Result<()> {
  for n in names(path)? {
    if !USER_SET.contains(&n.as_str()) {
      remove(path, &n)?;
    }
  }

  Ok(())
}

/// A user's standing preference for a cgroup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Preference {
  /// Cap every ladder at L1.
  Intentional,

  /// Never touch.
  Omit,
}

impl Preference {
  /// Parse `intentional` or `omit`.
  pub fn parse(s: &str) -> Option<Self> {
    match s {
      "intentional" => Some(Preference::Intentional),
      "omit" => Some(Preference::Omit),
      _ => None,
    }
  }

  /// The keyword.
  pub fn as_str(self) -> &'static str {
    match self {
      Preference::Intentional => "intentional",
      Preference::Omit => "omit",
    }
  }
}

/// The preference set on `path` by xattr: `user.rgd.preference`, or oomd's
/// `user.oomd_omit` (omit) and `user.oomd_avoid` (intentional).
pub fn preference(path: &Path) -> Option<Preference> {
  if let Ok(Some(p)) = get(path, "user.rgd.preference") {
    return Preference::parse(&p);
  }

  let flag = |n| matches!(get(path, n), Ok(Some(v)) if v == "1");

  if flag("user.oomd_omit") {
    return Some(Preference::Omit);
  }

  flag("user.oomd_avoid").then_some(Preference::Intentional)
}

/// True when the user allowed killing `path` (`user.rgd.allow_kill=1`).
pub fn allow_kill(path: &Path) -> bool {
  matches!(get(path, "user.rgd.allow_kill"), Ok(Some(v)) if v == "1")
}

/// Escape `;`, `=`, `%` and newlines in an original value.
fn escape(v: &str) -> String {
  let mut out = String::with_capacity(v.len());

  for c in v.chars() {
    match c {
      '%' => out.push_str("%25"),
      ';' => out.push_str("%3B"),
      '=' => out.push_str("%3D"),
      '\n' => out.push_str("%0A"),
      c => out.push(c),
    }
  }

  out
}

/// Undo [`escape`].
fn unescape(v: &str) -> String {
  v.replace("%0A", "\n")
    .replace("%3D", "=")
    .replace("%3B", ";")
    .replace("%25", "%")
}

/// Encode originals as `name=value;…`.
pub fn encode_orig(orig: &BTreeMap<String, String>) -> String {
  orig
    .iter()
    .map(|(k, v)| format!("{}={}", escape(k), escape(v)))
    .collect::<Vec<_>>()
    .join(";")
}

/// Decode `name=value;…`.
pub fn decode_orig(s: &str) -> BTreeMap<String, String> {
  s.split(';')
    .filter(|p| !p.is_empty())
    .filter_map(|p| p.split_once('='))
    .map(|(k, v)| (unescape(k), unescape(v)))
    .collect()
}

/// Everything rgd records about one cgroup.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Crumbs {
  /// Ladder level per resource, in [`Resource::ALL`] order.
  pub level: [u8; 3],

  /// When the last change was applied, unix s.
  pub applied_at: u64,

  /// systemd properties rgd set.
  pub props: Vec<String>,

  /// cgroupfs files rgd wrote directly.
  pub cgfs: Vec<String>,

  /// Original value of every property and file above.
  pub orig: BTreeMap<String, String>,

  /// Usage captured at entry, per resource.
  pub basis: [Option<String>; 3],

  /// rgd froze the cgroup.
  pub frozen: bool,

  /// Hysteresis memory per resource.
  pub stable_level: [Option<u8>; 3],
}

/// `a,b,c` from a list, empty for none.
fn join(v: &[String]) -> String {
  v.join(",")
}

/// A list from `a,b,c`.
fn split(s: Option<String>) -> Vec<String> {
  s.map(|s| {
    s.split(',')
      .filter(|x| !x.is_empty())
      .map(str::to_owned)
      .collect()
  })
  .unwrap_or_default()
}

impl Crumbs {
  /// Read the breadcrumbs on `path`; `None` when it has none.
  pub fn read(path: &Path) -> io::Result<Option<Crumbs>> {
    if get(path, "user.rgd.v")?.is_none() {
      return Ok(None);
    }

    let mut c = Crumbs {
      applied_at: get(path, "user.rgd.applied_at")?
        .and_then(|v| v.parse().ok())
        .unwrap_or(0),
      props: split(get(path, "user.rgd.props")?),
      cgfs: split(get(path, "user.rgd.cgfs")?),
      orig: get(path, "user.rgd.orig")?
        .map(|s| decode_orig(&s))
        .unwrap_or_default(),
      frozen: get(path, "user.rgd.frozen")?.as_deref() == Some("1"),
      ..Crumbs::default()
    };

    for r in Resource::ALL {
      let i = r.index();
      let n = r.as_str();

      c.level[i] = get(path, &format!("{PREFIX}level.{n}"))?
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
      c.basis[i] = get(path, &format!("{PREFIX}basis.{n}"))?;
      c.stable_level[i] = get(path, &format!("{PREFIX}stable_level.{n}"))?
        .and_then(|v| v.parse().ok());
    }

    Ok(Some(c))
  }

  /// Write these breadcrumbs to `path`, replacing whatever rgd had there.
  pub fn write(&self, path: &Path) -> io::Result<()> {
    set(path, "user.rgd.v", &VERSION.to_string())?;
    set(path, "user.rgd.applied_at", &self.applied_at.to_string())?;
    set(path, "user.rgd.props", &join(&self.props))?;
    set(path, "user.rgd.cgfs", &join(&self.cgfs))?;
    set(path, "user.rgd.orig", &encode_orig(&self.orig))?;

    if self.frozen {
      set(path, "user.rgd.frozen", "1")?;
    } else {
      remove(path, "user.rgd.frozen")?;
    }

    for r in Resource::ALL {
      let i = r.index();
      let n = r.as_str();

      set(
        path,
        &format!("{PREFIX}level.{n}"),
        &self.level[i].to_string(),
      )?;

      match &self.basis[i] {
        Some(b) => set(path, &format!("{PREFIX}basis.{n}"), b)?,
        None => remove(path, &format!("{PREFIX}basis.{n}"))?,
      }

      match self.stable_level[i] {
        Some(l) => {
          set(path, &format!("{PREFIX}stable_level.{n}"), &l.to_string())?
        }
        None => remove(path, &format!("{PREFIX}stable_level.{n}"))?,
      }
    }

    Ok(())
  }
}

/// Breadcrumb tests.
#[cfg(test)]
mod tests {
  use super::*;

  /// Originals round-trip, separators and newlines included.
  #[test]
  fn orig_round_trip() {
    let mut m = BTreeMap::new();

    m.insert("CPUWeight".to_owned(), "18446744073709551615".to_owned());
    m.insert(
      "io.max".to_owned(),
      "259:0 rbps=1 wbps=max\n8:0 a=b;c%".to_owned(),
    );

    let enc = encode_orig(&m);

    assert!(!enc.contains('\n'));
    assert_eq!(decode_orig(&enc), m);
    assert!(decode_orig("").is_empty());
  }

  /// Preferences parse; anything else doesn't.
  #[test]
  fn preferences() {
    assert_eq!(Preference::parse("omit"), Some(Preference::Omit));
    assert_eq!(
      Preference::parse("intentional"),
      Some(Preference::Intentional)
    );
    assert_eq!(Preference::parse("never"), None);
  }
}
