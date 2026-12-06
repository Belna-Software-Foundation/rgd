// SPDX-License-Identifier: GPL-3.0-or-later
//! Which cgroups are systemd units, and which unit a cgroup belongs to.
//!
//! Worked out from the path alone, with no bus call:
//!
//! - slices contain units, so a unit-named directory under a slice is a
//!   unit;
//! - a service or scope can only have children through delegation, and
//!   those children aren't units (Konsole's `tab(PID).scope`, for one),
//!   even when they are named like one;
//! - the exception is a user manager (`user@UID.service`), whose delegated
//!   subtree is run by systemd again: its children are units.

use std::path::{Path, PathBuf};

/// Suffixes of unit types that get a cgroup.
const UNIT_SUFFIXES: [&str; 6] =
  [".slice", ".service", ".scope", ".socket", ".mount", ".swap"];

/// True when `name` is named like a unit that gets a cgroup.
fn unit_named(name: &str) -> bool {
  UNIT_SUFFIXES
    .iter()
    .any(|s| name.len() > s.len() && name.ends_with(s))
}

/// True when `name` is a user manager's unit, `user@UID.service`.
pub fn is_user_manager(name: &str) -> bool {
  name.starts_with("user@") && name.ends_with(".service")
}

/// Where a cgroup sits relative to the systemd units around it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placement {
  /// The cgroup itself.
  pub path: PathBuf,

  /// The nearest unit at or above it. `None` only for the hierarchy root
  /// and anything that doesn't look like systemd's tree.
  pub unit: Option<PathBuf>,
}

impl Placement {
  /// Work out the placement of `path`, an absolute path under `root` (the
  /// cgroup mount point).
  pub fn of(root: &Path, path: &Path) -> Placement {
    let Ok(rel) = path.strip_prefix(root) else {
      return Placement {
        path: path.to_owned(),
        unit: None,
      };
    };
    let mut cur = root.to_owned();
    let mut unit = None;

    for comp in rel.components() {
      let name = comp.as_os_str().to_string_lossy();

      if !unit_named(&name) {
        break;
      }

      cur.push(comp);
      unit = Some(cur.clone());

      if !name.ends_with(".slice") && !is_user_manager(&name) {
        break;
      }
    }

    Placement {
      path: path.to_owned(),
      unit,
    }
  }

  /// True when the cgroup is itself a unit.
  pub fn is_unit(&self) -> bool {
    self.unit.as_deref() == Some(&*self.path)
  }

  /// The nearest unit's name, such as `app-firefox-1234.scope`.
  pub fn unit_name(&self) -> Option<String> {
    let unit = self.unit.as_ref()?;

    Some(unit.file_name()?.to_string_lossy().into_owned())
  }
}

/// Undo systemd's unit name escaping: `\xNN` becomes the byte it encodes
/// (`\x2d` is `-`).
pub fn unescape(name: &str) -> String {
  let bytes = name.as_bytes();
  let mut out = Vec::with_capacity(bytes.len());
  let mut i = 0;

  while i < bytes.len() {
    let hex = bytes
      .get(i + 2..i + 4)
      .and_then(|h| std::str::from_utf8(h).ok())
      .and_then(|h| u8::from_str_radix(h, 16).ok());

    match hex {
      Some(b) if bytes[i] == b'\\' && bytes[i + 1] == b'x' => {
        out.push(b);
        i += 4;
      }
      _ => {
        out.push(bytes[i]);
        i += 1;
      }
    }
  }

  String::from_utf8_lossy(&out).into_owned()
}

/// Where an app comes from, as told by its unit name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppKind {
  /// An XDG app unit (`app-…`).
  App,

  /// A flatpak (`app-flatpak-…`).
  Flatpak,

  /// A snap (`snap.…`).
  Snap,

  /// Any other unit.
  Unit,
}

/// The app behind a unit, as far as its name tells.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppIdentity {
  /// The application ID (`org.kde.konsole`, `firefox`, `spotify.spotify`),
  /// when the name carries one.
  pub app_id: Option<String>,

  /// Where it comes from.
  pub kind: AppKind,
}

/// True when `s` looks like the random part systemd and launchers append
/// to app unit names: digits, or a long hex string.
fn is_random_suffix(s: &str) -> bool {
  !s.is_empty()
    && (s.bytes().all(|b| b.is_ascii_digit())
      || (s.len() >= 8 && s.bytes().all(|b| b.is_ascii_hexdigit())))
}

/// Strip a trailing random part, `-<random>` or `@<random>`, if there is
/// one.
fn strip_random(s: &str) -> &str {
  for sep in ['@', '-'] {
    if let Some((head, tail)) = s.rsplit_once(sep)
      && (is_random_suffix(tail) || (sep == '@' && !tail.contains('.')))
    {
      return head;
    }
  }

  s
}

/// Strip a trailing `-<uuid>` (36 characters, dashes at 8, 13, 18, 23),
/// as snapd appends to its scope names.
fn strip_uuid(s: &str) -> Option<&str> {
  let split = s.len().checked_sub(37)?;
  let (head, tail) = s.split_at(split);
  let uuid = tail.strip_prefix('-')?;
  let shaped = uuid.bytes().enumerate().all(|(i, b)| match i {
    8 | 13 | 18 | 23 => b == b'-',
    _ => b.is_ascii_hexdigit(),
  });

  shaped.then_some(head)
}

impl AppIdentity {
  /// Work out the app behind unit `unit`. Recognised forms:
  ///
  /// - `app[-<launcher>]-<id>[@<random>].service`,
  ///   `app[-<launcher>]-<id>-<random>.scope` (XDG);
  /// - `app-flatpak-<id>-<pid>.scope`;
  /// - `snap.<pkg>.<app>-<uuid>.scope` (the ID is `<pkg>.<app>`).
  pub fn of_unit(unit: &str) -> AppIdentity {
    let name = unescape(unit);
    let stem = name
      .rsplit_once('.')
      .filter(|(_, suffix)| matches!(*suffix, "service" | "scope"))
      .map(|(stem, _)| stem);
    let Some(stem) = stem else {
      return AppIdentity {
        app_id: None,
        kind: AppKind::Unit,
      };
    };

    if let Some(rest) = stem.strip_prefix("snap.") {
      let id = strip_uuid(rest).unwrap_or_else(|| strip_random(rest));

      return AppIdentity {
        app_id: Some(id.to_owned()),
        kind: AppKind::Snap,
      };
    }

    if let Some(rest) = stem.strip_prefix("app-flatpak-") {
      return AppIdentity {
        app_id: Some(strip_random(rest).to_owned()),
        kind: AppKind::Flatpak,
      };
    }

    let Some(rest) = stem.strip_prefix("app-") else {
      return AppIdentity {
        app_id: None,
        kind: AppKind::Unit,
      };
    };
    let id = strip_random(rest);

    // A launcher prefix (`app-gnome-…`, `app-kde-…`) has no dots and is
    // followed by a reverse-DNS ID that does.
    let id = match id.split_once('-') {
      Some((launcher, tail))
        if !launcher.contains('.') && tail.contains('.') =>
      {
        tail
      }
      _ => id,
    };

    AppIdentity {
      app_id: Some(id.to_owned()),
      kind: AppKind::App,
    }
  }

  /// A short fallback display name: the last part of a reverse-DNS ID
  /// (`konsole` for `org.kde.konsole`), the package of a snap, or the ID
  /// itself.
  pub fn short_name(&self) -> Option<String> {
    let id = self.app_id.as_deref()?;
    let name = match self.kind {
      AppKind::Snap => id.split('.').next().unwrap_or(id),
      _ if id.matches('.').count() >= 2 => id.rsplit('.').next().unwrap_or(id),
      _ => id,
    };

    Some(name.to_owned())
  }
}

/// Tests for unit detection.
#[cfg(test)]
mod tests {
  use super::*;

  /// The cgroup mount point used in tests.
  const ROOT: &str = "/sys/fs/cgroup";

  /// Path of the test user's manager.
  const UM: &str =
    "/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service";

  /// Placement of `rel` under the user manager.
  fn under_um(rel: &str) -> Placement {
    Placement::of(Path::new(ROOT), &Path::new(UM).join(rel))
  }

  /// An app scope directly under `app.slice` is a unit.
  #[test]
  fn app_scope_is_unit() {
    let p = under_um("app.slice/app-firefox-1234.scope");

    assert!(p.is_unit());
    assert_eq!(p.unit_name().unwrap(), "app-firefox-1234.scope");
  }

  /// Konsole's tab cgroups are children of its scope, not units, even
  /// though they're named like scopes.
  #[test]
  fn konsole_tab_is_not_unit() {
    let p =
      under_um("app.slice/app-org.kde.konsole-53064.scope/tab(53086).scope");

    assert!(!p.is_unit());
    assert_eq!(p.unit_name().unwrap(), "app-org.kde.konsole-53064.scope");
  }

  /// The user manager's own children are units again.
  #[test]
  fn user_manager_children_are_units() {
    let p = under_um("init.scope");

    assert!(p.is_unit());

    let um = Placement::of(Path::new(ROOT), Path::new(UM));

    assert!(um.is_unit());
    assert_eq!(um.unit_name().unwrap(), "user@1000.service");
  }

  /// A container's cgroups under a system service belong to the service.
  #[test]
  fn delegated_system_service() {
    let p = Placement::of(
      Path::new(ROOT),
      Path::new("/sys/fs/cgroup/system.slice/docker-abc.scope/init.scope"),
    );

    assert!(!p.is_unit());
    assert_eq!(p.unit_name().unwrap(), "docker-abc.scope");
  }

  /// Escapes decode.
  #[test]
  fn unescapes() {
    assert_eq!(
      unescape(r"app-geoclue\x2ddemo\x2dagent@autostart.service"),
      "app-geoclue-demo-agent@autostart.service"
    );
    assert_eq!(unescape(r"a\x"), r"a\x");
  }

  /// XDG app units, with and without launcher prefixes and random parts.
  #[test]
  fn app_ids() {
    let id = |u| AppIdentity::of_unit(u).app_id;

    assert_eq!(
      id("app-org.kde.konsole@04fdd40aa77543e8944d5f1f33b8a3ea.service"),
      Some("org.kde.konsole".into())
    );
    assert_eq!(
      id("app-org.kde.konsole-53064.scope"),
      Some("org.kde.konsole".into())
    );
    assert_eq!(
      id("app-com.microsoft.VSCode-59266.scope"),
      Some("com.microsoft.VSCode".into())
    );
    assert_eq!(
      id("app-gnome-org.gnome.Nautilus-1234.scope"),
      Some("org.gnome.Nautilus".into())
    );
    assert_eq!(id("app-firefox-1234.scope"), Some("firefox".into()));
    assert_eq!(
      id(r"app-geoclue\x2ddemo\x2dagent@autostart.service"),
      Some("geoclue-demo-agent".into())
    );
    assert_eq!(id("dbus.service"), None);
    assert_eq!(id("app.slice"), None);
  }

  /// Snaps and flatpaks.
  #[test]
  fn snap_and_flatpak() {
    let snap = AppIdentity::of_unit(
      "snap.firefox.firefox-0b3a9d2e-5c1f-4b7a-9e2d-8f6c1a2b3c4d.scope",
    );
    let flat =
      AppIdentity::of_unit("app-flatpak-com.spotify.Client-4242.scope");

    assert_eq!(snap.kind, AppKind::Snap);
    assert_eq!(snap.app_id.as_deref(), Some("firefox.firefox"));
    assert_eq!(snap.short_name().as_deref(), Some("firefox"));
    assert_eq!(flat.kind, AppKind::Flatpak);
    assert_eq!(flat.app_id.as_deref(), Some("com.spotify.Client"));
    assert_eq!(flat.short_name().as_deref(), Some("Client"));
  }

  /// A non-unit name under a slice has the slice as its unit; the root has
  /// none.
  #[test]
  fn odd_names_and_root() {
    let p = Placement::of(
      Path::new(ROOT),
      Path::new("/sys/fs/cgroup/system.slice/weird"),
    );

    assert_eq!(p.unit_name().unwrap(), "system.slice");
    assert_eq!(Placement::of(Path::new(ROOT), Path::new(ROOT)).unit, None);
  }
}
