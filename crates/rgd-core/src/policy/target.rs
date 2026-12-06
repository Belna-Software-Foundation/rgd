// SPDX-License-Identifier: GPL-3.0-or-later
//! From a leaf cgroup to what rgd may act on: whether it's in reach at
//! all, and the enforcement target if it is.
//!
//! Attribution covers the whole tree; enforcement only the configured
//! slices of the user's own manager. A consumer out of reach is reported
//! as such, and nobody else is blamed in its place.

use std::path::{Path, PathBuf};

use crate::cgroup::Placement;
use crate::psi::Resource;

/// Whether rgd may act on a cgroup, and if not, why not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
  /// In one of the enforcement slices of the user's own manager.
  Enforceable,

  /// Part of the session (`session.slice`, `init.scope`) or rgd itself.
  Protected,

  /// In the user's own manager, but outside the enforcement slices.
  NotEnforced,

  /// Another user's.
  OtherUser,

  /// The user's own, but outside the user manager (a logind session
  /// scope, for example).
  OutsideManager,

  /// A system service, under `system.slice`.
  System,

  /// A VM or container, under `machine.slice`.
  Machine,

  /// Anywhere else (the root's own mounts and `init.scope`).
  Elsewhere,
}

impl Reach {
  /// Short description for log lines.
  pub fn describe(self) -> &'static str {
    match self {
      Reach::Enforceable => "in reach",
      Reach::Protected => "protected",
      Reach::NotEnforced => "outside the enforcement slices",
      Reach::OtherUser => "another user's",
      Reach::OutsideManager => "outside the user manager",
      Reach::System => "system service",
      Reach::Machine => "VM or container",
      Reach::Elsewhere => "outside any user",
    }
  }

  /// Keyword for JSON logs.
  pub fn as_str(self) -> &'static str {
    match self {
      Reach::Enforceable => "enforceable",
      Reach::Protected => "protected",
      Reach::NotEnforced => "not_enforced",
      Reach::OtherUser => "other_user",
      Reach::OutsideManager => "outside_manager",
      Reach::System => "system",
      Reach::Machine => "machine",
      Reach::Elsewhere => "elsewhere",
    }
  }
}

/// How a target would be acted on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
  /// Unit properties through the user manager.
  Systemd,

  /// Direct writes to the cgroup's control files.
  Cgroupfs,
}

impl Via {
  /// Keyword for logs.
  pub fn as_str(self) -> &'static str {
    match self {
      Via::Systemd => "systemd",
      Via::Cgroupfs => "cgroupfs",
    }
  }
}

/// What enforcement would act on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
  /// The cgroup.
  pub path: PathBuf,

  /// Its last path component: a unit name, or a child cgroup's name.
  pub name: String,

  /// How.
  pub via: Via,
}

/// The control file a resource's absolute limit is written to.
pub fn control_file(r: Resource) -> &'static str {
  match r {
    Resource::Cpu => "cpu.max",
    Resource::Memory => "memory.high",
    Resource::Io => "io.max",
  }
}

/// What rgd may touch: the user's manager, the slices it enforces in, and
/// its own cgroup.
#[derive(Debug, Clone)]
pub struct Domain {
  /// The cgroup mount point.
  root: PathBuf,

  /// The user's manager, `…/user@UID.service`.
  manager: PathBuf,

  /// Names of the enforcement slices, children of `manager`.
  slices: Vec<String>,

  /// rgd's own cgroup, never a candidate.
  own: PathBuf,
}

impl Domain {
  /// A domain for `manager` that enforces in `slices`, with rgd living in
  /// `own`.
  pub fn new(
    root: &Path,
    manager: &Path,
    slices: &[String],
    own: &Path,
  ) -> Self {
    Domain {
      root: root.to_owned(),
      manager: manager.to_owned(),
      slices: slices.to_vec(),
      own: own.to_owned(),
    }
  }

  /// The cgroup mount point.
  pub fn root(&self) -> &Path {
    &self.root
  }

  /// Whether rgd may act on `path`.
  pub fn reach(&self, path: &Path) -> Reach {
    if path.starts_with(&self.own) {
      return Reach::Protected;
    }

    if let Ok(rel) = path.strip_prefix(&self.manager) {
      let first = rel.components().next();
      let Some(first) = first.map(|c| c.as_os_str().to_string_lossy()) else {
        return Reach::NotEnforced;
      };

      if self.slices.iter().any(|s| *s == first) {
        return Reach::Enforceable;
      }

      if first == "session.slice" || first == "init.scope" {
        return Reach::Protected;
      }

      return Reach::NotEnforced;
    }

    let own_user_slice = self.manager.parent();

    if own_user_slice.is_some_and(|s| path.starts_with(s)) {
      return Reach::OutsideManager;
    }

    let rel = path.strip_prefix(&self.root).unwrap_or(path);
    let first = rel.components().next();

    match first.map(|c| c.as_os_str().to_string_lossy()).as_deref() {
      Some("user.slice") => Reach::OtherUser,
      Some("system.slice") => Reach::System,
      Some("machine.slice") => Reach::Machine,
      _ => Reach::Elsewhere,
    }
  }

  /// A short display path: relative to the user's manager when inside it,
  /// otherwise relative to the mount point.
  pub fn short(&self, path: &Path) -> String {
    path
      .strip_prefix(&self.manager)
      .or_else(|_| path.strip_prefix(&self.root))
      .unwrap_or(path)
      .display()
      .to_string()
  }

  /// The enforcement target for `leaf` on resource `r`:
  ///
  /// - the leaf itself, through systemd, if it is a unit;
  /// - the leaf, through cgroupfs, if it isn't a unit but has `r`'s control
  ///   file;
  /// - otherwise the nearest unit above it, through systemd.
  ///
  /// `None` when there's no unit to fall back to.
  pub fn target(&self, leaf: &Path, r: Resource) -> Option<Target> {
    let placement = Placement::of(&self.root, leaf);

    if !placement.is_unit() && leaf.join(control_file(r)).exists() {
      return Some(Target {
        path: leaf.to_owned(),
        name: file_name(leaf),
        via: Via::Cgroupfs,
      });
    }

    let unit = placement.unit?;

    Some(Target {
      name: file_name(&unit),
      path: unit,
      via: Via::Systemd,
    })
  }
}

/// The last component of `p`, as a string.
fn file_name(p: &Path) -> String {
  p.file_name()
    .map(|n| n.to_string_lossy().into_owned())
    .unwrap_or_default()
}

/// Tests for reach and target resolution.
#[cfg(test)]
mod tests {
  use super::*;

  /// The cgroup mount point used in tests.
  const ROOT: &str = "/sys/fs/cgroup";

  /// The test user's manager.
  const UM: &str =
    "/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service";

  /// A domain with the default enforcement slices, rgd in session.slice.
  fn domain() -> Domain {
    Domain::new(
      Path::new(ROOT),
      Path::new(UM),
      &["app.slice".to_owned(), "background.slice".to_owned()],
      &Path::new(UM).join("session.slice/rgd.service"),
    )
  }

  /// Reach of `p`, absolute.
  fn reach(p: &str) -> Reach {
    domain().reach(Path::new(p))
  }

  /// Apps and background services of the user's manager are in reach;
  /// the session and rgd itself are protected.
  #[test]
  fn own_manager() {
    let um = Path::new(UM);
    let d = domain();

    assert_eq!(
      d.reach(&um.join("app.slice/app-x.scope")),
      Reach::Enforceable
    );
    assert_eq!(
      d.reach(&um.join("background.slice/b.service")),
      Reach::Enforceable
    );
    assert_eq!(
      d.reach(&um.join("session.slice/plasma-plasmashell.service")),
      Reach::Protected
    );
    assert_eq!(d.reach(&um.join("init.scope")), Reach::Protected);
    assert_eq!(
      d.reach(&um.join("session.slice/rgd.service")),
      Reach::Protected
    );
    assert_eq!(
      d.reach(&um.join("other.slice/x.service")),
      Reach::NotEnforced
    );
  }

  /// Everything outside the user's manager is out of reach, by kind.
  #[test]
  fn outside() {
    assert_eq!(
      reach("/sys/fs/cgroup/system.slice/fio.service"),
      Reach::System
    );
    assert_eq!(
      reach("/sys/fs/cgroup/machine.slice/machine-vm.scope"),
      Reach::Machine
    );
    assert_eq!(
      reach(
        "/sys/fs/cgroup/user.slice/user-1001.slice/user@1001.service/\
         app.slice/x.scope"
      ),
      Reach::OtherUser
    );
    assert_eq!(
      reach("/sys/fs/cgroup/user.slice/user-1000.slice/session-2.scope"),
      Reach::OutsideManager
    );
    assert_eq!(reach("/sys/fs/cgroup/init.scope"), Reach::Elsewhere);
  }

  /// Display paths are short.
  #[test]
  fn short_paths() {
    let d = domain();

    assert_eq!(
      d.short(&Path::new(UM).join("app.slice/a.scope")),
      "app.slice/a.scope"
    );
    assert_eq!(
      d.short(Path::new("/sys/fs/cgroup/system.slice/x.service")),
      "system.slice/x.service"
    );
  }

  /// A unit leaf is its own target, through systemd.
  #[test]
  fn unit_leaf_target() {
    let leaf = Path::new(UM).join("app.slice/app-x.scope");
    let t = domain().target(&leaf, Resource::Cpu).unwrap();

    assert_eq!(t.path, leaf);
    assert_eq!(t.name, "app-x.scope");
    assert_eq!(t.via, Via::Systemd);
  }

  /// A non-unit child without the control file falls back to its unit.
  /// (These paths don't exist, so no control file is found.)
  #[test]
  fn child_falls_back_to_unit() {
    let leaf = Path::new(UM).join("app.slice/app-k.scope/tab(1).scope");
    let t = domain().target(&leaf, Resource::Memory).unwrap();

    assert_eq!(t.name, "app-k.scope");
    assert_eq!(t.via, Via::Systemd);
  }
}
