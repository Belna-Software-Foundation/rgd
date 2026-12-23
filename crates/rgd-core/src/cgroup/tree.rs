// SPDX-License-Identifier: GPL-3.0-or-later
//! Locating cgroups: our own, a PID's, and the user manager's subtree.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};

/// Mount point of the unified cgroup v2 hierarchy.
pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// Parse the contents of `/proc/<pid>/cgroup` and return the cgroup v2 path
/// (relative to the hierarchy root, with a leading `/`).
///
/// Only the unified `0::` entry counts; v1 entries are ignored.
pub fn parse_proc_cgroup(contents: &str) -> Option<&str> {
  contents
    .lines()
    .find_map(|l| l.strip_prefix("0::"))
    .map(str::trim_end)
}

/// Absolute cgroupfs path of a process's cgroup.
pub fn pid_cgroup(pid: u32) -> io::Result<PathBuf> {
  read_cgroup_file(Path::new(&format!("/proc/{pid}/cgroup")))
}

/// Absolute cgroupfs path of the calling process's cgroup.
pub fn own_cgroup() -> io::Result<PathBuf> {
  read_cgroup_file(Path::new("/proc/self/cgroup"))
}

/// Read a `/proc/<pid>/cgroup` file and turn its v2 entry into an absolute
/// cgroupfs path.
fn read_cgroup_file(path: &Path) -> io::Result<PathBuf> {
  let contents = std::fs::read_to_string(path)?;
  let rel = parse_proc_cgroup(&contents).ok_or_else(|| {
    io::Error::new(
      io::ErrorKind::InvalidData,
      format!("no cgroup v2 entry in {}", path.display()),
    )
  })?;

  Ok(Path::new(CGROUP_ROOT).join(rel.trim_start_matches('/')))
}

/// Given an absolute cgroupfs path somewhere inside a user manager's subtree,
/// return the `user@UID.service` directory.
///
/// Returns `None` when the path is not under a user manager (for example a
/// process in `session-N.scope` or in `system.slice`).
pub fn user_manager_root(path: &Path) -> Option<PathBuf> {
  let mut out = PathBuf::new();

  for comp in path.components() {
    out.push(comp);

    let name = comp.as_os_str().to_str().unwrap_or_default();

    if name.starts_with("user@") && name.ends_with(".service") {
      return Some(out);
    }
  }

  None
}

/// Every leaf cgroup (one with no child cgroups) under `root`, including
/// `root` itself if it has none. Processes only live in leaves, so these
/// are where consumption is attributed.
///
/// Directories that vanish or can't be read mid-walk are skipped.
pub fn leaves(root: &Path) -> Vec<PathBuf> {
  let mut out = Vec::new();
  let mut stack = vec![root.to_owned()];

  while let Some(dir) = stack.pop() {
    let Ok(entries) = std::fs::read_dir(&dir) else {
      continue;
    };
    let before = stack.len();

    for e in entries.flatten() {
      if e.file_type().is_ok_and(|t| t.is_dir()) {
        stack.push(e.path());
      }
    }

    if stack.len() == before {
      out.push(dir);
    }
  }

  out
}

/// The nearest ancestor of `leaf`, below `root`, that has the control file
/// `file`: the cgroup that accounts for `leaf` when `leaf` itself has no
/// such file. A controller is only on for a cgroup's children while
/// something there asks for it, so a leaf's I/O is often only counted a
/// level or two up. `None` when nothing below `root` has the file.
///
/// `known` remembers which directories have it, across one walk.
pub fn accounting_ancestor(
  leaf: &Path,
  root: &Path,
  file: &str,
  known: &mut HashMap<PathBuf, bool>,
) -> Option<PathBuf> {
  let mut dir = leaf.parent()?;

  while dir != root && dir.starts_with(root) {
    let has = *known
      .entry(dir.to_owned())
      .or_insert_with(|| dir.join(file).exists());

    if has {
      return Some(dir.to_owned());
    }

    dir = dir.parent()?;
  }

  None
}

/// Tests for cgroup path discovery.
#[cfg(test)]
mod tests {
  use super::*;

  /// The `0::` entry is returned without its prefix.
  #[test]
  fn parses_unified_entry() {
    let c = "0::/user.slice/user-1000.slice/user@1000.service/\
             app.slice/app-x.scope\n";

    assert_eq!(
      parse_proc_cgroup(c),
      Some(
        "/user.slice/user-1000.slice/user@1000.service/app.slice/app-x.scope"
      )
    );
  }

  /// Legacy v1 lines are skipped; a file with only v1 lines yields nothing.
  #[test]
  fn ignores_v1_entries() {
    let c = "12:pids:/user.slice\n1:name=systemd:/user.slice\n0::/init.scope\n";

    assert_eq!(parse_proc_cgroup(c), Some("/init.scope"));
    assert_eq!(parse_proc_cgroup("12:pids:/user.slice\n"), None);
  }

  /// A path deep inside the user manager resolves to `user@UID.service`.
  #[test]
  fn finds_user_manager() {
    let p = Path::new(
      "/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/\
       session.slice/x.service",
    );

    assert_eq!(
      user_manager_root(p).unwrap(),
      Path::new("/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service")
    );
  }

  /// The walk finds leaves only, here every cgroup with no children.
  #[test]
  fn walks_leaves() {
    let root = Path::new(CGROUP_ROOT);

    if !root.join("cgroup.procs").exists() {
      return;
    }

    let found = leaves(root);

    assert!(!found.is_empty());
    assert!(!found.contains(&root.to_path_buf()));
    assert!(found.iter().all(|l| {
      std::fs::read_dir(l)
        .map(|d| !d.flatten().any(|e| e.path().is_dir()))
        .unwrap_or(true)
    }));
  }

  /// Logind session scopes and system services are outside any user manager.
  #[test]
  fn no_user_manager_outside_subtree() {
    let p =
      Path::new("/sys/fs/cgroup/user.slice/user-1000.slice/session-2.scope");

    assert_eq!(user_manager_root(p), None);
    assert_eq!(
      user_manager_root(Path::new("/sys/fs/cgroup/system.slice")),
      None
    );
  }

  /// A leaf without the file is accounted for by the nearest ancestor
  /// that has it; the root itself never counts.
  #[test]
  fn finds_accounting_ancestor() {
    let root =
      std::env::temp_dir().join(format!("rgd-tree-{}", std::process::id()));
    let leaf = root.join("a.slice/b.slice/c.service");
    let other = root.join("x.scope");
    let mut known = HashMap::new();

    std::fs::create_dir_all(&leaf).unwrap();
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(root.join("io.stat"), "").unwrap();
    std::fs::write(root.join("a.slice/io.stat"), "").unwrap();

    let found = accounting_ancestor(&leaf, &root, "io.stat", &mut known);
    let none = accounting_ancestor(&other, &root, "io.stat", &mut known);

    std::fs::remove_dir_all(&root).unwrap();

    assert_eq!(found, Some(root.join("a.slice")));
    assert_eq!(none, None);
  }
}
