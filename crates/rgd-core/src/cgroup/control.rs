// SPDX-License-Identifier: GPL-3.0-or-later
//! Direct cgroupfs control: reading and writing control files, freezing and
//! killing. Used for non-unit cgroups and as the fallback when the user
//! manager doesn't answer in time.

use std::fs;
use std::io;
use std::path::Path;

/// Read control file `file` of the cgroup at `path`, trimmed.
pub fn read(path: &Path, file: &str) -> io::Result<String> {
  Ok(fs::read_to_string(path.join(file))?.trim_end().to_owned())
}

/// Write `value` to control file `file` of the cgroup at `path`.
pub fn write(path: &Path, file: &str, value: &str) -> io::Result<()> {
  fs::write(path.join(file), value)
}

/// Freeze (`true`) or thaw (`false`) the cgroup through `cgroup.freeze`.
pub fn freeze(path: &Path, frozen: bool) -> io::Result<()> {
  write(path, "cgroup.freeze", if frozen { "1" } else { "0" })
}

/// Kill every process in the cgroup through `cgroup.kill`.
pub fn kill(path: &Path) -> io::Result<()> {
  write(path, "cgroup.kill", "1")
}

/// Number of processes in the cgroup and everything below it.
pub fn process_count(path: &Path) -> usize {
  let own = fs::read_to_string(path.join("cgroup.procs"))
    .map(|s| s.lines().count())
    .unwrap_or(0);
  let children: usize = fs::read_dir(path)
    .map(|d| {
      d.flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| process_count(&e.path()))
        .sum()
    })
    .unwrap_or(0);

  own + children
}

/// Control tests.
#[cfg(test)]
mod tests {
  use super::*;

  /// Our own cgroup has at least one process: us.
  #[test]
  fn counts_own_processes() {
    let Ok(own) = crate::cgroup::own_cgroup() else {
      return;
    };

    assert!(process_count(&own) >= 1);
  }
}
