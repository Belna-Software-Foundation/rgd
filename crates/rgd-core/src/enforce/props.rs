// SPDX-License-Identifier: GPL-3.0-or-later
//! The systemd properties rgd sets, their values, and their cgroupfs
//! equivalents for the direct-write path.
//!
//! D-Bus encodings: the scalar properties are `t`, with `u64::MAX` meaning
//! unset or infinity, and `CPUWeight` 0 meaning `idle`.
//! `IO{Read,Write}BandwidthMax` are `a(st)`: device path and bytes/s.

use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::cgroup::control;
use crate::cgroup::usage::{DevNo, parse_devno};

/// `CPUWeight` (`t`; 0 is `idle`).
pub const CPU_WEIGHT: &str = "CPUWeight";

/// `CPUQuota=` on the bus: µs of CPU per second (`t`).
pub const CPU_QUOTA: &str = "CPUQuotaPerSecUSec";

/// `MemoryHigh` (`t`, bytes).
pub const MEMORY_HIGH: &str = "MemoryHigh";

/// `MemorySwapMax` (`t`, bytes).
pub const MEMORY_SWAP_MAX: &str = "MemorySwapMax";

/// `MemoryLow` (`t`, bytes).
pub const MEMORY_LOW: &str = "MemoryLow";

/// `IOWeight` (`t`).
pub const IO_WEIGHT: &str = "IOWeight";

/// `IOReadBandwidthMax` (`a(st)`).
pub const IO_READ_BW: &str = "IOReadBandwidthMax";

/// `IOWriteBandwidthMax` (`a(st)`).
pub const IO_WRITE_BW: &str = "IOWriteBandwidthMax";

/// Unset, or no limit, for the scalar properties.
pub const INFINITY: u64 = u64::MAX;

/// `CPUWeight=idle` on the bus.
pub const CPU_WEIGHT_IDLE: u64 = 0;

/// cgroup v2's `cpu.max` period rgd writes, µs.
const CPU_PERIOD_US: u64 = 100_000;

/// A property value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PropValue {
  /// A scalar (`t`).
  U64(u64),

  /// A device list (`a(st)`): device path and bytes/s.
  Devices(Vec<(String, u64)>),
}

impl PropValue {
  /// Text form for `user.rgd.orig`: a number, or `path value,…`.
  pub fn to_text(&self) -> String {
    match self {
      PropValue::U64(v) => v.to_string(),
      PropValue::Devices(d) => d
        .iter()
        .map(|(p, v)| format!("{p} {v}"))
        .collect::<Vec<_>>()
        .join(","),
    }
  }

  /// Parse the text form of property `prop`.
  pub fn from_text(prop: &str, s: &str) -> Option<PropValue> {
    if is_device_list(prop) {
      let list = s
        .split(',')
        .filter(|x| !x.is_empty())
        .map(|x| {
          let (p, v) = x.rsplit_once(' ')?;

          Some((p.to_owned(), v.parse().ok()?))
        })
        .collect::<Option<Vec<_>>>()?;

      return Some(PropValue::Devices(list));
    }

    s.parse().ok().map(PropValue::U64)
  }
}

/// True for the properties whose value is a device list.
pub fn is_device_list(prop: &str) -> bool {
  prop == IO_READ_BW || prop == IO_WRITE_BW
}

/// The device number of block device node `path`.
pub fn devno_of(path: &Path) -> io::Result<DevNo> {
  let rdev = fs::metadata(path)?.rdev();
  let major = ((rdev >> 8) & 0xfff) | ((rdev >> 32) & !0xfff);
  let minor = (rdev & 0xff) | ((rdev >> 12) & !0xff);

  Ok((major as u32, minor as u32))
}

/// The `/dev` node of device `dev`, through udev's `/dev/block/MAJ:MIN`
/// link.
pub fn dev_path(dev: DevNo) -> io::Result<PathBuf> {
  fs::canonicalize(format!("/dev/block/{}:{}", dev.0, dev.1))
}

/// The cgroupfs files that property `prop` maps to.
pub fn files_for(prop: &str) -> &'static [&'static str] {
  match prop {
    CPU_WEIGHT => &["cpu.weight", "cpu.idle"],
    CPU_QUOTA => &["cpu.max"],
    MEMORY_HIGH => &["memory.high"],
    MEMORY_SWAP_MAX => &["memory.swap.max"],
    MEMORY_LOW => &["memory.low"],
    IO_WEIGHT => &["io.weight"],
    IO_READ_BW | IO_WRITE_BW => &["io.max"],
    _ => &[],
  }
}

/// A byte count or `max` for cgroupfs.
fn bytes_or_max(v: u64) -> String {
  if v == INFINITY {
    "max".to_owned()
  } else {
    v.to_string()
  }
}

/// Write property `prop` = `value` straight to the cgroup at `path`.
pub fn write_cgroupfs(
  path: &Path,
  prop: &str,
  value: &PropValue,
) -> io::Result<()> {
  let invalid = || {
    io::Error::new(
      io::ErrorKind::InvalidInput,
      format!("{prop}: unexpected value {value:?}"),
    )
  };

  match (prop, value) {
    (CPU_WEIGHT, PropValue::U64(v)) => {
      let idle = *v == CPU_WEIGHT_IDLE;

      // cpu.idle only exists on 5.15+; the floor is 6.1, but don't fail
      // a weight write over it.
      let _ = control::write(path, "cpu.idle", if idle { "1" } else { "0" });

      if idle {
        return Ok(());
      }

      let w = if *v == INFINITY { 100 } else { *v };

      control::write(path, "cpu.weight", &w.to_string())
    }
    (CPU_QUOTA, PropValue::U64(v)) => {
      let line = if *v == INFINITY {
        format!("max {CPU_PERIOD_US}")
      } else {
        let quota = (v / (1_000_000 / CPU_PERIOD_US)).max(1000);

        format!("{quota} {CPU_PERIOD_US}")
      };

      control::write(path, "cpu.max", &line)
    }
    (MEMORY_HIGH, PropValue::U64(v)) => {
      control::write(path, "memory.high", &bytes_or_max(*v))
    }
    (MEMORY_SWAP_MAX, PropValue::U64(v)) => {
      control::write(path, "memory.swap.max", &bytes_or_max(*v))
    }
    (MEMORY_LOW, PropValue::U64(v)) => {
      let v = if *v == INFINITY { 0 } else { *v };

      control::write(path, "memory.low", &v.to_string())
    }
    (IO_WEIGHT, PropValue::U64(v)) => {
      let w = if *v == INFINITY { 100 } else { *v };

      control::write(path, "io.weight", &format!("default {w}"))
    }
    (IO_READ_BW | IO_WRITE_BW, PropValue::Devices(list)) => {
      let key = if prop == IO_READ_BW { "rbps" } else { "wbps" };

      for (dev, bps) in list {
        let (maj, min) = devno_of(Path::new(dev))?;
        let line = format!("{maj}:{min} {key}={}", bytes_or_max(*bps));

        control::write(path, "io.max", &line)?;
      }

      Ok(())
    }
    _ => Err(invalid()),
  }
}

/// After systemd put `prop` back to `value` on the unit at `path`: where
/// that value is "unset", write the kernel's default as well.
///
/// systemd only writes a controller's files for a unit while something in
/// the unit's slice still asks for that controller. Unset the last such
/// property and it stops managing the files, leaving them as they were:
/// `cpu.idle` at 1, `cpu.weight` at 20, `cpu.max` or `io.max` at rgd's
/// limit, for the rest of the unit's life. Best effort: the files are
/// gone when systemd has switched the controller off, and that is fine.
pub fn settle_unset(path: &Path, prop: &str, value: &PropValue) {
  match value {
    PropValue::U64(v) if *v == INFINITY && prop != MEMORY_LOW => {
      let _ = write_cgroupfs(path, prop, value);
    }
    PropValue::Devices(list) if list.is_empty() && is_device_list(prop) => {
      let key = if prop == IO_READ_BW { "rbps" } else { "wbps" };
      let now = control::read(path, "io.max").unwrap_or_default();

      for dev in now.lines().filter_map(|l| l.split_whitespace().next()) {
        let _ = control::write(path, "io.max", &format!("{dev} {key}=max"));
      }
    }
    _ => {}
  }
}

/// Put cgroupfs file `file` back to `orig`, its raw original contents.
///
/// `io.max` is per device: every device with a line now gets its original
/// line back, or no limit if it had none.
pub fn restore_file(path: &Path, file: &str, orig: &str) -> io::Result<()> {
  if file != "io.max" {
    for line in orig.lines().filter(|l| !l.is_empty()) {
      control::write(path, file, line)?;
    }

    if orig.is_empty() && file == "memory.low" {
      control::write(path, file, "0")?;
    }

    return Ok(());
  }

  let now = control::read(path, file).unwrap_or_default();

  for line in now.lines() {
    let Some(dev) = line.split_whitespace().next() else {
      continue;
    };
    let before = orig
      .lines()
      .find(|l| l.split_whitespace().next() == Some(dev));
    let reset = format!("{dev} rbps=max wbps=max riops=max wiops=max");

    control::write(path, file, before.unwrap_or(&reset))?;
  }

  Ok(())
}

/// The devices listed in an `io.max` file.
pub fn io_max_devices(contents: &str) -> Vec<DevNo> {
  contents
    .lines()
    .filter_map(|l| l.split_whitespace().next())
    .filter_map(parse_devno)
    .collect()
}

/// Property value tests.
#[cfg(test)]
mod tests {
  use super::*;

  /// Text forms round-trip.
  #[test]
  fn text_round_trip() {
    let d = PropValue::Devices(vec![
      ("/dev/nvme0n1".into(), 1 << 20),
      ("/dev/sda".into(), 5),
    ]);
    let u = PropValue::U64(INFINITY);

    assert_eq!(PropValue::from_text(IO_READ_BW, &d.to_text()), Some(d));
    assert_eq!(PropValue::from_text(CPU_WEIGHT, &u.to_text()), Some(u));
    assert_eq!(
      PropValue::from_text(IO_WRITE_BW, ""),
      Some(PropValue::Devices(vec![]))
    );
  }

  /// JSON (the ledger's encoding) keeps both shapes apart.
  #[test]
  fn json_shapes() {
    let u: PropValue = serde_json::from_str("100").unwrap();
    let d: PropValue = serde_json::from_str(r#"[["/dev/sda", 5]]"#).unwrap();

    assert_eq!(u, PropValue::U64(100));
    assert_eq!(d, PropValue::Devices(vec![("/dev/sda".into(), 5)]));
  }

  /// Device lists in io.max.
  #[test]
  fn io_max_listing() {
    let s = "259:0 rbps=1048576 wbps=max riops=max wiops=max\n8:0 rbps=max \
             wbps=5 riops=max wiops=max\n";

    assert_eq!(io_max_devices(s), vec![(259, 0), (8, 0)]);
  }
}
