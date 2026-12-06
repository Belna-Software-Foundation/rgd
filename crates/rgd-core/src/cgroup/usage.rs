// SPDX-License-Identifier: GPL-3.0-or-later
//! Usage collectors: what a cgroup has consumed, read from `cpu.stat`,
//! `memory.current`, `memory.stat` and `io.stat`.
//!
//! These files are world-readable, so usage can be read across the whole
//! tree, other users and system services included. A file that is missing
//! (the controller isn't enabled there) leaves its field `None`.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::Path;

/// One reading of a cgroup's consumption counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
  /// `cpu.stat usage_usec`: CPU time used, µs, cumulative.
  pub cpu_usec: Option<u64>,

  /// `memory.current`: memory charged right now, bytes. The root cgroup
  /// has no `memory.current`, so there it's `None`.
  pub memory: Option<u64>,

  /// `memory.stat` `anon + shmem`: memory that can only go to swap,
  /// bytes.
  pub anon_shmem: Option<u64>,

  /// `io.stat` `rbytes + wbytes` over counted devices, bytes, cumulative.
  pub io_bytes: Option<u64>,

  /// `memory.swap.current`: the cgroup's memory in swap, bytes. The root
  /// has no such file; there it's swap in use system-wide, from
  /// `/proc/meminfo`.
  pub swap: Option<u64>,

  /// `memory.stat pgmajfault`: major faults, cumulative.
  pub majfault: Option<u64>,
}

impl Usage {
  /// Memory footprint: charged memory plus what's in swap, bytes. Paging
  /// back in moves pages from swap to RAM and leaves it unchanged; only
  /// new allocations grow it.
  pub fn footprint(&self) -> Option<u64> {
    Some(self.memory? + self.swap.unwrap_or(0))
  }

  /// Memory that can only go to swap, wherever it is now: `anon + shmem`
  /// plus swap, bytes.
  pub fn unreclaimable(&self) -> Option<u64> {
    Some(self.anon_shmem? + self.swap.unwrap_or(0))
  }
}

/// Swap in use system-wide, `SwapTotal - SwapFree` from `/proc/meminfo`,
/// bytes.
pub fn swap_used() -> Option<u64> {
  let s = fs::read_to_string("/proc/meminfo").ok()?;
  let total = parse_meminfo(&s, "SwapTotal:")?;
  let free = parse_meminfo(&s, "SwapFree:")?;

  Some(total.saturating_sub(free))
}

/// `usage_usec` from the contents of a `cpu.stat` file.
pub fn parse_cpu_stat(s: &str) -> Option<u64> {
  s.lines()
    .find_map(|l| l.strip_prefix("usage_usec "))
    .and_then(|v| v.trim().parse().ok())
}

/// `anon + shmem` from the contents of a `memory.stat` file.
pub fn parse_memory_stat(s: &str) -> Option<u64> {
  let mut anon = None;
  let mut shmem = None;

  for l in s.lines() {
    if let Some(v) = l.strip_prefix("anon ") {
      anon = v.trim().parse::<u64>().ok();
    } else if let Some(v) = l.strip_prefix("shmem ") {
      shmem = v.trim().parse::<u64>().ok();
    }

    if anon.is_some() && shmem.is_some() {
      break;
    }
  }

  Some(anon? + shmem?)
}

/// A block device number, `(major, minor)`.
pub type DevNo = (u32, u32);

/// Per-device `(rbytes, wbytes)` from the contents of an `io.stat` file.
///
/// Lines look like `259:0 rbytes=1 wbytes=2 rios=3 wios=4 dbytes=0 dios=0`.
/// Lines that don't parse are skipped.
pub fn parse_io_stat(s: &str) -> Vec<(DevNo, u64, u64)> {
  let mut out = Vec::new();

  for l in s.lines() {
    let mut fields = l.split_whitespace();
    let Some(dev) = fields.next().and_then(parse_devno) else {
      continue;
    };
    let mut r = 0;
    let mut w = 0;

    for f in fields {
      if let Some(v) = f.strip_prefix("rbytes=") {
        r = v.parse().unwrap_or(0);
      } else if let Some(v) = f.strip_prefix("wbytes=") {
        w = v.parse().unwrap_or(0);
      }
    }

    out.push((dev, r, w));
  }

  out
}

/// `MAJ:MIN` as a [`DevNo`].
pub fn parse_devno(s: &str) -> Option<DevNo> {
  let (maj, min) = s.split_once(':')?;

  Some((maj.parse().ok()?, min.parse().ok()?))
}

/// Whether a block device's I/O counts as contention for the disk.
///
/// Excluded: zram (swap to RAM, compressed by the CPU), loop devices
/// (their I/O reaches the disk again through the file behind them) and
/// RAM disks.
#[derive(Debug, Default)]
pub struct DeviceFilter {
  /// Verdicts already worked out, by device number.
  known: HashMap<DevNo, bool>,
}

/// Device name prefixes whose I/O doesn't count.
const EXCLUDED_DEVICES: [&str; 3] = ["zram", "loop", "ram"];

impl DeviceFilter {
  /// True when `dev`'s I/O counts.
  pub fn counts(&mut self, dev: DevNo) -> bool {
    *self.known.entry(dev).or_insert_with(|| {
      let name = device_name(dev).unwrap_or_default();

      !EXCLUDED_DEVICES.iter().any(|p| name.starts_with(p))
    })
  }
}

/// A block device's kernel name (`nvme0n1`, `zram0` …), from sysfs.
fn device_name(dev: DevNo) -> Option<String> {
  let uevent =
    fs::read_to_string(format!("/sys/dev/block/{}:{}/uevent", dev.0, dev.1))
      .ok()?;

  uevent
    .lines()
    .find_map(|l| l.strip_prefix("DEVNAME="))
    .map(str::to_owned)
}

/// Read a file to a string, mapping "not there" to `None`.
fn read_opt(path: &Path) -> io::Result<Option<String>> {
  match fs::read_to_string(path) {
    Ok(s) => Ok(Some(s)),
    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
    Err(e) => Err(e),
  }
}

/// Read the usage counters of the cgroup at `dir`.
///
/// Fails only if the cgroup itself is unreadable or vanished; a missing
/// controller file just leaves its field empty.
pub fn read_usage(dir: &Path, devices: &mut DeviceFilter) -> io::Result<Usage> {
  let cpu = read_opt(&dir.join("cpu.stat"))?;
  let memory = read_opt(&dir.join("memory.current"))?;
  let stat = read_opt(&dir.join("memory.stat"))?;
  let io = read_opt(&dir.join("io.stat"))?;
  let swap = read_opt(&dir.join("memory.swap.current"))?;

  if cpu.is_none() && !dir.join("cgroup.procs").exists() {
    return Err(io::Error::new(
      io::ErrorKind::NotFound,
      format!("{} is gone", dir.display()),
    ));
  }

  let io_bytes = io.map(|s| {
    parse_io_stat(&s)
      .into_iter()
      .filter(|(dev, _, _)| devices.counts(*dev))
      .map(|(_, r, w)| r + w)
      .sum()
  });

  Ok(Usage {
    cpu_usec: cpu.as_deref().and_then(parse_cpu_stat),
    memory: memory.and_then(|s| s.trim().parse().ok()),
    anon_shmem: stat.as_deref().and_then(parse_memory_stat),
    io_bytes,
    swap: swap.and_then(|s| s.trim().parse().ok()),
    majfault: stat.as_deref().and_then(|s| flat_key(s, "pgmajfault")),
  })
}

/// `MemTotal` from `/proc/meminfo`, bytes.
pub fn mem_total() -> io::Result<u64> {
  let s = fs::read_to_string("/proc/meminfo")?;

  parse_mem_total(&s).ok_or_else(|| {
    io::Error::new(io::ErrorKind::InvalidData, "no MemTotal in /proc/meminfo")
  })
}

/// `SwapFree` from `/proc/meminfo`, bytes (0 if unreadable).
pub fn swap_free() -> u64 {
  fs::read_to_string("/proc/meminfo")
    .ok()
    .and_then(|s| parse_meminfo(&s, "SwapFree:"))
    .unwrap_or(0)
}

/// `key` (with its colon) from the contents of `/proc/meminfo`, bytes.
pub fn parse_meminfo(s: &str, key: &str) -> Option<u64> {
  let kib = s
    .lines()
    .find_map(|l| l.strip_prefix(key))?
    .trim()
    .strip_suffix("kB")?
    .trim()
    .parse::<u64>()
    .ok()?;

  Some(kib * 1024)
}

/// The value of `key` in a flat-keyed file (`cpu.stat`, `memory.events`,
/// `memory.stat`).
pub fn flat_key(s: &str, key: &str) -> Option<u64> {
  s.lines().find_map(|l| {
    let (k, v) = l.split_once(' ')?;

    (k == key).then(|| v.trim().parse().ok()).flatten()
  })
}

/// `MemTotal` from the contents of `/proc/meminfo`, bytes.
fn parse_mem_total(s: &str) -> Option<u64> {
  let kib = s
    .lines()
    .find_map(|l| l.strip_prefix("MemTotal:"))?
    .trim()
    .strip_suffix("kB")?
    .trim()
    .parse::<u64>()
    .ok()?;

  Some(kib * 1024)
}

/// Collector tests, on real samples.
#[cfg(test)]
mod tests {
  use super::*;

  /// `usage_usec` is the first line of `cpu.stat`.
  #[test]
  fn cpu_stat() {
    let s = "usage_usec 15439731000\nuser_usec 9375211000\n\
             system_usec 6064520000\nnr_periods 0\nnr_throttled 0\n";

    assert_eq!(parse_cpu_stat(s), Some(15_439_731_000));
    assert_eq!(parse_cpu_stat("user_usec 1\n"), None);
  }

  /// `anon + shmem`, with both needed.
  #[test]
  fn memory_stat() {
    let s = "anon 3255361536\nfile 9000\nkernel 1\nkernel_stack 2\n\
             pagetables 3\nsec_pagetables 0\npercpu 4\nsock 0\nvmalloc 0\n\
             shmem 61505536\nzswap 0\n";

    assert_eq!(parse_memory_stat(s), Some(3_255_361_536 + 61_505_536));
    assert_eq!(parse_memory_stat("anon 1\n"), None);
  }

  /// Every device line, with bytes summed per direction.
  #[test]
  fn io_stat() {
    let s = "7:19 rbytes=14336 wbytes=0 rios=11 wios=0 dbytes=0 dios=0\n\
             251:0 rbytes=36769976320 wbytes=143982247936 rios=8976757 \
             wios=35151916 dbytes=0 dios=0\n\
             garbage\n";

    assert_eq!(
      parse_io_stat(s),
      vec![
        ((7, 19), 14_336, 0),
        ((251, 0), 36_769_976_320, 143_982_247_936)
      ]
    );
  }

  /// Device numbers parse; anything else doesn't.
  #[test]
  fn devno() {
    assert_eq!(parse_devno("259:0"), Some((259, 0)));
    assert_eq!(parse_devno("259"), None);
    assert_eq!(parse_devno("a:b"), None);
  }

  /// `MemTotal` is in KiB.
  #[test]
  fn meminfo() {
    let s = "MemTotal:       16317392 kB\nMemFree:         6000000 kB\n";

    assert_eq!(parse_mem_total(s), Some(16_317_392 * 1024));
  }

  /// The root cgroup has CPU and memory counters but no `memory.current`.
  #[test]
  fn reads_root() {
    let root = Path::new(crate::cgroup::tree::CGROUP_ROOT);

    if !root.join("cpu.stat").exists() {
      return;
    }

    let u = read_usage(root, &mut DeviceFilter::default()).unwrap();

    assert!(u.cpu_usec.is_some());
    assert_eq!(u.memory, None);
  }
}
