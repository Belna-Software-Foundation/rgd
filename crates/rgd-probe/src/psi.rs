// SPDX-License-Identifier: GPL-3.0-or-later
//! Once-a-second sampler of a cgroup's PSI `total=` counters and
//! `memory.stat pgmajfault`, read with `pread` on fds opened once.

use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;

use anyhow::{Context, Result, anyhow};
use rgd_core::psi::{Pressure, Resource};

use crate::clock::{SEC, Schedule, mono_ns, sleep_until};
use crate::out::{PsiRecord, Record, secs};

/// Held-open files of the sampled cgroup.
#[derive(Debug)]
pub struct PsiFiles {
  /// `cpu.pressure`, `memory.pressure`, `io.pressure`, in
  /// [`Resource::ALL`] order.
  pressure: [File; 3],

  /// `memory.stat`.
  memory_stat: File,

  /// Reusable read buffer.
  buf: Vec<u8>,
}

/// One reading of every counter.
#[derive(Debug, Clone, Copy, Default)]
struct Sample {
  /// When it was taken, CLOCK_MONOTONIC ns.
  at: u64,

  /// `some` totals, µs, in [`Resource::ALL`] order.
  some: [u64; 3],

  /// `full` totals, µs (0 where absent), in [`Resource::ALL`] order.
  full: [u64; 3],

  /// `memory.stat pgmajfault`.
  pgmajfault: u64,
}

impl PsiFiles {
  /// Open the files in `cgroup` and take one sample, so problems show up
  /// now rather than on the sampler thread.
  pub fn open(cgroup: &Path) -> Result<Self> {
    let open = |name: &str| {
      let p = cgroup.join(name);

      File::open(&p).with_context(|| format!("opening {}", p.display()))
    };
    let [cpu, mem, io] = Resource::ALL.map(|r| open(r.file_name()));
    let mut f = PsiFiles {
      pressure: [cpu?, mem?, io?],
      memory_stat: open("memory.stat")?,
      buf: vec![0; 16 * 1024],
    };

    f.sample()?;

    Ok(f)
  }

  /// Read all of `file` from offset 0 into `buf`, growing it if needed.
  /// Returns the number of bytes read.
  fn read(file: &File, buf: &mut Vec<u8>) -> Result<usize> {
    let mut len = 0;

    // Kernel seq files return everything in one read when the buffer is
    // big enough; loop anyway in case it isn't.
    loop {
      if len == buf.len() {
        buf.resize(buf.len() * 2, 0);
      }

      let n = file.read_at(&mut buf[len..], len as u64)?;

      if n == 0 {
        return Ok(len);
      }

      len += n;
    }
  }

  /// Read every counter.
  fn sample(&mut self) -> Result<Sample> {
    let mut s = Sample {
      at: mono_ns(),
      ..Sample::default()
    };

    for (i, f) in self.pressure.iter().enumerate() {
      let n = Self::read(f, &mut self.buf)?;
      let p = Pressure::parse_bytes(&self.buf[..n])?;

      s.some[i] = p.some.total_us;
      s.full[i] = p.full.map_or(0, |l| l.total_us);
    }

    let n = Self::read(&self.memory_stat, &mut self.buf)?;

    s.pgmajfault = parse_pgmajfault(&self.buf[..n])
      .ok_or_else(|| anyhow!("no pgmajfault in memory.stat"))?;

    Ok(s)
  }
}

/// The `pgmajfault` value from the contents of a `memory.stat` file.
fn parse_pgmajfault(stat: &[u8]) -> Option<u64> {
  std::str::from_utf8(stat)
    .ok()?
    .lines()
    .find_map(|l| l.strip_prefix("pgmajfault "))
    .and_then(|v| v.trim().parse().ok())
}

/// The `psi` record for the span from `a` to `b`. A counter that went
/// backwards gives 0, not a wrapped value.
fn delta(scope: &'static str, t0: u64, a: &Sample, b: &Sample) -> PsiRecord {
  let d = |x: u64, y: u64| y.saturating_sub(x);

  PsiRecord {
    scope,
    elapsed_s: secs(b.at - t0),
    span_s: secs(b.at - a.at),
    cpu_some_us: d(a.some[0], b.some[0]),
    cpu_full_us: d(a.full[0], b.full[0]),
    memory_some_us: d(a.some[1], b.some[1]),
    memory_full_us: d(a.full[1], b.full[1]),
    io_some_us: d(a.some[2], b.some[2]),
    io_full_us: d(a.full[2], b.full[2]),
    pgmajfault: d(a.pgmajfault, b.pgmajfault),
  }
}

/// Sample every second until `stop` is set, sending a `window` record per
/// second and a `run` record for the whole run at the end.
pub fn run(
  stop: Arc<AtomicBool>,
  mut files: PsiFiles,
  t0: u64,
  tx: Sender<Record>,
) -> Result<()> {
  let first = files.sample()?;
  let mut prev = first;
  let mut sched = Schedule::new(first.at, SEC);

  while !stop.load(Ordering::Relaxed) {
    sleep_until(sched.deadline());

    let cur = files.sample()?;
    let _ = tx.send(Record::Psi(delta("window", t0, &prev, &cur)));

    prev = cur;
    sched.skip_missed(mono_ns());
  }

  let last = files.sample()?;
  let _ = tx.send(Record::Psi(delta("run", t0, &first, &last)));

  Ok(())
}

/// Sampler tests.
#[cfg(test)]
mod tests {
  use super::*;

  /// `pgmajfault` is found among other keys, and its absence is `None`.
  #[test]
  fn finds_pgmajfault() {
    let stat = b"anon 123\nfile 456\npgfault 99\npgmajfault 386136\n\
                 workingset_refault_anon 0\n";

    assert_eq!(parse_pgmajfault(stat), Some(386_136));
    assert_eq!(parse_pgmajfault(b"anon 1\n"), None);
  }

  /// Deltas are per counter and clamp at zero.
  #[test]
  fn deltas_saturate() {
    let a = Sample {
      at: 0,
      some: [10, 20, 30],
      full: [1, 2, 3],
      pgmajfault: 5,
    };
    let b = Sample {
      at: SEC,
      some: [15, 20, 40],
      full: [1, 0, 4],
      pgmajfault: 9,
    };
    let r = delta("window", 0, &a, &b);

    assert_eq!((r.cpu_some_us, r.memory_some_us, r.io_some_us), (5, 0, 10));
    assert_eq!(r.memory_full_us, 0);
    assert_eq!(r.pgmajfault, 4);
    assert_eq!(r.span_s, 1.0);
  }
}
