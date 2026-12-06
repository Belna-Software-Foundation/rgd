// SPDX-License-Identifier: GPL-3.0-or-later
//! Sampling PSI `total=` counters with `pread` on fds opened once, and
//! turning consecutive samples into stall rates over a sliding window.
//!
//! Reading is allocation-free: each read goes into a stack buffer.

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

use thiserror::Error;

use super::{ParseError, Pressure, Resource};

/// Read buffer for one pressure file. Two lines of under 80 bytes each.
const BUF_LEN: usize = 256;

/// Samples a [`StallWindow`] keeps. At the fastest interval (500 ms) that
/// is 8 s of history, far more than any window needs.
const HISTORY: usize = 16;

/// Why a pressure file couldn't be sampled.
#[derive(Debug, Error)]
pub enum SampleError {
  /// Reading the file failed.
  #[error("reading {path}: {source}")]
  Io {
    /// The file.
    path: PathBuf,

    /// The underlying error.
    source: io::Error,
  },

  /// The contents didn't parse.
  #[error("parsing {path}: {source}")]
  Parse {
    /// The file.
    path: PathBuf,

    /// The underlying error.
    source: ParseError,
  },

  /// The contents filled the whole buffer, so they may be cut short.
  #[error("{path} is longer than {BUF_LEN} bytes")]
  TooLong {
    /// The file.
    path: PathBuf,
  },
}

/// A pressure file held open and re-read from offset 0 on every sample.
#[derive(Debug)]
pub struct PressureFile {
  /// The open file.
  file: File,

  /// Its path, for errors.
  path: PathBuf,
}

impl PressureFile {
  /// Open `path` and read it once, so a missing or unreadable file fails
  /// here rather than on the first tick.
  pub fn open(path: &Path) -> Result<Self, SampleError> {
    let file = File::open(path).map_err(|source| SampleError::Io {
      path: path.to_owned(),
      source,
    })?;
    let f = PressureFile {
      file,
      path: path.to_owned(),
    };

    f.read()?;

    Ok(f)
  }

  /// The file's path.
  pub fn path(&self) -> &Path {
    &self.path
  }

  /// Read and parse the whole file.
  pub fn read(&self) -> Result<Pressure, SampleError> {
    let mut buf = [0u8; BUF_LEN];
    let n =
      self
        .file
        .read_at(&mut buf, 0)
        .map_err(|source| SampleError::Io {
          path: self.path.clone(),
          source,
        })?;

    if n == BUF_LEN {
      return Err(SampleError::TooLong {
        path: self.path.clone(),
      });
    }

    Pressure::parse_bytes(&buf[..n]).map_err(|source| SampleError::Parse {
      path: self.path.clone(),
      source,
    })
  }

  /// The cumulative `some` stall, µs.
  pub fn some_us(&self) -> Result<u64, SampleError> {
    Ok(self.read()?.some.total_us)
  }
}

/// The three pressure files of one place: a cgroup directory, or
/// `/proc/pressure` for the whole system.
#[derive(Debug)]
pub struct PressureSet {
  /// One file per resource, in [`Resource::ALL`] order.
  files: [PressureFile; 3],
}

impl PressureSet {
  /// Open `<dir>/{cpu,memory,io}.pressure`.
  pub fn open_cgroup(dir: &Path) -> Result<Self, SampleError> {
    Self::open_with(|r| dir.join(r.file_name()))
  }

  /// Open `/proc/pressure/{cpu,memory,io}`.
  pub fn open_system() -> Result<Self, SampleError> {
    Self::open_with(|r| Path::new("/proc/pressure").join(r.as_str()))
  }

  /// Open the file `path` gives for each resource.
  fn open_with(
    path: impl Fn(Resource) -> PathBuf,
  ) -> Result<Self, SampleError> {
    let [cpu, memory, io] = Resource::ALL.map(|r| PressureFile::open(&path(r)));

    Ok(PressureSet {
      files: [cpu?, memory?, io?],
    })
  }

  /// Cumulative `some` stall per resource, µs, in [`Resource::ALL`] order.
  pub fn some_us(&self) -> Result<[u64; 3], SampleError> {
    let [cpu, memory, io] = &self.files;

    Ok([cpu.some_us()?, memory.some_us()?, io.some_us()?])
  }
}

/// Per-resource stall rates over one span.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Stall {
  /// Share of the span stalled, 0–1, in [`Resource::ALL`] order.
  pub share: [f64; 3],

  /// Length of the span the shares cover, ns.
  pub span_ns: u64,
}

impl Stall {
  /// The share for `r`, 0–1.
  pub fn get(&self, r: Resource) -> f64 {
    self.share[r.index()]
  }
}

/// A short history of counter samples, turned into stall rates over a
/// sliding window that ends at the newest sample.
#[derive(Debug, Clone)]
pub struct StallWindow {
  /// Ring of (CLOCK_MONOTONIC ns, `some` totals µs).
  ring: [(u64, [u64; 3]); HISTORY],

  /// Number of valid entries, up to [`HISTORY`].
  len: usize,

  /// Index of the newest entry.
  head: usize,
}

impl Default for StallWindow {
  /// An empty history.
  fn default() -> Self {
    StallWindow {
      ring: [(0, [0; 3]); HISTORY],
      len: 0,
      head: 0,
    }
  }
}

impl StallWindow {
  /// Record a sample taken at `at_ns`.
  pub fn push(&mut self, at_ns: u64, totals: [u64; 3]) {
    self.head = (self.head + 1) % HISTORY;
    self.ring[self.head] = (at_ns, totals);
    self.len = (self.len + 1).min(HISTORY);
  }

  /// Forget every sample, for example after a gap that makes old ones
  /// meaningless.
  pub fn clear(&mut self) {
    self.len = 0;
  }

  /// Stall rates from the newest sample back to the newest older sample
  /// that is at least `window_ns` old (with 10% tolerance for timer
  /// jitter). `None` until the history reaches back that far.
  ///
  /// A counter that went backwards counts as no stall.
  pub fn stall(&self, window_ns: u64) -> Option<Stall> {
    let min_age = window_ns - window_ns / 10;
    let (now, cur) = self.ring[self.head];

    for back in 1..self.len {
      let (at, old) = self.ring[(self.head + HISTORY - back) % HISTORY];
      let span_ns = now.saturating_sub(at);

      if span_ns < min_age {
        continue;
      }

      let span_us = (span_ns / 1000).max(1) as f64;
      let share = std::array::from_fn(|i| {
        (cur[i].saturating_sub(old[i]) as f64 / span_us).min(1.0)
      });

      return Some(Stall { share, span_ns });
    }

    None
  }
}

/// Tests for the window arithmetic.
#[cfg(test)]
mod tests {
  use super::*;

  /// One millisecond, ns.
  const MS: u64 = 1_000_000;

  /// Nothing until a full window is covered, then the rate over exactly
  /// that window.
  #[test]
  fn needs_a_full_window() {
    let mut w = StallWindow::default();

    w.push(0, [0, 0, 0]);
    w.push(500 * MS, [100_000, 0, 0]);

    assert_eq!(w.stall(1000 * MS), None);

    w.push(1000 * MS, [200_000, 50_000, 0]);

    let s = w.stall(1000 * MS).unwrap();

    assert_eq!(s.span_ns, 1000 * MS);
    assert_eq!(s.share, [0.2, 0.05, 0.0]);
  }

  /// The span ends at the newest sample and reaches back only as far as
  /// needed, so old stalls drop out.
  #[test]
  fn slides() {
    let mut w = StallWindow::default();

    w.push(0, [0; 3]);
    w.push(500 * MS, [400_000, 0, 0]);
    w.push(1000 * MS, [500_000, 0, 0]);
    w.push(1500 * MS, [500_000, 0, 0]);

    let s = w.stall(1000 * MS).unwrap();

    assert_eq!(s.span_ns, 1000 * MS);
    assert!((s.get(Resource::Cpu) - 0.1).abs() < 1e-9);
  }

  /// A sample a little under a window old still counts (timer jitter).
  #[test]
  fn tolerates_jitter() {
    let mut w = StallWindow::default();

    w.push(0, [0; 3]);
    w.push(950 * MS, [0, 0, 95_000]);

    let s = w.stall(1000 * MS).unwrap();

    assert_eq!(s.span_ns, 950 * MS);
    assert!((s.get(Resource::Io) - 0.1).abs() < 1e-9);
  }

  /// Counters that go backwards give 0, and shares never exceed 1.
  #[test]
  fn clamps() {
    let mut w = StallWindow::default();

    w.push(0, [500, 0, 0]);
    w.push(1000 * MS, [0, 5_000_000, 0]);

    assert_eq!(w.stall(1000 * MS).unwrap().share, [0.0, 1.0, 0.0]);
  }

  /// The ring wraps without losing the newest samples, and `clear` empties
  /// it.
  #[test]
  fn wraps_and_clears() {
    let mut w = StallWindow::default();

    for i in 0..40u64 {
      w.push(i * 500 * MS, [i * 10_000, 0, 0]);
    }

    let s = w.stall(1000 * MS).unwrap();

    assert_eq!(s.span_ns, 1000 * MS);
    assert!((s.get(Resource::Cpu) - 0.02).abs() < 1e-9);

    w.clear();

    assert_eq!(w.stall(1000 * MS), None);
  }

  /// Real pressure files open and read, where the kernel has PSI.
  #[test]
  fn reads_system_pressure() {
    if !Path::new("/proc/pressure/cpu").exists() {
      return;
    }

    let set = PressureSet::open_system().unwrap();

    set.some_us().unwrap();
  }
}
