// SPDX-License-Identifier: GPL-3.0-or-later
//! JSON-lines records and the per-loop recorder.

use std::sync::mpsc::Sender;

use serde::Serialize;

use crate::hist::Histogram;

/// One output line. The `t` field tags the record type.
#[derive(Debug, Serialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum Record {
  /// First line of every run: configuration and warnings.
  Start(Start),

  /// A latency summary for one loop.
  Hist(HistRecord),

  /// PSI and major-fault deltas for the sampled cgroup.
  Psi(PsiRecord),
}

/// The `start` record.
#[derive(Debug, Serialize)]
pub struct Start {
  /// Probe version.
  pub version: &'static str,

  /// The probe's own cgroup.
  pub cgroup: String,

  /// The cgroup whose PSI is sampled (normally `session.slice`).
  pub psi_cgroup: String,

  /// Configured run length, s.
  pub duration_s: u64,

  /// Configured window length, s.
  pub window_s: u64,

  /// CLOCK_MONOTONIC time every record's `elapsed_s` counts from, ns. Lets
  /// other tools (the bench, rgd's logs) line their events up with ours.
  pub t0_mono_ns: u64,

  /// Directory holding the data files.
  pub dir: String,

  /// Names of the loops that run.
  pub loops: Vec<&'static str>,

  /// Setup problems that don't stop the run.
  pub warnings: Vec<String>,
}

/// The `hist` record: latency quantiles for one loop over one span.
#[derive(Debug, Serialize)]
pub struct HistRecord {
  /// Loop name: `wakeup`, `fault`, `io_read` or `io_write_sync`.
  #[serde(rename = "loop")]
  pub loop_name: &'static str,

  /// `window` (one report interval) or `run` (the whole run).
  pub scope: &'static str,

  /// Seconds since the probe started, at the end of the span.
  pub elapsed_s: f64,

  /// Length of the span, s.
  pub span_s: f64,

  /// Number of samples.
  pub n: u64,

  /// Schedule ticks skipped because the previous iteration overran (fault
  /// and io loops; the wakeup loop records them as latency instead).
  pub missed: u64,

  /// Median, µs.
  pub p50_us: f64,

  /// 99th percentile, µs.
  pub p99_us: f64,

  /// 99.9th percentile, µs.
  pub p999_us: f64,

  /// Largest sample, µs.
  pub max_us: f64,

  /// Mean, µs.
  pub mean_us: f64,
}

/// The `psi` record: deltas of the PSI `total=` counters and `pgmajfault`.
#[derive(Debug, Serialize)]
pub struct PsiRecord {
  /// `window` (one sample interval) or `run` (the whole run).
  pub scope: &'static str,

  /// Seconds since the probe started, at the end of the span.
  pub elapsed_s: f64,

  /// Length of the span, s.
  pub span_s: f64,

  /// CPU `some` stall, µs.
  pub cpu_some_us: u64,

  /// CPU `full` stall, µs.
  pub cpu_full_us: u64,

  /// Memory `some` stall, µs.
  pub memory_some_us: u64,

  /// Memory `full` stall, µs.
  pub memory_full_us: u64,

  /// I/O `some` stall, µs.
  pub io_some_us: u64,

  /// I/O `full` stall, µs.
  pub io_full_us: u64,

  /// Major page faults in the cgroup.
  pub pgmajfault: u64,
}

/// Nanoseconds to microseconds, rounded to 0.1 µs.
fn us(ns: u64) -> f64 {
  (ns as f64 / 100.0).round() / 10.0
}

/// Nanoseconds to seconds, rounded to 1 ms.
pub fn secs(ns: u64) -> f64 {
  (ns as f64 / 1e6).round() / 1e3
}

/// Collects one loop's samples and sends a `hist` record per window, plus
/// one for the whole run.
#[derive(Debug)]
pub struct Recorder {
  /// Loop name, copied into every record.
  name: &'static str,

  /// Probe start time, ns.
  t0: u64,

  /// Window length, ns.
  window_ns: u64,

  /// Start of the current window, ns.
  window_start: u64,

  /// Samples in the current window.
  window: Histogram,

  /// Samples from every finished window.
  total: Histogram,

  /// Missed ticks in the current window.
  missed_window: u64,

  /// Missed ticks in every finished window.
  missed_total: u64,

  /// Where records go.
  tx: Sender<Record>,
}

impl Recorder {
  /// A recorder for loop `name` that started at `t0`.
  pub fn new(
    name: &'static str,
    t0: u64,
    window_ns: u64,
    tx: Sender<Record>,
  ) -> Self {
    Recorder {
      name,
      t0,
      window_ns,
      window_start: t0,
      window: Histogram::new(),
      total: Histogram::new(),
      missed_window: 0,
      missed_total: 0,
      tx,
    }
  }

  /// Add one latency sample, ns.
  pub fn record(&mut self, ns: u64) {
    self.window.record(ns);
  }

  /// Count `k` skipped schedule ticks.
  pub fn missed(&mut self, k: u64) {
    self.missed_window += k;
  }

  /// Send the window's record if the window has run its course.
  pub fn tick(&mut self, now: u64) {
    if now.saturating_sub(self.window_start) >= self.window_ns {
      self.flush(now);
    }
  }

  /// Send the current window's record and start a new window at `now`.
  fn flush(&mut self, now: u64) {
    let span = now - self.window_start;
    let rec = self.make("window", &self.window, span, now, self.missed_window);
    let _ = self.tx.send(Record::Hist(rec));

    self.total.merge(&self.window);
    self.missed_total += self.missed_window;
    self.window.clear();
    self.missed_window = 0;
    self.window_start = now;
  }

  /// Flush the partial window (if it has samples), then send the run
  /// summary.
  pub fn finish(mut self, now: u64) {
    if !self.window.is_empty() {
      self.flush(now);
    }

    let span = now - self.t0;
    let rec = self.make("run", &self.total, span, now, self.missed_total);
    let _ = self.tx.send(Record::Hist(rec));
  }

  /// Build a `hist` record from `h`.
  fn make(
    &self,
    scope: &'static str,
    h: &Histogram,
    span: u64,
    now: u64,
    missed: u64,
  ) -> HistRecord {
    HistRecord {
      loop_name: self.name,
      scope,
      elapsed_s: secs(now - self.t0),
      span_s: secs(span),
      n: h.len(),
      missed,
      p50_us: us(h.quantile(0.50)),
      p99_us: us(h.quantile(0.99)),
      p999_us: us(h.quantile(0.999)),
      max_us: us(h.max()),
      mean_us: (h.mean() / 100.0).round() / 10.0,
    }
  }
}

/// Recorder tests.
#[cfg(test)]
mod tests {
  use super::*;
  use crate::clock::SEC;
  use std::sync::mpsc::channel;

  /// One full window, one partial window, then the run summary, with
  /// missed ticks carried through and the JSON shape as documented.
  #[test]
  fn recorder_windows_and_summary() {
    let (tx, rx) = channel();
    let mut r = Recorder::new("t", 0, SEC, tx);

    for i in 0..10 {
      r.record(1_000 * (i + 1));
    }

    r.missed(2);
    r.tick(SEC / 2);

    assert!(rx.try_recv().is_err(), "window flushed early");

    r.tick(SEC);
    r.record(5_000_000);
    r.finish(SEC + SEC / 2);

    let recs: Vec<_> = rx.try_iter().collect();

    assert_eq!(recs.len(), 3);

    let Record::Hist(w) = &recs[0] else { panic!() };

    assert_eq!((w.scope, w.n, w.missed), ("window", 10, 2));
    assert_eq!(w.max_us, 10.0);

    let Record::Hist(run) = &recs[2] else {
      panic!()
    };

    assert_eq!((run.scope, run.n, run.missed), ("run", 11, 2));
    assert_eq!(run.max_us, 5000.0);
    assert_eq!(run.span_s, 1.5);

    let json = serde_json::to_string(&recs[2]).unwrap();

    assert!(json.starts_with(r#"{"t":"hist","loop":"t","scope":"run""#));
  }
}
