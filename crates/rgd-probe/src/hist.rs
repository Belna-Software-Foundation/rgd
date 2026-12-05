// SPDX-License-Identifier: GPL-3.0-or-later
//! Log-linear latency histogram (nanoseconds).
//!
//! Values below 64 ns are exact. Above that, each power-of-two octave is
//! split into 32 sub-buckets, so a reported quantile is at most ~3% above
//! the true value (the bucket's upper bound, clamped to the exact max).
//! Fixed memory: 1920 counters.

/// log2 of the number of sub-buckets per octave.
const SUB_BITS: u32 = 5;

/// Sub-buckets per octave.
const SUB: usize = 1 << SUB_BITS;

/// Values below this are stored exactly, one bucket each.
const LINEAR: u64 = 2 * SUB as u64;

/// Total bucket count: enough octaves to cover all of `u64`.
const BUCKETS: usize = (64 - SUB_BITS as usize) * SUB + SUB;

/// A fixed-size latency histogram.
#[derive(Clone)]
pub struct Histogram {
  /// Sample count per bucket.
  counts: Box<[u64]>,

  /// Total number of samples.
  n: u64,

  /// Exact largest sample.
  max: u64,

  /// Exact sum of all samples, for the mean.
  sum: u128,
}

impl std::fmt::Debug for Histogram {
  /// Prints the summary fields only, not the 1920 counters.
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("Histogram")
      .field("n", &self.n)
      .field("max", &self.max)
      .finish_non_exhaustive()
  }
}

impl Default for Histogram {
  /// An empty histogram.
  fn default() -> Self {
    Self::new()
  }
}

/// Bucket index for value `v`.
fn index(v: u64) -> usize {
  if v < LINEAR {
    return v as usize;
  }

  let exp = 63 - v.leading_zeros();
  let shift = exp - SUB_BITS;

  shift as usize * SUB + (v >> shift) as usize
}

/// Largest value that lands in bucket `idx`.
fn upper(idx: usize) -> u64 {
  if idx < LINEAR as usize {
    return idx as u64;
  }

  let shift = idx / SUB - 1;
  let m = (idx % SUB + SUB) as u64;

  (m << shift) + ((1u64 << shift) - 1)
}

impl Histogram {
  /// An empty histogram.
  pub fn new() -> Self {
    Histogram {
      counts: vec![0; BUCKETS].into_boxed_slice(),
      n: 0,
      max: 0,
      sum: 0,
    }
  }

  /// Add one sample.
  pub fn record(&mut self, v: u64) {
    self.counts[index(v)] += 1;
    self.n += 1;
    self.max = self.max.max(v);
    self.sum += u128::from(v);
  }

  /// Number of samples.
  pub fn len(&self) -> u64 {
    self.n
  }

  /// Whether there are no samples.
  pub fn is_empty(&self) -> bool {
    self.n == 0
  }

  /// Exact largest sample (0 when empty).
  pub fn max(&self) -> u64 {
    self.max
  }

  /// Exact mean (0 when empty).
  pub fn mean(&self) -> f64 {
    if self.n == 0 {
      return 0.0;
    }

    self.sum as f64 / self.n as f64
  }

  /// Value at quantile `q` in `[0, 1]`: the smallest bucket bound covering
  /// at least `ceil(q·n)` samples, clamped to the max. Zero when empty.
  pub fn quantile(&self, q: f64) -> u64 {
    if self.n == 0 {
      return 0;
    }

    let rank = ((q * self.n as f64).ceil() as u64).clamp(1, self.n);
    let mut seen = 0;

    for (idx, &c) in self.counts.iter().enumerate() {
      seen += c;

      if seen >= rank {
        return upper(idx).min(self.max);
      }
    }

    self.max
  }

  /// Add every sample of `other` to this histogram.
  pub fn merge(&mut self, other: &Histogram) {
    for (a, b) in self.counts.iter_mut().zip(other.counts.iter()) {
      *a += b;
    }

    self.n += other.n;
    self.max = self.max.max(other.max);
    self.sum += other.sum;
  }

  /// Remove all samples.
  pub fn clear(&mut self) {
    self.counts.fill(0);
    self.n = 0;
    self.max = 0;
    self.sum = 0;
  }
}

/// Histogram tests.
#[cfg(test)]
mod tests {
  use super::*;

  /// Buckets tile `u64` with no gaps: each bucket's upper bound maps back to
  /// it, and the next value maps to the next bucket.
  #[test]
  fn index_and_upper_are_consistent() {
    for idx in 0..BUCKETS - 1 {
      let u = upper(idx);

      assert_eq!(index(u), idx, "upper({idx})={u}");
      assert_eq!(index(u + 1), idx + 1, "upper({idx})+1");
    }

    assert_eq!(upper(BUCKETS - 1), u64::MAX);
    assert_eq!(index(u64::MAX), BUCKETS - 1);
  }

  /// Values below 64 ns come back exactly.
  #[test]
  fn small_values_exact() {
    let mut h = Histogram::new();

    for v in 0..64 {
      h.record(v);
    }

    assert_eq!(h.quantile(0.5), 31);
    assert_eq!(h.quantile(1.0), 63);
    assert_eq!(h.quantile(0.0), 0);
  }

  /// A quantile is never below the true value and at most 1/32 above it.
  #[test]
  fn relative_error_bounded() {
    let values = [100u64, 1_000, 65_537, 1_000_000, 123_456_789, 10u64.pow(10)];

    for v in values {
      let mut h = Histogram::new();

      // A huge second sample keeps the clamp to max from hiding the bound.
      h.record(v);
      h.record(u64::MAX / 2);

      let got = h.quantile(0.5);

      assert!(got >= v, "{got} < {v}");
      assert!((got - v) as f64 / v as f64 <= 1.0 / 32.0, "{got} vs {v}");
    }
  }

  /// Quantiles of a uniform 1 µs–100 ms spread land within 3.5%.
  #[test]
  fn quantiles_on_uniform() {
    let mut h = Histogram::new();

    for v in 1..=100_000u64 {
      h.record(v * 1000);
    }

    let close = |q: f64, want: f64| {
      let got = h.quantile(q) as f64;

      assert!((got / want - 1.0).abs() < 0.035, "q{q}: {got} vs {want}");
    };

    close(0.5, 50_000_000.0);
    close(0.99, 99_000_000.0);
    close(0.999, 99_900_000.0);

    assert_eq!(h.quantile(1.0), 100_000_000);
    assert_eq!(h.max(), 100_000_000);
    assert!((h.mean() - 50_000_500.0).abs() < 1.0);
  }

  /// Merging combines counts, max and sum; clearing empties everything.
  #[test]
  fn merge_and_clear() {
    let mut a = Histogram::new();
    let mut b = Histogram::new();

    a.record(10);
    b.record(5_000);
    b.record(7);
    a.merge(&b);

    assert_eq!(a.len(), 3);
    assert_eq!(a.max(), 5_000);
    assert_eq!(a.quantile(0.0), 7);

    a.clear();

    assert!(a.is_empty());
    assert_eq!(a.quantile(0.99), 0);
  }
}
