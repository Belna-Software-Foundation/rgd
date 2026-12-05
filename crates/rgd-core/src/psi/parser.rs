// SPDX-License-Identifier: GPL-3.0-or-later
//! Parser for PSI pressure files (`/proc/pressure/*`, `<cgroup>/*.pressure`).
//!
//! Format (docs.kernel.org/accounting/psi.html):
//!
//! ```text
//! some avg10=0.00 avg60=0.00 avg300=0.00 total=75168584
//! full avg10=0.00 avg60=0.00 avg300=0.00 total=67256783
//! ```
//!
//! `total` is cumulative stall time in microseconds. The `full` line is
//! absent for CPU on kernels before 5.13, and system-wide CPU `full` is
//! always zero, so it is optional here.

use thiserror::Error;

/// One line (`some` or `full`) of a pressure file.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PressureLine {
  /// Share of wall time stalled, percent, averaged over 10 s. Diagnostic only.
  pub avg10: f32,

  /// Share of wall time stalled, percent, averaged over 60 s. Diagnostic only.
  pub avg60: f32,

  /// Share of wall time stalled, percent, averaged over 300 s. Diagnostic only.
  pub avg300: f32,

  /// Cumulative stall time, µs. Decisions use deltas of this.
  pub total_us: u64,
}

/// A parsed pressure file.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Pressure {
  /// Time at least one task was stalled.
  pub some: PressureLine,

  /// Time all non-idle tasks were stalled at once; absent on old kernels
  /// for CPU.
  pub full: Option<PressureLine>,
}

/// Why a pressure file failed to parse.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ParseError {
  /// The file has no `some` line.
  #[error("missing `some` line")]
  MissingSome,

  /// A line kind (`some` or `full`) appears twice.
  #[error("duplicate `{0}` line")]
  Duplicate(&'static str),

  /// A line starts with something other than `some` or `full`.
  #[error("unknown line kind `{0}`")]
  UnknownKind(String),

  /// A `key=value` field is malformed or its value doesn't parse.
  #[error("malformed field `{0}`")]
  BadField(String),

  /// A required field is missing from a line.
  #[error("missing field `{0}`")]
  MissingField(&'static str),
}

impl Pressure {
  /// Parse the full contents of a pressure file.
  ///
  /// Blank lines are ignored. Fails if `some` is missing, a line kind is
  /// unknown or repeated, or a field is malformed.
  pub fn parse(input: &str) -> Result<Self, ParseError> {
    let mut some = None;
    let mut full = None;

    for line in input.lines() {
      let line = line.trim();

      if line.is_empty() {
        continue;
      }

      let (kind, rest) = line.split_once(' ').unwrap_or((line, ""));
      let (slot, name) = match kind {
        "some" => (&mut some, "some"),
        "full" => (&mut full, "full"),
        other => return Err(ParseError::UnknownKind(other.to_owned())),
      };

      if slot.is_some() {
        return Err(ParseError::Duplicate(name));
      }

      *slot = Some(PressureLine::parse_fields(rest)?);
    }

    Ok(Pressure {
      some: some.ok_or(ParseError::MissingSome)?,
      full,
    })
  }

  /// Parse from raw bytes, as returned by `pread`.
  pub fn parse_bytes(input: &[u8]) -> Result<Self, ParseError> {
    let s = std::str::from_utf8(input)
      .map_err(|_| ParseError::BadField("<non-utf8 input>".to_owned()))?;

    Self::parse(s)
  }
}

impl PressureLine {
  /// Parse the `key=value` fields that follow `some` or `full`. Unknown keys
  /// are skipped so that fields added by future kernels don't break parsing.
  fn parse_fields(fields: &str) -> Result<Self, ParseError> {
    let (mut avg10, mut avg60, mut avg300, mut total) =
      (None, None, None, None);

    for field in fields.split_ascii_whitespace() {
      let bad = || ParseError::BadField(field.to_owned());
      let (key, value) = field.split_once('=').ok_or_else(bad)?;

      match key {
        "avg10" => avg10 = Some(value.parse::<f32>().map_err(|_| bad())?),
        "avg60" => avg60 = Some(value.parse::<f32>().map_err(|_| bad())?),
        "avg300" => avg300 = Some(value.parse::<f32>().map_err(|_| bad())?),
        "total" => total = Some(value.parse::<u64>().map_err(|_| bad())?),
        _ => {}
      }
    }

    Ok(PressureLine {
      avg10: avg10.ok_or(ParseError::MissingField("avg10"))?,
      avg60: avg60.ok_or(ParseError::MissingField("avg60"))?,
      avg300: avg300.ok_or(ParseError::MissingField("avg300"))?,
      total_us: total.ok_or(ParseError::MissingField("total"))?,
    })
  }
}

/// Parser tests on real samples.
#[cfg(test)]
mod tests {
  use super::*;

  /// `session.slice/cpu.pressure` captured on the main target (Kubuntu 26.04,
  /// kernel 7.0, Plasma 6) on 2026-12-05.
  const SESSION_CPU: &str = concat!(
    "some avg10=0.00 avg60=0.00 avg300=0.00 total=75197055\n",
    "full avg10=0.00 avg60=0.00 avg300=0.00 total=67256783\n",
  );

  /// `/proc/pressure/cpu` from the same machine: system-wide CPU `full` is 0.
  const SYSTEM_CPU: &str = concat!(
    "some avg10=0.00 avg60=0.00 avg300=0.00 total=211059217\n",
    "full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
  );

  /// `/proc/pressure/io` from the same machine, with non-zero averages.
  const SYSTEM_IO: &str = concat!(
    "some avg10=0.08 avg60=0.20 avg300=0.36 total=847006539\n",
    "full avg10=0.08 avg60=0.20 avg300=0.36 total=819265926\n",
  );

  /// A cgroup CPU file yields both totals.
  #[test]
  fn parses_cgroup_cpu() {
    let p = Pressure::parse(SESSION_CPU).unwrap();

    assert_eq!(p.some.total_us, 75_197_055);
    assert_eq!(p.full.unwrap().total_us, 67_256_783);
  }

  /// The averages are parsed as well, even though decisions never use them.
  #[test]
  fn parses_averages() {
    let p = Pressure::parse(SYSTEM_IO).unwrap();

    assert!((p.some.avg10 - 0.08).abs() < 1e-6);
    assert!((p.some.avg60 - 0.20).abs() < 1e-6);
    assert!((p.some.avg300 - 0.36).abs() < 1e-6);
    assert_eq!(p.full.unwrap().total_us, 819_265_926);
  }

  /// System-wide CPU `full` parses as zero.
  #[test]
  fn system_cpu_full_is_zero() {
    let p = Pressure::parse(SYSTEM_CPU).unwrap();

    assert_eq!(p.full.unwrap().total_us, 0);
  }

  /// A file with only a `some` line is valid.
  #[test]
  fn full_line_optional() {
    let p = Pressure::parse("some avg10=1.50 avg60=0.20 avg300=0.00 total=42")
      .unwrap();

    assert_eq!(p.some.total_us, 42);
    assert!(p.full.is_none());
  }

  /// Raw bytes parse the same as a string.
  #[test]
  fn parses_bytes() {
    let p = Pressure::parse_bytes(SESSION_CPU.as_bytes()).unwrap();

    assert_eq!(p.some.total_us, 75_197_055);
  }

  /// Fields a future kernel might add are ignored.
  #[test]
  fn tolerates_unknown_fields() {
    let p = Pressure::parse(
      "some avg10=0.00 avg60=0.00 avg300=0.00 total=7 avg1=0.00",
    )
    .unwrap();

    assert_eq!(p.some.total_us, 7);
  }

  /// Every malformed input maps to the right error.
  #[test]
  fn rejects_garbage() {
    assert_eq!(Pressure::parse(""), Err(ParseError::MissingSome));
    assert_eq!(
      Pressure::parse("full avg10=0 avg60=0 avg300=0 total=1"),
      Err(ParseError::MissingSome)
    );
    assert!(matches!(
      Pressure::parse("some avg10=x avg60=0 avg300=0 total=1"),
      Err(ParseError::BadField(_))
    ));
    assert_eq!(
      Pressure::parse("some avg10=0 avg60=0 avg300=0"),
      Err(ParseError::MissingField("total"))
    );
    assert!(matches!(
      Pressure::parse("half avg10=0 avg60=0 avg300=0 total=1"),
      Err(ParseError::UnknownKind(_))
    ));
    assert_eq!(
      Pressure::parse(concat!(
        "some avg10=0 avg60=0 avg300=0 total=1\n",
        "some avg10=0 avg60=0 avg300=0 total=2",
      )),
      Err(ParseError::Duplicate("some"))
    );
  }
}
