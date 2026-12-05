// SPDX-License-Identifier: GPL-3.0-or-later
//! CLOCK_MONOTONIC in nanoseconds, absolute sleeps, and fixed schedules.

use nix::errno::Errno;
use nix::sys::time::TimeSpec;
use nix::time::{ClockId, ClockNanosleepFlags, clock_gettime, clock_nanosleep};

/// One millisecond in nanoseconds.
pub const MS: u64 = 1_000_000;

/// One second in nanoseconds.
pub const SEC: u64 = 1_000_000_000;

/// Current CLOCK_MONOTONIC time in nanoseconds.
pub fn mono_ns() -> u64 {
  let ts = clock_gettime(ClockId::CLOCK_MONOTONIC)
    .expect("CLOCK_MONOTONIC is always available");

  ts.tv_sec() as u64 * SEC + ts.tv_nsec() as u64
}

/// Sleep until CLOCK_MONOTONIC reaches `deadline_ns` (TIMER_ABSTIME), so a
/// late wakeup never shifts the deadlines after it.
pub fn sleep_until(deadline_ns: u64) {
  let ts = TimeSpec::new((deadline_ns / SEC) as _, (deadline_ns % SEC) as _);

  loop {
    match clock_nanosleep(
      ClockId::CLOCK_MONOTONIC,
      ClockNanosleepFlags::TIMER_ABSTIME,
      &ts,
    ) {
      Ok(_) => return,
      Err(Errno::EINTR) => continue,
      Err(e) => panic!("clock_nanosleep: {e}"),
    }
  }
}

/// A fixed-period absolute schedule.
#[derive(Debug)]
pub struct Schedule {
  /// The next deadline, CLOCK_MONOTONIC ns.
  next: u64,

  /// Distance between deadlines, ns.
  period: u64,
}

impl Schedule {
  /// A schedule whose first deadline is one period after `start`.
  pub fn new(start: u64, period: u64) -> Self {
    Schedule {
      next: start + period,
      period,
    }
  }

  /// The next deadline.
  pub fn deadline(&self) -> u64 {
    self.next
  }

  /// Move to the following deadline.
  pub fn advance(&mut self) {
    self.next += self.period;
  }

  /// After an iteration that finished at `now`, move past every deadline
  /// that already went by without running and return how many there were.
  /// For loops that measure an operation, not the wakeup itself.
  pub fn skip_missed(&mut self, now: u64) -> u64 {
    self.advance();

    if now < self.next {
      return 0;
    }

    let missed = (now - self.next) / self.period + 1;

    self.next += missed * self.period;

    missed
  }
}

/// Clock and schedule tests.
#[cfg(test)]
mod tests {
  use super::*;

  /// Overruns skip exactly the deadlines that passed.
  #[test]
  fn schedule_skips_missed_deadlines() {
    let mut s = Schedule::new(0, 10);

    assert_eq!(s.deadline(), 10);

    // Finished before the next deadline (20).
    assert_eq!(s.skip_missed(12), 0);
    assert_eq!(s.deadline(), 20);

    // 30, 40 and 50 went by.
    assert_eq!(s.skip_missed(55), 3);
    assert_eq!(s.deadline(), 60);

    // Landing exactly on 70 counts as missing it.
    assert_eq!(s.skip_missed(70), 1);
    assert_eq!(s.deadline(), 80);
  }

  /// An absolute sleep never returns early.
  #[test]
  fn monotonic_advances() {
    let a = mono_ns();

    sleep_until(a + MS);

    assert!(mono_ns() >= a + MS);
  }
}
