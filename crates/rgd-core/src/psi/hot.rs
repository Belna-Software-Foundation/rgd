// SPDX-License-Identifier: GPL-3.0-or-later
//! Hot/calm state of one resource for the session victim.
//!
//! - **Hot:** over the last window, `session.slice` stalled at least the
//!   threshold, or the compositor unit at least half of it.
//! - **Calm:** both stayed below half their own threshold continuously for
//!   the quiet period.
//!
//! In between, the state doesn't change.

/// Stall shares (0–1) the session victim showed over one window.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SessionStall {
  /// `session.slice`.
  pub session: f64,

  /// The compositor's unit, when it is known.
  pub compositor: Option<f64>,
}

impl SessionStall {
  /// True when this window is hot for `threshold`.
  fn is_hot(&self, threshold: f64) -> bool {
    self.session >= threshold
      || self.compositor.is_some_and(|c| c >= threshold / 2.0)
  }

  /// True when this window is below half the threshold for both victims.
  fn is_quiet(&self, threshold: f64) -> bool {
    self.session < threshold / 2.0
      && self.compositor.is_none_or(|c| c < threshold / 4.0)
  }
}

/// A change of state, as returned by [`HotTracker::update`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transition {
  /// The resource just turned hot.
  Hot,

  /// The resource just turned calm.
  Calm {
    /// How long it had been hot, ns.
    hot_for_ns: u64,
  },
}

/// Hot/calm state machine for one resource.
#[derive(Debug, Clone, Default)]
pub struct HotTracker {
  /// When the resource turned hot, CLOCK_MONOTONIC ns; `None` while calm.
  hot_since: Option<u64>,

  /// While hot: when the current unbroken quiet stretch began.
  quiet_since: Option<u64>,
}

impl HotTracker {
  /// True while the resource is hot.
  pub fn is_hot(&self) -> bool {
    self.hot_since.is_some()
  }

  /// When the resource turned hot, if it is hot.
  pub fn hot_since(&self) -> Option<u64> {
    self.hot_since
  }

  /// Feed one window's stall, measured at `now_ns`. Returns the transition,
  /// if this window caused one.
  pub fn update(
    &mut self,
    now_ns: u64,
    stall: SessionStall,
    threshold: f64,
    quiet_ns: u64,
  ) -> Option<Transition> {
    let Some(since) = self.hot_since else {
      if stall.is_hot(threshold) {
        self.hot_since = Some(now_ns);
        self.quiet_since = None;

        return Some(Transition::Hot);
      }

      return None;
    };

    if !stall.is_quiet(threshold) {
      self.quiet_since = None;

      return None;
    }

    let quiet_since = *self.quiet_since.get_or_insert(now_ns);

    if now_ns - quiet_since < quiet_ns {
      return None;
    }

    self.hot_since = None;
    self.quiet_since = None;

    Some(Transition::Calm {
      hot_for_ns: now_ns - since,
    })
  }

  /// Drop back to calm without reporting a transition, for example when
  /// samples are being discarded.
  pub fn reset(&mut self) {
    *self = HotTracker::default();
  }
}

/// Tests for the state machine.
#[cfg(test)]
mod tests {
  use super::*;

  /// One second, ns.
  const S: u64 = 1_000_000_000;

  /// Threshold used throughout: 10%.
  const T: f64 = 0.10;

  /// A stall with no compositor reading.
  fn session(share: f64) -> SessionStall {
    SessionStall {
      session: share,
      compositor: None,
    }
  }

  /// Turns hot at the threshold, not just under it.
  #[test]
  fn turns_hot_at_threshold() {
    let mut h = HotTracker::default();

    assert_eq!(h.update(0, session(0.099), T, 5 * S), None);
    assert_eq!(
      h.update(S / 2, session(0.10), T, 5 * S),
      Some(Transition::Hot)
    );
    assert_eq!(h.hot_since(), Some(S / 2));
  }

  /// The compositor counts at half the threshold.
  #[test]
  fn compositor_at_half() {
    let mut h = HotTracker::default();
    let s = SessionStall {
      session: 0.0,
      compositor: Some(0.05),
    };

    assert_eq!(h.update(0, s, T, 5 * S), Some(Transition::Hot));
  }

  /// Calm needs the full quiet period below half the threshold; a window
  /// at or above half restarts it.
  #[test]
  fn calm_needs_unbroken_quiet() {
    let mut h = HotTracker::default();

    h.update(0, session(0.5), T, 5 * S);

    assert_eq!(h.update(S, session(0.01), T, 5 * S), None);
    assert_eq!(h.update(3 * S, session(0.05), T, 5 * S), None);
    assert_eq!(h.update(4 * S, session(0.01), T, 5 * S), None);
    assert_eq!(h.update(8 * S, session(0.01), T, 5 * S), None);
    assert_eq!(
      h.update(9 * S, session(0.01), T, 5 * S),
      Some(Transition::Calm { hot_for_ns: 9 * S })
    );
    assert!(!h.is_hot());
  }

  /// Between half and the full threshold, a hot resource stays hot and a
  /// calm one stays calm.
  #[test]
  fn hysteresis_band() {
    let mut calm = HotTracker::default();
    let mut hot = HotTracker::default();

    hot.update(0, session(0.2), T, S);

    for i in 1..20 {
      assert_eq!(calm.update(i * S, session(0.07), T, S), None);
      assert_eq!(hot.update(i * S, session(0.07), T, S), None);
    }

    assert!(!calm.is_hot());
    assert!(hot.is_hot());
  }

  /// A compositor still above a quarter of the threshold keeps it hot.
  #[test]
  fn compositor_blocks_calm() {
    let mut h = HotTracker::default();
    let s = SessionStall {
      session: 0.0,
      compositor: Some(0.03),
    };

    h.update(0, session(0.5), T, S);

    for i in 1..10 {
      assert_eq!(h.update(i * S, s, T, S), None);
    }

    assert!(h.is_hot());
  }

  /// `reset` returns to calm silently.
  #[test]
  fn reset_is_silent() {
    let mut h = HotTracker::default();

    h.update(0, session(0.5), T, S);
    h.reset();

    assert!(!h.is_hot());
    assert_eq!(h.update(S, session(0.0), T, S), None);
  }
}
