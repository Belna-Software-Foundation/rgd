// SPDX-License-Identifier: GPL-3.0-or-later
//! Configuration, with the default values.
//!
//! Only the keys the observer uses so far. Loading from a file comes
//! later; until then the defaults are all there is.

use crate::psi::Resource;

/// A value per PSI resource.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PerResource<T> {
  /// CPU.
  pub cpu: T,

  /// Memory.
  pub memory: T,

  /// I/O.
  pub io: T,
}

impl<T: Copy> PerResource<T> {
  /// The value for `r`.
  pub fn get(&self, r: Resource) -> T {
    match r {
      Resource::Cpu => self.cpu,
      Resource::Memory => self.memory,
      Resource::Io => self.io,
    }
  }
}

/// `sample.*`: how often things are read.
#[derive(Debug, Clone, PartialEq)]
pub struct SampleConfig {
  /// Fast loop interval: how often the victims' pressure files are read,
  /// ms.
  pub interval_ms: u64,

  /// Usage tick interval, while it runs, ms.
  pub usage_tick_ms: u64,

  /// Window the hot test looks back over, ms.
  pub window_ms: u64,
}

/// `hot.*`: when a resource counts as hot.
#[derive(Debug, Clone, PartialEq)]
pub struct HotConfig {
  /// Share of the window `session.slice` must stall, 0–1. The compositor
  /// unit's threshold is half of this.
  pub session: PerResource<f64>,
}

/// `quiet.*`: how long things must stay quiet.
#[derive(Debug, Clone, PartialEq)]
pub struct QuietConfig {
  /// The quiet period `q`, s.
  pub q_s: u64,
}

/// The whole configuration.
#[derive(Debug, Clone, PartialEq)]
pub struct Config {
  /// `sample.*`.
  pub sample: SampleConfig,

  /// `hot.*`.
  pub hot: HotConfig,

  /// `quiet.*`.
  pub quiet: QuietConfig,
}

impl Default for Config {
  /// The defaults. Changing one needs bench numbers.
  fn default() -> Self {
    Config {
      sample: SampleConfig {
        interval_ms: 500,
        usage_tick_ms: 1000,
        window_ms: 1000,
      },
      hot: HotConfig {
        session: PerResource {
          cpu: 0.20,
          memory: 0.05,
          io: 0.10,
        },
      },
      quiet: QuietConfig { q_s: 5 },
    }
  }
}
