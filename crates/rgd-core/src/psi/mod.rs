// SPDX-License-Identifier: GPL-3.0-or-later
//! Pressure Stall Information.
//!
//! Decisions use deltas of the `total=` counters, never `avg10`, which
//! smears a one-second spike and takes many seconds to decay.

pub mod parser;

pub use parser::{ParseError, Pressure, PressureLine};

/// The three PSI resources rgd watches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Resource {
  /// CPU: runnable tasks waiting for a CPU.
  Cpu,

  /// Memory: tasks stalled in reclaim, refaults or swap-in.
  Memory,

  /// I/O: tasks waiting on block I/O.
  Io,
}

impl Resource {
  /// Every resource, in the order rgd reports them.
  pub const ALL: [Resource; 3] =
    [Resource::Cpu, Resource::Memory, Resource::Io];

  /// File name of this resource's pressure file in a cgroup directory.
  pub fn file_name(self) -> &'static str {
    match self {
      Resource::Cpu => "cpu.pressure",
      Resource::Memory => "memory.pressure",
      Resource::Io => "io.pressure",
    }
  }

  /// Short lowercase name, as in `/proc/pressure/<name>` and in logs.
  pub fn as_str(self) -> &'static str {
    match self {
      Resource::Cpu => "cpu",
      Resource::Memory => "memory",
      Resource::Io => "io",
    }
  }
}
