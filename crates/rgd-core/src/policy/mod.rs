// SPDX-License-Identifier: GPL-3.0-or-later
//! Policy: who is to blame, what to do about it, and when.

pub mod attributor;
pub mod baseline;
pub mod coredump;
pub mod ladder;
pub mod oomd;
pub mod state;
pub mod target;

pub use attributor::{Attributor, Consumer, Criteria, Qualified, qualify};
pub use ladder::{Basis, Desired, Limits, Victim};
pub use state::{Context, Engine, EngineConfig, Event, TargetUsage, Tracked};
pub use target::{Domain, Reach, Target, Via};
