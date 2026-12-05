// SPDX-License-Identifier: GPL-3.0-or-later
//! Core library of rgd, the Responsiveness Guardian Daemon.
//!
//! Only the pieces the probe needs exist so far: the PSI parser
//! and cgroup path discovery.

pub mod cgroup;
pub mod psi;
