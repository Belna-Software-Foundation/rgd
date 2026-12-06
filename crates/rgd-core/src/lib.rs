// SPDX-License-Identifier: GPL-3.0-or-later
//! Core library of rgd, the Responsiveness Guardian Daemon.
//!
//! So far: the PSI parser, sampler and hot/calm tracker, cgroup path
//! discovery, and the configuration defaults.

pub mod cgroup;
pub mod config;
pub mod psi;
