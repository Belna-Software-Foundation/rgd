// SPDX-License-Identifier: GPL-3.0-or-later
//! Core library of rgd, the Responsiveness Guardian Daemon.
//!
//! The PSI parser, sampler and hot/calm tracker; cgroup discovery, the
//! tree walk, usage collectors and breadcrumbs; culprit attribution, target
//! resolution, the ladders, the policy engine, the oomd guard and the
//! baseline; the enforcement backends, ledger and restore path; the protect
//! set and focus source; and the configuration.

pub mod cgroup;
pub mod config;
pub mod enforce;
pub mod policy;
pub mod protect;
pub mod psi;
