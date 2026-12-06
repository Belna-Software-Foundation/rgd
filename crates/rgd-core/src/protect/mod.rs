// SPDX-License-Identifier: GPL-3.0-or-later
//! The protect set and the signals around it: who the compositor is, the
//! bus names the session relies on, logind's idle and sleep state, and the
//! focused window.
//!
//! Everything under the user manager's `session.slice` is protected; that
//! is where the victim signal comes from. The Wayland socket's peer is a
//! sanity check on the layout, and its unit is "the compositor unit".

pub mod bus;
pub mod focus;
pub mod session;
pub mod wayland;

pub use focus::{FocusSource, KwinFocus};
