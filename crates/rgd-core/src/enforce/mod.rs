// SPDX-License-Identifier: GPL-3.0-or-later
//! Enforcement backends and the state that makes every change reversible:
//! systemd properties through the user manager, direct cgroupfs writes,
//! the ledger, and the restore path shared by `rgctl panic`, startup
//! reconciliation and shutdown.

pub mod enforcer;
pub mod ledger;
pub mod props;
pub mod restore;
pub mod systemd;

pub use enforcer::{Applied, Change, Done, Enforcer, State};
pub use ledger::{Entry, Ledger};
pub use props::PropValue;
pub use systemd::{Systemd, SystemdError};
