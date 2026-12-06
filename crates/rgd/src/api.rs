// SPDX-License-Identifier: GPL-3.0-or-later
//! The public D-Bus API on `org.bbelna.Rgd1` (session bus), object
//! `/org/bbelna/Rgd1`: what rgd tracks and protects, and recent session
//! pressure, as JSON strings; `Escalated` and `Deescalated` signals on
//! every level change.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use serde_json::json;
use zbus::Connection;
use zbus::object_server::SignalEmitter;

/// The API object.
pub const PATH: &str = "/org/bbelna/Rgd1";

/// The API interface.
pub const IFACE: &str = "org.bbelna.Rgd1";

/// Pressure samples kept for `GetPressureHistory`: two minutes at one per
/// second.
const HISTORY: usize = 120;

/// What the API serves, kept current by the daemon.
#[derive(Debug, Default)]
pub struct State {
  /// `GetTracked` JSON.
  pub tracked: String,

  /// `GetProtected` JSON.
  pub protected: String,

  /// Session stall shares per resource, with CLOCK_MONOTONIC ns, oldest
  /// first.
  pub history: VecDeque<(u64, [f64; 3])>,
}

impl State {
  /// Record a pressure sample.
  pub fn push_pressure(&mut self, now: u64, share: [f64; 3]) {
    if self.history.len() == HISTORY {
      self.history.pop_front();
    }

    self.history.push_back((now, share));
  }
}

/// Shared API state.
pub type Shared = Arc<Mutex<State>>;

/// The served interface.
#[derive(Debug)]
struct Api {
  /// The state.
  state: Shared,
}

#[zbus::interface(name = "org.bbelna.Rgd1")]
impl Api {
  /// Every tracked target with its levels and current limits, as JSON.
  fn get_tracked(&self) -> String {
    let s = self.state.lock().expect("API state lock");

    if s.tracked.is_empty() {
      "[]".to_owned()
    } else {
      s.tracked.clone()
    }
  }

  /// The protect set: compositor unit, session units and extras, as JSON.
  fn get_protected(&self) -> String {
    let s = self.state.lock().expect("API state lock");

    if s.protected.is_empty() {
      "{}".to_owned()
    } else {
      s.protected.clone()
    }
  }

  /// Session `some` stall share per resource over the last two minutes,
  /// as JSON: `[{"mono_ns", "cpu", "memory", "io"}, …]`.
  fn get_pressure_history(&self) -> String {
    let s = self.state.lock().expect("API state lock");
    let list: Vec<_> = s
      .history
      .iter()
      .map(|(t, sh)| {
        json!({ "mono_ns": t, "cpu": sh[0], "memory": sh[1], "io": sh[2] })
      })
      .collect();

    serde_json::Value::Array(list).to_string()
  }

  /// A target moved up a ladder: target, resource, from, to, why.
  #[zbus(signal)]
  async fn escalated(
    emitter: &SignalEmitter<'_>,
    target: &str,
    resource: &str,
    from: u8,
    to: u8,
    why: &str,
  ) -> zbus::Result<()>;

  /// A target moved down a ladder: target, resource, from, to, why.
  #[zbus(signal)]
  async fn deescalated(
    emitter: &SignalEmitter<'_>,
    target: &str,
    resource: &str,
    from: u8,
    to: u8,
    why: &str,
  ) -> zbus::Result<()>;
}

/// Serve the API on `conn`.
pub async fn serve(conn: &Connection, state: Shared) -> zbus::Result<()> {
  conn.object_server().at(PATH, Api { state }).await?;

  Ok(())
}

/// Emit `Escalated` or `Deescalated` (target, resource, from, to, why).
pub async fn level_changed(
  conn: &Connection,
  target: &str,
  resource: &str,
  from: u8,
  to: u8,
  why: &str,
) {
  let member = if to > from {
    "Escalated"
  } else {
    "Deescalated"
  };
  let body = (target, resource, from, to, why);
  let _ = conn
    .emit_signal(None::<&str>, PATH, IFACE, member, &body)
    .await;
}
