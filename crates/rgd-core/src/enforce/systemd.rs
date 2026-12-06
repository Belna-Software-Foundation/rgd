// SPDX-License-Identifier: GPL-3.0-or-later
//! The user manager over the session bus (and the system manager over the
//! system bus, for reading), with a bounded timeout on every call.
//!
//! The manager and the bus can be stuck in reclaim exactly when rgd calls,
//! so a call that doesn't answer in time fails with
//! [`SystemdError::Timeout`], and the caller falls back to cgroupfs.

use std::time::Duration;

use thiserror::Error;
use zbus::Connection;
use zbus::message::Message;
use zbus::wire::{OwnedObjectPath, OwnedVariant, Variant};

use super::props::{PropValue, is_device_list};

/// The manager's bus name.
const DEST: &str = "org.freedesktop.systemd1";

/// The manager's object.
const MANAGER_PATH: &str = "/org/freedesktop/systemd1";

/// The manager's interface.
const MANAGER: &str = "org.freedesktop.systemd1.Manager";

/// Why a systemd call failed.
#[derive(Debug, Error)]
pub enum SystemdError {
  /// The call didn't answer within the timeout.
  #[error("no answer within {0:?}")]
  Timeout(Duration),

  /// The bus or the manager returned an error.
  #[error("{0}")]
  Bus(#[from] zbus::Error),

  /// A reply had an unexpected shape.
  #[error("unexpected reply: {0}")]
  Decode(String),
}

/// Result of a systemd call.
pub type Result<T> = std::result::Result<T, SystemdError>;

/// The D-Bus interface that carries cgroup properties for `unit`, from its
/// type suffix.
pub fn unit_interface(unit: &str) -> &'static str {
  match unit.rsplit_once('.').map(|(_, s)| s) {
    Some("service") => "org.freedesktop.systemd1.Service",
    Some("scope") => "org.freedesktop.systemd1.Scope",
    Some("slice") => "org.freedesktop.systemd1.Slice",
    Some("socket") => "org.freedesktop.systemd1.Socket",
    Some("mount") => "org.freedesktop.systemd1.Mount",
    Some("swap") => "org.freedesktop.systemd1.Swap",
    _ => "org.freedesktop.systemd1.Unit",
  }
}

/// A systemd manager connection.
#[derive(Debug, Clone)]
pub struct Systemd {
  /// The bus connection.
  conn: Connection,

  /// Bound on every call.
  timeout: Duration,
}

/// Turn a property value into a variant for `SetUnitProperties`.
fn to_variant(v: &PropValue) -> Variant<'static> {
  match v {
    PropValue::U64(x) => Variant::U64(*x),
    PropValue::Devices(list) => Variant::from(list.clone()),
  }
}

/// Turn a variant read back from systemd into a property value.
fn from_variant(prop: &str, v: &Variant<'_>) -> Result<PropValue> {
  if is_device_list(prop) {
    let owned = OwnedVariant::try_from(v)?;
    let list: Vec<(String, u64)> = Vec::try_from(owned)
      .map_err(|e| SystemdError::Decode(format!("{prop}: {e}")))?;

    return Ok(PropValue::Devices(list));
  }

  match v {
    Variant::U64(x) => Ok(PropValue::U64(*x)),
    other => Err(SystemdError::Decode(format!("{prop}: {other:?}"))),
  }
}

impl Systemd {
  /// The user manager, over the session bus.
  pub async fn user(timeout: Duration) -> Result<Self> {
    let conn = tokio::time::timeout(timeout, Connection::session())
      .await
      .map_err(|_| SystemdError::Timeout(timeout))??;

    Ok(Systemd { conn, timeout })
  }

  /// The system manager, over the system bus (rgd only reads from it).
  pub async fn system(timeout: Duration) -> Result<Self> {
    let conn = tokio::time::timeout(timeout, Connection::system())
      .await
      .map_err(|_| SystemdError::Timeout(timeout))??;

    Ok(Systemd { conn, timeout })
  }

  /// A manager on an existing connection.
  pub fn on(conn: Connection, timeout: Duration) -> Self {
    Systemd { conn, timeout }
  }

  /// The underlying connection.
  pub fn connection(&self) -> &Connection {
    &self.conn
  }

  /// Call `method` on `iface` at `path`, within the timeout.
  async fn call<B>(
    &self,
    path: &str,
    iface: &str,
    method: &str,
    body: &B,
  ) -> Result<Message>
  where
    B: serde::Serialize + zbus::wire::DynamicType,
  {
    let fut =
      self
        .conn
        .call_method(Some(DEST), path, Some(iface), method, body);

    tokio::time::timeout(self.timeout, fut)
      .await
      .map_err(|_| SystemdError::Timeout(self.timeout))?
      .map_err(SystemdError::from)
  }

  /// Object path of a unit, loading it if needed.
  pub async fn load_unit(&self, unit: &str) -> Result<OwnedObjectPath> {
    let reply = self
      .call(MANAGER_PATH, MANAGER, "LoadUnit", &(unit,))
      .await?;

    Ok(reply.body().deserialize::<OwnedObjectPath>()?)
  }

  /// Read property `prop` of interface `iface` on `unit`.
  pub async fn get_raw(
    &self,
    unit: &str,
    iface: &str,
    prop: &str,
  ) -> Result<OwnedVariant> {
    let path = self.load_unit(unit).await?;
    let reply = self
      .call(
        path.as_str(),
        "org.freedesktop.DBus.Properties",
        "Get",
        &(iface, prop),
      )
      .await?;

    Ok(reply.body().deserialize::<OwnedVariant>()?)
  }

  /// Read cgroup property `prop` of `unit` as a [`PropValue`].
  pub async fn get(&self, unit: &str, prop: &str) -> Result<PropValue> {
    let v = self.get_raw(unit, unit_interface(unit), prop).await?;

    from_variant(prop, &v)
  }

  /// Read a string property of `unit` from its type interface or `Unit`.
  pub async fn get_string(
    &self,
    unit: &str,
    iface: &str,
    prop: &str,
  ) -> Result<String> {
    let v = self.get_raw(unit, iface, prop).await?;

    match &*v {
      Variant::Str(s) => Ok(s.to_string()),
      other => Err(SystemdError::Decode(format!("{prop}: {other:?}"))),
    }
  }

  /// `LoadState` of `unit` (`loaded`, `not-found` …).
  pub async fn load_state(&self, unit: &str) -> Result<String> {
    self
      .get_string(unit, "org.freedesktop.systemd1.Unit", "LoadState")
      .await
  }

  /// `ActiveState` of `unit` (`active`, `inactive` …).
  pub async fn active_state(&self, unit: &str) -> Result<String> {
    self
      .get_string(unit, "org.freedesktop.systemd1.Unit", "ActiveState")
      .await
  }

  /// Set `props` on `unit` at runtime (`runtime = true`: logout or reboot
  /// undoes them).
  pub async fn set(
    &self,
    unit: &str,
    props: &[(String, PropValue)],
  ) -> Result<()> {
    let list: Vec<(&str, Variant<'static>)> = props
      .iter()
      .map(|(k, v)| (k.as_str(), to_variant(v)))
      .collect();

    self
      .call(
        MANAGER_PATH,
        MANAGER,
        "SetUnitProperties",
        &(unit, true, list),
      )
      .await
      .map(|_| ())
  }

  /// Put `props` back on `unit`. Setting a device list only adds or
  /// replaces entries, so a device list with entries is cleared first:
  /// devices rgd added and the original lacked would otherwise stay
  /// limited.
  pub async fn put_back(
    &self,
    unit: &str,
    props: &[(String, PropValue)],
  ) -> Result<()> {
    let clear: Vec<(String, PropValue)> = props
      .iter()
      .filter(|(k, v)| {
        is_device_list(k) && !matches!(v, PropValue::Devices(d) if d.is_empty())
      })
      .map(|(k, _)| (k.clone(), PropValue::Devices(Vec::new())))
      .collect();

    if !clear.is_empty() {
      self.set(unit, &clear).await?;
    }

    self.set(unit, props).await
  }

  /// Freeze `unit`.
  pub async fn freeze(&self, unit: &str) -> Result<()> {
    self
      .call(MANAGER_PATH, MANAGER, "FreezeUnit", &(unit,))
      .await
      .map(|_| ())
  }

  /// Thaw `unit`.
  pub async fn thaw(&self, unit: &str) -> Result<()> {
    self
      .call(MANAGER_PATH, MANAGER, "ThawUnit", &(unit,))
      .await
      .map(|_| ())
  }

  /// Stop `unit` (mode `replace`).
  pub async fn stop(&self, unit: &str) -> Result<()> {
    self
      .call(MANAGER_PATH, MANAGER, "StopUnit", &(unit, "replace"))
      .await
      .map(|_| ())
  }

  /// Start transient scope `name` in `slice` holding `pids`.
  pub async fn start_scope(
    &self,
    name: &str,
    slice: &str,
    pids: &[u32],
  ) -> Result<()> {
    let props: Vec<(&str, Variant<'static>)> = vec![
      ("PIDs", Variant::from(pids.to_vec())),
      ("Slice", Variant::from(slice.to_owned())),
      (
        "CollectMode",
        Variant::from("inactive-or-failed".to_owned()),
      ),
    ];
    let aux: Vec<(&str, Vec<(&str, Variant<'static>)>)> = Vec::new();

    self
      .call(
        MANAGER_PATH,
        MANAGER,
        "StartTransientUnit",
        &(name, "fail", props, aux),
      )
      .await
      .map(|_| ())
  }
}

/// Tests that need no bus.
#[cfg(test)]
mod tests {
  use super::*;

  /// Interfaces follow the unit type.
  #[test]
  fn interfaces() {
    assert_eq!(unit_interface("a.scope"), "org.freedesktop.systemd1.Scope");
    assert_eq!(
      unit_interface("app.slice"),
      "org.freedesktop.systemd1.Slice"
    );
    assert_eq!(
      unit_interface("x.service"),
      "org.freedesktop.systemd1.Service"
    );
  }

  /// Values convert both ways.
  #[test]
  fn variants() {
    let u = PropValue::U64(42);
    let d = PropValue::Devices(vec![("/dev/sda".into(), 5)]);

    assert_eq!(from_variant("CPUWeight", &to_variant(&u)).unwrap(), u);
    assert_eq!(
      from_variant("IOReadBandwidthMax", &to_variant(&d)).unwrap(),
      d
    );
  }
}
