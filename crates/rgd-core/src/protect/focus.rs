// SPDX-License-Identifier: GPL-3.0-or-later
//! Focus sources: who tells rgd which window has focus. One
//! implementation, a KWin script that calls
//! `org.bbelna.Rgd1.Focus.Activated(pid)` on every window activation.
//!
//! The call is accepted only from the connection that owns
//! `org.kde.KWin`; otherwise any app could claim focus to dodge
//! throttling.

use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use zbus::Connection;
use zbus::message::{Message, Type};
use zbus::wire::Variant;

/// The KWin script, as shipped.
pub const SCRIPT: &str = include_str!("../../../../contrib/kwin/rgd-focus.js");

/// The script's plugin name in KWin.
pub const PLUGIN: &str = "rgd-focus";

/// rgd's well-known name on the session bus.
pub const BUS_NAME: &str = "org.bbelna.Rgd1";

/// Object the focus call goes to.
pub const FOCUS_PATH: &str = "/org/bbelna/Rgd1/Focus";

/// Interface of the focus call.
pub const FOCUS_IFACE: &str = "org.bbelna.Rgd1.Focus";

/// KWin's bus name.
pub const KWIN: &str = "org.kde.KWin";

/// A source of focus changes.
pub trait FocusSource {
  /// Name for logs.
  fn name(&self) -> &'static str;

  /// Start reporting focus. Errors say why it can't.
  fn start(&mut self) -> impl Future<Output = Result<(), String>>;

  /// Stop reporting focus.
  fn stop(&mut self) -> impl Future<Output = ()>;
}

/// The KWin script focus source.
#[derive(Debug)]
pub struct KwinFocus {
  /// The session bus.
  conn: Connection,

  /// Where the script is written.
  script: PathBuf,

  /// Bus call timeout.
  timeout: Duration,
}

impl KwinFocus {
  /// A KWin focus source writing its script under `runtime_dir`.
  pub fn new(
    conn: Connection,
    runtime_dir: PathBuf,
    timeout: Duration,
  ) -> Self {
    KwinFocus {
      conn,
      script: runtime_dir.join("rgd-focus.js"),
      timeout,
    }
  }

  /// Call `method` on KWin with `body`, returning the reply.
  async fn call<B>(
    &self,
    path: &str,
    iface: &str,
    method: &str,
    body: &B,
  ) -> Result<Message, String>
  where
    B: serde::Serialize + zbus::wire::DynamicType,
  {
    let fut =
      self
        .conn
        .call_method(Some(KWIN), path, Some(iface), method, body);

    match tokio::time::timeout(self.timeout, fut).await {
      Ok(Ok(m)) => Ok(m),
      Ok(Err(e)) => Err(format!("{method}: {e}")),
      Err(_) => Err(format!("{method}: no answer")),
    }
  }

  /// Unload any loaded copy of the script.
  async fn unload(&self) {
    let _ = self
      .call(
        "/Scripting",
        "org.kde.kwin.Scripting",
        "unloadScript",
        &(PLUGIN,),
      )
      .await;
  }
}

impl FocusSource for KwinFocus {
  fn name(&self) -> &'static str {
    "KWin script"
  }

  async fn start(&mut self) -> Result<(), String> {
    if let Some(dir) = self.script.parent() {
      fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }

    fs::write(&self.script, SCRIPT).map_err(|e| e.to_string())?;
    self.unload().await;

    let path = self.script.to_string_lossy().into_owned();
    let reply = self
      .call(
        "/Scripting",
        "org.kde.kwin.Scripting",
        "loadScript",
        &(path.as_str(), PLUGIN),
      )
      .await?;
    let id: i32 = reply.body().deserialize().map_err(|e| e.to_string())?;

    if id < 0 {
      return Err(format!("loadScript returned {id}"));
    }

    let mut last = String::new();

    for obj in [format!("/Scripting/Script{id}"), format!("/{id}")] {
      match self.call(&obj, "org.kde.kwin.Script", "run", &()).await {
        Ok(_) => return Ok(()),
        Err(e) => last = e,
      }
    }

    Err(last)
  }

  async fn stop(&mut self) {
    self.unload().await;

    let _ = fs::remove_file(&self.script);
  }
}

/// A PID from a numeric variant of any integer or float type: KWin's
/// `callDBus` picks the D-Bus type of a JavaScript number itself.
fn pid_of(v: &Variant<'_>) -> Option<u32> {
  match v {
    Variant::U32(x) => Some(*x),
    Variant::I32(x) => u32::try_from(*x).ok(),
    Variant::U64(x) => u32::try_from(*x).ok(),
    Variant::I64(x) => u32::try_from(*x).ok(),
    Variant::F64(x) if *x >= 0.0 && *x <= f64::from(u32::MAX) => {
      Some(*x as u32)
    }
    Variant::Variant(inner) => pid_of(inner),
    _ => None,
  }
}

/// Why an incoming message isn't an accepted focus call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rejected {
  /// Not a focus call at all.
  NotFocus,

  /// From someone other than KWin (their unique name).
  Sender(String),

  /// A body that isn't one number.
  Body,
}

/// The PID in `msg` if it is a focus call from `kwin` (the unique name
/// owning `org.kde.KWin`).
pub fn activated(msg: &Message, kwin: Option<&str>) -> Result<u32, Rejected> {
  let h = msg.header();
  let is_focus = msg.message_type() == Type::MethodCall
    && h.path().is_some_and(|p| p.as_str() == FOCUS_PATH)
    && h.interface().is_some_and(|i| i.as_str() == FOCUS_IFACE)
    && h.member().is_some_and(|m| m.as_str() == "Activated");

  if !is_focus {
    return Err(Rejected::NotFocus);
  }

  let sender = h
    .sender()
    .map(|s| s.as_str().to_owned())
    .unwrap_or_default();

  if kwin != Some(sender.as_str()) {
    return Err(Rejected::Sender(sender));
  }

  let body = msg.body();
  let v: Variant<'_> = body
    .deserialize::<Variant<'_>>()
    .or_else(|_| {
      let sig = body.signature().to_string();

      match sig.as_str() {
        "u" => body.deserialize::<u32>().map(Variant::U32),
        "i" => body.deserialize::<i32>().map(Variant::I32),
        "t" => body.deserialize::<u64>().map(Variant::U64),
        "x" => body.deserialize::<i64>().map(Variant::I64),
        "d" => body.deserialize::<f64>().map(Variant::F64),
        _ => Err(zbus::Error::InvalidReply),
      }
    })
    .map_err(|_| Rejected::Body)?;

  pid_of(&v).ok_or(Rejected::Body)
}

/// Focus tests.
#[cfg(test)]
mod tests {
  use super::*;

  /// Every numeric type a JavaScript number can arrive as gives the PID.
  #[test]
  fn numeric_pids() {
    assert_eq!(pid_of(&Variant::U32(42)), Some(42));
    assert_eq!(pid_of(&Variant::I32(42)), Some(42));
    assert_eq!(pid_of(&Variant::F64(42.0)), Some(42));
    assert_eq!(pid_of(&Variant::I32(-1)), None);
  }

  /// The shipped script calls the path and interface rgd listens on.
  #[test]
  fn script_matches() {
    assert!(SCRIPT.contains(FOCUS_PATH));
    assert!(SCRIPT.contains(FOCUS_IFACE));
    assert!(SCRIPT.contains(BUS_NAME));
  }
}
