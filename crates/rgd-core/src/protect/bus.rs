// SPDX-License-Identifier: GPL-3.0-or-later
//! Session-bus helpers: name owners and their processes, and watching a
//! name change hands.

use std::time::Duration;

use zbus::message::Type;
use zbus::{Connection, MatchRule, MessageStream};

/// The bus daemon.
const DBUS: &str = "org.freedesktop.DBus";

/// Names the session relies on, checked against `session.slice`.
pub const SESSION_NAMES: &[&str] = &[
  "org.kde.KWin",
  "org.kde.plasmashell",
  "org.freedesktop.portal.Desktop",
  "org.freedesktop.IBus",
  "org.fcitx.Fcitx5",
];

/// Call a bus-daemon method taking one name.
async fn call<R>(
  conn: &Connection,
  method: &str,
  name: &str,
  timeout: Duration,
) -> Option<R>
where
  R: for<'d> serde::Deserialize<'d> + zbus::wire::Type,
{
  let body = (name,);
  let fut = conn.call_method(
    Some(DBUS),
    "/org/freedesktop/DBus",
    Some(DBUS),
    method,
    &body,
  );
  let reply = tokio::time::timeout(timeout, fut).await.ok()?.ok()?;

  reply.body().deserialize::<R>().ok()
}

/// The unique name owning `name`, if any.
pub async fn owner(
  conn: &Connection,
  name: &str,
  timeout: Duration,
) -> Option<String> {
  call::<String>(conn, "GetNameOwner", name, timeout).await
}

/// The PID of the connection owning `name`.
pub async fn owner_pid(
  conn: &Connection,
  name: &str,
  timeout: Duration,
) -> Option<u32> {
  call::<u32>(conn, "GetConnectionUnixProcessID", name, timeout).await
}

/// A stream of `NameOwnerChanged` for `name`.
pub async fn owner_changes(
  conn: &Connection,
  name: &str,
) -> zbus::Result<MessageStream> {
  let rule = MatchRule::builder()
    .msg_type(Type::Signal)
    .sender(DBUS)
    .interface(DBUS)
    .member("NameOwnerChanged")
    .arg(0, name)
    .build()?;

  MessageStream::for_match_rule(rule, conn, None).await
}
