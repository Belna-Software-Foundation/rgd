// SPDX-License-Identifier: GPL-3.0-or-later
//! logind: whether the user is idle (`IdleHint` of their display session)
//! and when the machine resumes from suspend (`PrepareForSleep(false)`).

use std::time::Duration;

use zbus::message::Type;
use zbus::wire::{OwnedObjectPath, OwnedVariant, Variant};
use zbus::{Connection, MatchRule, MessageStream};

/// logind's bus name.
const LOGIND: &str = "org.freedesktop.login1";

/// Read `prop` of `iface` at `path` on logind.
async fn get(
  sys: &Connection,
  path: &str,
  iface: &str,
  prop: &str,
  timeout: Duration,
) -> Option<OwnedVariant> {
  let body = (iface, prop);
  let call = sys.call_method(
    Some(LOGIND),
    path,
    Some("org.freedesktop.DBus.Properties"),
    "Get",
    &body,
  );
  let reply = tokio::time::timeout(timeout, call).await.ok()?.ok()?;

  reply.body().deserialize::<OwnedVariant>().ok()
}

/// The user's display session object (`Display` of `user/self`).
pub async fn display_session(
  sys: &Connection,
  timeout: Duration,
) -> Option<OwnedObjectPath> {
  let v = get(
    sys,
    "/org/freedesktop/login1/user/self",
    "org.freedesktop.login1.User",
    "Display",
    timeout,
  )
  .await?;
  let Variant::Structure(s) = &*v else {
    return None;
  };
  let Some(Variant::ObjectPath(p)) = s.fields().get(1) else {
    return None;
  };

  // "/" means no display session.
  (p.as_str() != "/").then(|| OwnedObjectPath::from(p.clone()))
}

/// `IdleHint` of `session`.
pub async fn idle_hint(
  sys: &Connection,
  session: &OwnedObjectPath,
  timeout: Duration,
) -> Option<bool> {
  let v = get(
    sys,
    session.as_str(),
    "org.freedesktop.login1.Session",
    "IdleHint",
    timeout,
  )
  .await?;

  match &*v {
    Variant::Bool(b) => Some(*b),
    _ => None,
  }
}

/// A stream of logind's `PrepareForSleep` signals.
pub async fn sleep_signals(sys: &Connection) -> zbus::Result<MessageStream> {
  let rule = MatchRule::builder()
    .msg_type(Type::Signal)
    .sender(LOGIND)
    .interface("org.freedesktop.login1.Manager")
    .member("PrepareForSleep")
    .build()?;

  MessageStream::for_match_rule(rule, sys, None).await
}
