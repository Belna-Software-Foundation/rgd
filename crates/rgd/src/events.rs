// SPDX-License-Identifier: GPL-3.0-or-later
//! Background tasks that watch the buses and feed the main loop: logind's
//! idle hint and sleep signal, focus calls from the KWin script, and KWin
//! changing hands. None of them is on the path from "session hot" to
//! "first limit applied".

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::StreamExt;
use rgd_core::protect::bus::{owner, owner_changes};
use rgd_core::protect::focus::{KWIN, Rejected, activated};
use rgd_core::protect::session::{display_session, idle_hint, sleep_signals};
use tokio::sync::mpsc::Sender;
use tracing::{debug, info, warn};
use zbus::{Connection, MessageStream};

/// How often the idle hint is polled.
const IDLE_POLL: Duration = Duration::from_secs(5);

/// Something the main loop should know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BusEvent {
  /// The user went idle or came back.
  Idle(bool),

  /// The machine is about to sleep (`true`) or just resumed (`false`).
  Sleep(bool),

  /// The focused window's PID (0 for none).
  Focus(u32),

  /// `org.kde.KWin` has a new owner (or none).
  KwinOwner(Option<String>),
}

/// The unique name owning `org.kde.KWin`, shared with the focus listener.
pub type KwinOwner = Arc<Mutex<Option<String>>>;

/// Poll logind's idle hint and forward sleep signals.
pub fn spawn_logind(sys: Connection, tx: Sender<BusEvent>, timeout: Duration) {
  let poll_conn = sys.clone();
  let poll_tx = tx.clone();

  tokio::spawn(async move {
    let Some(session) = display_session(&poll_conn, timeout).await else {
      info!("logind: no display session; idle detection off");

      return;
    };
    let mut last = None;

    loop {
      let idle = idle_hint(&poll_conn, &session, timeout).await;

      if idle.is_some() && idle != last {
        last = idle;

        if poll_tx
          .send(BusEvent::Idle(idle == Some(true)))
          .await
          .is_err()
        {
          return;
        }
      }

      tokio::time::sleep(IDLE_POLL).await;
    }
  });

  tokio::spawn(async move {
    let mut stream = match sleep_signals(&sys).await {
      Ok(s) => s,
      Err(e) => {
        warn!("logind: cannot watch PrepareForSleep ({e}); no resume blackout");

        return;
      }
    };

    while let Some(msg) = stream.next().await {
      let Ok(msg) = msg else {
        continue;
      };
      let Ok(sleeping) = msg.body().deserialize::<bool>() else {
        continue;
      };

      if tx.send(BusEvent::Sleep(sleeping)).await.is_err() {
        return;
      }
    }
  });
}

/// Listen for focus calls on the session bus, accepting only KWin's.
pub fn spawn_focus(conn: Connection, tx: Sender<BusEvent>, kwin: KwinOwner) {
  tokio::spawn(async move {
    let mut stream = MessageStream::from(&conn);
    let mut warned: HashSet<String> = HashSet::new();

    while let Some(msg) = stream.next().await {
      let Ok(msg) = msg else {
        continue;
      };
      let owner = kwin.lock().expect("KWin owner lock").clone();

      match activated(&msg, owner.as_deref()) {
        Ok(pid) => {
          if tx.send(BusEvent::Focus(pid)).await.is_err() {
            return;
          }
        }
        Err(Rejected::Sender(s)) => {
          if warned.insert(s.clone()) {
            warn!(
              event = "focus_rejected",
              sender = s,
              "focus call from {s}, which doesn't own {KWIN}: ignored"
            );
          }
        }
        Err(Rejected::Body) => debug!("focus call with an unexpected body"),
        Err(Rejected::NotFocus) => {}
      }
    }
  });
}

/// Track who owns `org.kde.KWin`, and tell the main loop when it changes.
pub fn spawn_kwin_watch(
  conn: Connection,
  tx: Sender<BusEvent>,
  kwin: KwinOwner,
  timeout: Duration,
) {
  tokio::spawn(async move {
    let mut stream = match owner_changes(&conn, KWIN).await {
      Ok(s) => s,
      Err(e) => {
        warn!("cannot watch {KWIN} ({e}); a KWin restart will lose focus");

        return;
      }
    };
    let first = owner(&conn, KWIN, timeout).await;

    *kwin.lock().expect("KWin owner lock") = first.clone();

    if tx.send(BusEvent::KwinOwner(first)).await.is_err() {
      return;
    }

    while let Some(msg) = stream.next().await {
      let Ok(msg) = msg else {
        continue;
      };
      let Ok((_, _, new)) =
        msg.body().deserialize::<(String, String, String)>()
      else {
        continue;
      };
      let new = (!new.is_empty()).then_some(new);

      *kwin.lock().expect("KWin owner lock") = new.clone();

      if tx.send(BusEvent::KwinOwner(new)).await.is_err() {
        return;
      }
    }
  });
}
