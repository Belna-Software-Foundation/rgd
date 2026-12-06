// SPDX-License-Identifier: GPL-3.0-or-later
//! The enforcer against real throwaway scopes: limits applied through
//! systemd and through cgroupfs, released back to the user's originals.
//!
//! Needs a running user session, so it's ignored by default:
//! `cargo test -p rgd-core --test enforcer -- --ignored`.

use std::path::PathBuf;
use std::process::{Child, Command};
use std::time::Duration;

use rgd_core::cgroup::control;
use rgd_core::cgroup::xattr::{self, Crumbs};
use rgd_core::cgroup::{CGROUP_ROOT, own_cgroup, user_manager_root};
use rgd_core::enforce::{Done, Enforcer, Ledger, State, Systemd};
use rgd_core::policy::{Desired, Target, Via};

/// A throwaway scope running `sleep`, stopped on drop.
struct Scope {
  /// The `systemd-run` child.
  child: Child,

  /// The scope's name.
  name: String,

  /// Its cgroup.
  path: PathBuf,
}

impl Drop for Scope {
  /// Stop the scope.
  fn drop(&mut self) {
    let _ = Command::new("systemctl")
      .args(["--user", "stop", &self.name])
      .status();
    let _ = self.child.kill();
    let _ = self.child.wait();
  }
}

/// The user's manager cgroup.
fn manager() -> PathBuf {
  user_manager_root(&own_cgroup().unwrap()).unwrap()
}

/// Start a throwaway scope, with extra `systemd-run` arguments.
fn scope(tag: &str, extra: &[&str]) -> Scope {
  let name = format!("rgd-enf-{tag}-{}.scope", std::process::id());
  let mut child = Command::new("systemd-run")
    .args(["--user", "--scope", "--quiet", "--collect"])
    .arg(format!("--unit={name}"))
    .args(extra)
    .args(["sleep", "120"])
    .spawn()
    .expect("systemd-run");
  let path = manager().join("app.slice").join(&name);

  for _ in 0..50 {
    if path.join("cgroup.procs").exists()
      && !control::read(&path, "cgroup.procs").unwrap().is_empty()
    {
      return Scope { child, name, path };
    }

    std::thread::sleep(Duration::from_millis(100));
  }

  let _ = child.kill();
  let _ = child.wait();

  panic!("{} never appeared", path.display());
}

/// A scratch ledger.
fn ledger(tag: &str) -> Ledger {
  let dir = std::env::temp_dir()
    .join(format!("rgd-enf-test-{tag}-{}", std::process::id()));
  let _ = std::fs::remove_dir_all(&dir);

  Ledger::at(&dir)
}

/// An enforcer that acts, over `l`.
fn enforcer(sd: Option<Systemd>, l: Ledger) -> Enforcer {
  Enforcer::new(sd, l, &PathBuf::from(CGROUP_ROOT), &manager(), false, false)
}

/// Through systemd: weight and MemoryHigh applied with breadcrumbs and a
/// ledger entry, then released to the user's own MemoryHigh.
#[tokio::test]
#[ignore = "needs a user session"]
async fn systemd_apply_and_release() {
  let s = scope("sd", &["-p", "MemoryHigh=512M"]);
  let sd = Systemd::user(Duration::from_secs(2)).await.unwrap();
  let l = ledger("sd");
  let dir = l.dir().to_owned();
  let mut e = enforcer(Some(sd), l);
  let t = Target {
    path: s.path.clone(),
    name: s.name.clone(),
    via: Via::Systemd,
  };
  let want = Desired {
    cpu_weight: Some(20),
    memory_high: Some(256 << 20),
    ..Desired::default()
  };
  let state = State {
    level: [1, 2, 0],
    ..State::default()
  };
  let done = e.apply(&t, &want, &state).await;

  assert!(done.iter().all(|a| a.done == Done::Systemd), "{done:?}");
  assert_eq!(control::read(&s.path, "cpu.weight").unwrap(), "20");
  assert_eq!(
    control::read(&s.path, "memory.high").unwrap(),
    (256u64 << 20).to_string()
  );

  let crumbs = Crumbs::read(&s.path).unwrap().unwrap();

  assert_eq!(crumbs.level, [1, 2, 0]);
  assert!(crumbs.props.contains(&"MemoryHigh".to_owned()));
  assert!(e.ledger().get(&s.name).unwrap().is_some());

  let idle = Desired {
    cpu_weight: Some(0),
    ..Desired::default()
  };
  let done = e.apply(&t, &idle, &state).await;

  assert!(done.iter().all(|a| a.done == Done::Systemd), "{done:?}");
  assert_eq!(control::read(&s.path, "cpu.idle").unwrap(), "1");
  assert_eq!(
    control::read(&s.path, "memory.high").unwrap(),
    (512u64 << 20).to_string()
  );

  let out = e.release(&t, false).await;

  assert!(out.clean(), "{out:?}");
  assert_eq!(control::read(&s.path, "cpu.weight").unwrap(), "100");
  assert_eq!(control::read(&s.path, "cpu.idle").unwrap(), "0");
  assert_eq!(
    control::read(&s.path, "memory.high").unwrap(),
    (512u64 << 20).to_string()
  );
  assert!(!xattr::has_state(&s.path));
  assert!(e.ledger().get(&s.name).unwrap().is_none());

  let _ = std::fs::remove_dir_all(dir);
}

/// Without the bus: the change goes straight to cgroupfs with the files'
/// originals recorded, and release puts them back.
#[tokio::test]
#[ignore = "needs a user session"]
async fn no_bus_falls_back() {
  let s = scope("nobus", &["-p", "MemoryHigh=512M"]);
  let l = ledger("nobus");
  let dir = l.dir().to_owned();
  let mut e = enforcer(None, l);
  let t = Target {
    path: s.path.clone(),
    name: s.name.clone(),
    via: Via::Systemd,
  };
  let want = Desired {
    memory_high: Some(256 << 20),
    ..Desired::default()
  };
  let done = e.apply(&t, &want, &State::default()).await;

  assert!(matches!(done[0].done, Done::FellBack(_)), "{done:?}");
  assert_eq!(
    control::read(&s.path, "memory.high").unwrap(),
    (256u64 << 20).to_string()
  );
  assert!(
    Crumbs::read(&s.path)
      .unwrap()
      .unwrap()
      .cgfs
      .contains(&"memory.high".to_owned())
  );

  let out = e.release(&t, false).await;

  assert!(out.failed.is_empty(), "{out:?}");
  assert_eq!(
    control::read(&s.path, "memory.high").unwrap(),
    (512u64 << 20).to_string()
  );
  assert!(!xattr::has_state(&s.path));

  let _ = std::fs::remove_dir_all(dir);
}

/// Freeze and thaw through systemd, and release thaws a frozen unit.
#[tokio::test]
#[ignore = "needs a user session"]
async fn freeze_thaws_on_release() {
  let s = scope("frz", &[]);
  let sd = Systemd::user(Duration::from_secs(2)).await.unwrap();
  let l = ledger("frz");
  let dir = l.dir().to_owned();
  let mut e = enforcer(Some(sd), l);
  let t = Target {
    path: s.path.clone(),
    name: s.name.clone(),
    via: Via::Systemd,
  };
  let want = Desired {
    freeze: true,
    ..Desired::default()
  };
  let done = e.apply(&t, &want, &State::default()).await;

  assert_eq!(done[0].done, Done::Systemd, "{done:?}");

  tokio::time::sleep(Duration::from_millis(300)).await;

  assert!(
    control::read(&s.path, "cgroup.events")
      .unwrap()
      .contains("frozen 1")
  );

  let out = e.release(&t, false).await;

  assert!(out.failed.is_empty(), "{out:?}");

  tokio::time::sleep(Duration::from_millis(300)).await;

  assert!(
    control::read(&s.path, "cgroup.events")
      .unwrap()
      .contains("frozen 0")
  );
  assert!(!xattr::has_state(&s.path));

  let _ = std::fs::remove_dir_all(dir);
}
