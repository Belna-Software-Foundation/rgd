// SPDX-License-Identifier: GPL-3.0-or-later
//! The panic path against real throwaway scopes: limits planted with
//! breadcrumbs the way the daemon plants them, then restored.
//!
//! Needs a running user session, so it's ignored by default:
//! `cargo test -p rgd-core --test restore -- --ignored`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::Duration;

use rgd_core::cgroup::control;
use rgd_core::cgroup::xattr::{self, Crumbs};
use rgd_core::cgroup::{CGROUP_ROOT, own_cgroup, user_manager_root};
use rgd_core::enforce::props::{CPU_WEIGHT, INFINITY, MEMORY_HIGH};
use rgd_core::enforce::restore::Restorer;
use rgd_core::enforce::{Ledger, PropValue, Systemd};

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
  let name = format!("rgd-test-{tag}-{}.scope", std::process::id());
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
    .join(format!("rgd-restore-test-{tag}-{}", std::process::id()));
  let _ = std::fs::remove_dir_all(&dir);

  Ledger::at(&dir)
}

/// Plant rgd-style changes on unit `s` through systemd: originals into
/// the ledger and xattrs, then the new values.
async fn plant(sd: &Systemd, l: &Ledger, s: &Scope, crumbs: bool) {
  let mut orig = BTreeMap::new();

  for prop in [CPU_WEIGHT, MEMORY_HIGH] {
    let v = sd.get(&s.name, prop).await.unwrap();

    orig.insert(prop.to_owned(), v.to_text());
    l.record(&s.name, prop, &v).unwrap();
  }

  if crumbs {
    let c = Crumbs {
      level: [1, 1, 0],
      props: vec![CPU_WEIGHT.into(), MEMORY_HIGH.into()],
      orig,
      ..Crumbs::default()
    };

    c.write(&s.path).unwrap();
  }

  sd.set(
    &s.name,
    &[
      (CPU_WEIGHT.into(), PropValue::U64(20)),
      (MEMORY_HIGH.into(), PropValue::U64(128 << 20)),
    ],
  )
  .await
  .unwrap();

  assert_eq!(control::read(&s.path, "cpu.weight").unwrap(), "20");
}

/// A restorer over `l`, with or without the bus.
fn restorer<'a>(sd: Option<&'a Systemd>, l: &'a Ledger) -> Restorer<'a> {
  Restorer {
    systemd: sd,
    ledger: l,
    root: PathBuf::from(CGROUP_ROOT),
    manager: manager(),
  }
}

/// Assert `path` is back to the user's 512 MiB `MemoryHigh` and default
/// weight, with no breadcrumbs left.
fn assert_original(path: &Path) {
  assert_eq!(
    control::read(path, "memory.high").unwrap(),
    (512u64 << 20).to_string()
  );
  assert_eq!(control::read(path, "cpu.weight").unwrap(), "100");
  assert!(!xattr::has_state(path));
}

/// Through systemd: the pre-existing MemoryHigh comes back, not `max`.
#[tokio::test(flavor = "current_thread")]
#[ignore = "needs a user session"]
async fn restores_original_through_systemd() {
  let s = scope("sd", &["-p", "MemoryHigh=512M"]);
  let sd = Systemd::user(Duration::from_secs(5)).await.unwrap();
  let l = ledger("sd");

  plant(&sd, &l, &s, true).await;

  let out = restorer(Some(&sd), &l).restore_cgroup(&s.path).await;

  assert!(out.clean(), "{out:?}");
  assert_original(&s.path);
  assert_eq!(
    sd.get(&s.name, MEMORY_HIGH).await.unwrap(),
    PropValue::U64(512 << 20)
  );
  assert!(l.get(&s.name).unwrap().is_none());
}

/// With the bus unavailable: cgroupfs writes put the values back, and the
/// ledger entry stays for the next restore.
#[tokio::test(flavor = "current_thread")]
#[ignore = "needs a user session"]
async fn restores_without_bus() {
  let s = scope("nobus", &["-p", "MemoryHigh=512M"]);
  let sd = Systemd::user(Duration::from_secs(5)).await.unwrap();
  let l = ledger("nobus");

  plant(&sd, &l, &s, true).await;

  let out = restorer(None, &l).restore_cgroup(&s.path).await;

  assert!(out.failed.is_empty(), "{out:?}");
  assert_eq!(out.fell_back.len(), 1);
  assert_original(&s.path);
  assert!(l.get(&s.name).unwrap().is_some());

  // With the bus back, the leftover ledger entry is cleared through
  // systemd too.
  let out = restorer(Some(&sd), &l).restore_unit(&s.name).await;

  assert!(out.clean(), "{out:?}");
  assert!(l.get(&s.name).unwrap().is_none());
  assert_eq!(
    sd.get(&s.name, CPU_WEIGHT).await.unwrap(),
    PropValue::U64(INFINITY)
  );
}

/// A unit whose cgroup lost its xattrs (as after a restart) is restored
/// from the ledger alone.
#[tokio::test(flavor = "current_thread")]
#[ignore = "needs a user session"]
async fn restores_from_ledger_alone() {
  let s = scope("ledger", &["-p", "MemoryHigh=512M"]);
  let sd = Systemd::user(Duration::from_secs(5)).await.unwrap();
  let l = ledger("ledger");

  plant(&sd, &l, &s, false).await;

  assert!(!xattr::has_state(&s.path));

  let out = restorer(Some(&sd), &l).restore_all().await;

  assert!(out.clean(), "{out:?}");
  assert_original(&s.path);
  assert!(l.list().is_empty());
}

/// A non-unit child limited through cgroupfs gets its raw original back.
#[tokio::test(flavor = "current_thread")]
#[ignore = "needs a user session"]
async fn restores_cgroupfs_child() {
  let s = scope("child", &["-p", "Delegate=yes"]);
  let child = s.path.join("work");
  let pid = control::read(&s.path, "cgroup.procs").unwrap();

  std::fs::create_dir(&child).unwrap();
  control::write(&child, "cgroup.procs", pid.lines().next().unwrap()).unwrap();
  control::write(&s.path, "cgroup.subtree_control", "+memory +cpu").unwrap();
  control::write(&child, "memory.high", &(300u64 << 20).to_string()).unwrap();

  let orig = control::read(&child, "memory.high").unwrap();
  let mut c = Crumbs {
    level: [0, 2, 0],
    cgfs: vec!["memory.high".into(), "cpu.max".into()],
    ..Crumbs::default()
  };

  c.orig.insert("memory.high".into(), orig.clone());
  c.orig
    .insert("cpu.max".into(), control::read(&child, "cpu.max").unwrap());
  c.write(&child).unwrap();
  control::write(&child, "memory.high", &(64u64 << 20).to_string()).unwrap();
  control::write(&child, "cpu.max", "20000 100000").unwrap();

  let l = ledger("child");
  let out = restorer(None, &l).restore_cgroup(&child).await;

  assert!(out.clean(), "{out:?}");
  assert_eq!(control::read(&child, "memory.high").unwrap(), orig);
  assert_eq!(control::read(&child, "cpu.max").unwrap(), "max 100000");
  assert!(!xattr::has_state(&child));
}
