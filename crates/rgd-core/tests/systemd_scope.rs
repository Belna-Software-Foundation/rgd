// SPDX-License-Identifier: GPL-3.0-or-later
//! Confirms every property encoding rgd relies on against a throwaway
//! transient scope in the user manager: set each value, check what lands
//! in cgroupfs, and set it back.
//!
//! Needs a running user session, so it's ignored by default:
//! `cargo test -p rgd-core --test systemd_scope -- --ignored`.

use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::Duration;

use rgd_core::cgroup::control;
use rgd_core::enforce::props::{
  CPU_QUOTA, CPU_WEIGHT, CPU_WEIGHT_IDLE, INFINITY, IO_READ_BW, MEMORY_HIGH,
  MEMORY_SWAP_MAX, settle_unset, write_cgroupfs,
};
use rgd_core::enforce::{PropValue, Systemd};

/// A throwaway scope running `sleep`, stopped on drop.
struct Scope {
  /// The `systemd-run` child (which becomes `sleep`).
  child: Child,

  /// The scope's name.
  name: String,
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

/// Start a throwaway scope and wait until its cgroup exists.
fn scope(tag: &str) -> (Scope, PathBuf) {
  let name = format!("rgd-test-{tag}-{}.scope", std::process::id());
  let child = Command::new("systemd-run")
    .args(["--user", "--scope", "--quiet", "--collect"])
    .arg(format!("--unit={name}"))
    .args(["sleep", "120"])
    .spawn()
    .expect("systemd-run");
  let s = Scope { child, name };
  let own = rgd_core::cgroup::own_cgroup().unwrap();
  let manager = rgd_core::cgroup::user_manager_root(&own).unwrap();
  let path = manager.join("app.slice").join(&s.name);

  for _ in 0..50 {
    if path.join("cgroup.procs").exists() {
      return (s, path);
    }

    std::thread::sleep(Duration::from_millis(100));
  }

  panic!("{} never appeared", path.display());
}

/// The first real disk, as a `/dev` path.
fn a_disk() -> Option<String> {
  std::fs::read_dir("/sys/block")
    .ok()?
    .flatten()
    .map(|e| e.file_name().to_string_lossy().into_owned())
    .find(|n| !["loop", "zram", "ram"].iter().any(|p| n.starts_with(p)))
    .map(|n| format!("/dev/{n}"))
}

/// Read control file `file` of `path`.
fn read(path: &Path, file: &str) -> String {
  control::read(path, file).unwrap()
}

/// Every scalar encoding (and the cgroupfs path for the swap cap), freeze
/// and thaw, and the device list encoding.
#[tokio::test(flavor = "current_thread")]
#[ignore = "needs a user session"]
async fn encodings() {
  let (s, path) = scope("enc");
  let sd = Systemd::user(Duration::from_secs(5)).await.unwrap();
  let set = |p: &str, v: PropValue| (p.to_owned(), v);

  // CPUWeight: unset reads back as infinity; 0 is idle; 20 is 20.
  assert_eq!(
    sd.get(&s.name, CPU_WEIGHT).await.unwrap(),
    PropValue::U64(INFINITY)
  );

  sd.set(&s.name, &[set(CPU_WEIGHT, PropValue::U64(CPU_WEIGHT_IDLE))])
    .await
    .unwrap();

  assert_eq!(read(&path, "cpu.idle"), "1");

  sd.set(&s.name, &[set(CPU_WEIGHT, PropValue::U64(20))])
    .await
    .unwrap();

  assert_eq!(read(&path, "cpu.idle"), "0");
  assert_eq!(read(&path, "cpu.weight"), "20");

  // Unsetting is not enough on its own: when nothing else in the slice
  // asks for the cpu controller, systemd leaves the file as it was. The
  // enforcer settles it, and so does this.
  sd.set(&s.name, &[set(CPU_WEIGHT, PropValue::U64(INFINITY))])
    .await
    .unwrap();
  settle_unset(&path, CPU_WEIGHT, &PropValue::U64(INFINITY));

  assert_eq!(read(&path, "cpu.weight"), "100");
  assert_eq!(
    sd.get(&s.name, CPU_WEIGHT).await.unwrap(),
    PropValue::U64(INFINITY)
  );

  // CPUQuotaPerSecUSec: µs per second; 50% of one CPU is 500000.
  sd.set(&s.name, &[set(CPU_QUOTA, PropValue::U64(500_000))])
    .await
    .unwrap();

  assert_eq!(read(&path, "cpu.max"), "50000 100000");

  sd.set(&s.name, &[set(CPU_QUOTA, PropValue::U64(INFINITY))])
    .await
    .unwrap();
  settle_unset(&path, CPU_QUOTA, &PropValue::U64(INFINITY));

  assert_eq!(read(&path, "cpu.max"), "max 100000");

  // MemoryHigh: bytes, infinity is max.
  sd.set(&s.name, &[set(MEMORY_HIGH, PropValue::U64(256 << 20))])
    .await
    .unwrap();

  assert_eq!(read(&path, "memory.high"), (256u64 << 20).to_string());

  sd.set(&s.name, &[set(MEMORY_HIGH, PropValue::U64(INFINITY))])
    .await
    .unwrap();

  assert_eq!(read(&path, "memory.high"), "max");

  // MemorySwapMax: bytes, infinity is max; unset reads back as infinity.
  assert_eq!(
    sd.get(&s.name, MEMORY_SWAP_MAX).await.unwrap(),
    PropValue::U64(INFINITY)
  );

  sd.set(&s.name, &[set(MEMORY_SWAP_MAX, PropValue::U64(100 << 20))])
    .await
    .unwrap();

  assert_eq!(read(&path, "memory.swap.max"), (100u64 << 20).to_string());

  write_cgroupfs(&path, MEMORY_SWAP_MAX, &PropValue::U64(64 << 20)).unwrap();

  assert_eq!(read(&path, "memory.swap.max"), (64u64 << 20).to_string());

  sd.set(&s.name, &[set(MEMORY_SWAP_MAX, PropValue::U64(INFINITY))])
    .await
    .unwrap();

  assert_eq!(read(&path, "memory.swap.max"), "max");

  // Freeze and thaw.
  sd.freeze(&s.name).await.unwrap();

  assert!(read(&path, "cgroup.events").contains("frozen 1"));

  sd.thaw(&s.name).await.unwrap();

  assert!(read(&path, "cgroup.events").contains("frozen 0"));

  // IOReadBandwidthMax: a(st); the empty list removes the limit.
  let Some(disk) = a_disk() else {
    return;
  };

  if !path.join("io.max").exists() {
    eprintln!("io controller not enabled here; skipping the device list");

    return;
  }

  let limit = PropValue::Devices(vec![(disk.clone(), 1 << 20)]);

  sd.set(&s.name, &[set(IO_READ_BW, limit.clone())])
    .await
    .unwrap();

  assert!(read(&path, "io.max").contains("rbps=1048576"));
  assert_eq!(sd.get(&s.name, IO_READ_BW).await.unwrap(), limit);

  sd.set(&s.name, &[set(IO_READ_BW, PropValue::Devices(vec![]))])
    .await
    .unwrap();

  assert!(!read(&path, "io.max").contains("rbps=1048576"));
  assert_eq!(
    sd.get(&s.name, IO_READ_BW).await.unwrap(),
    PropValue::Devices(vec![])
  );
}
