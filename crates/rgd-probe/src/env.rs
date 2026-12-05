// SPDX-License-Identifier: GPL-3.0-or-later
//! `rgd-probe env`: the environment feature report, printed as Markdown.
//!
//! Probes features (files exist, properties are set) rather than parsing
//! versions; version strings are informational only. Read-only: it
//! changes nothing.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::Result;
use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use rgd_core::cgroup::{self, CGROUP_ROOT};
use rgd_core::psi::{Pressure, Resource};

/// The systemd-oomd properties reported for each unit.
const OOM_PROPS: [&str; 4] = [
  "ManagedOOMMemoryPressure",
  "ManagedOOMMemoryPressureLimit",
  "ManagedOOMMemoryPressureDurationUSec",
  "ManagedOOMSwap",
];

/// oomd.conf `[OOM]` keys and oomd's built-in defaults for them.
const OOMD_KEYS: [(&str, &str); 3] = [
  ("SwapUsedLimit", "90%"),
  ("DefaultMemoryPressureLimit", "60%"),
  ("DefaultMemoryPressureDurationSec", "30s"),
];

/// Where oomd.conf drop-ins live, lowest priority first.
const OOMD_DROPIN_DIRS: [&str; 4] = [
  "/usr/lib/systemd/oomd.conf.d",
  "/usr/local/lib/systemd/oomd.conf.d",
  "/run/systemd/oomd.conf.d",
  "/etc/systemd/oomd.conf.d",
];

/// Paths and IDs that several sections need.
#[derive(Debug)]
struct Ctx {
  /// Our UID.
  uid: u32,

  /// The user manager's cgroup directory (`…/user@UID.service`).
  root: PathBuf,

  /// Its `session.slice` directory.
  session: PathBuf,
}

/// The root filesystem's whole-disk block device.
#[derive(Debug)]
struct RootDisk {
  /// The device `/` is mounted from, e.g. `nvme0n1p5`.
  part: String,

  /// The whole disk under it, e.g. `nvme0n1`.
  disk: String,

  /// The disk's `MAJ:MIN`.
  devno: String,

  /// Contents of `queue/scheduler`, e.g. `[none] mq-deadline`.
  scheduler: String,

  /// Contents of `queue/rotational`.
  rotational: String,
}

/// Build the whole report.
pub fn report() -> Result<String> {
  let uid = uid();
  let root = user_root(uid);
  let ctx = Ctx {
    uid,
    session: root.join("session.slice"),
    root,
  };
  let mut o = String::new();
  let version = env!("CARGO_PKG_VERSION");

  writeln!(o, "## Environment report (rgd-probe env {version})\n")?;

  versions(&mut o)?;
  floors(&mut o, &ctx)?;
  block_io(&mut o)?;
  swap(&mut o)?;
  oomd(&mut o, &ctx)?;
  coexistence(&mut o)?;
  slices(&mut o, &ctx)?;
  tree_shape(&mut o, &ctx)?;

  Ok(o)
}

/// OS, kernel, systemd, CPU and RAM. Informational only.
fn versions(o: &mut String) -> Result<()> {
  let os = read("/etc/os-release")
    .and_then(|s| {
      s.lines()
        .find_map(|l| l.strip_prefix("PRETTY_NAME="))
        .map(|v| v.trim_matches('"').to_owned())
    })
    .unwrap_or_default();
  let kernel = read("/proc/sys/kernel/osrelease").unwrap_or_default();
  let systemd = cmd("systemctl", &["--version"]).unwrap_or_default();
  let systemd = systemd.lines().next().unwrap_or("?");
  let cpus = std::thread::available_parallelism().map_or(0, |n| n.get());
  let ram = meminfo("MemTotal").map_or("?".into(), human_bytes);
  let desktop = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default();
  let session = std::env::var("XDG_SESSION_TYPE").unwrap_or_default();

  writeln!(o, "### Versions (informational only)\n")?;
  writeln!(o, "- OS: {os}")?;
  writeln!(o, "- Kernel: {kernel}")?;
  writeln!(o, "- systemd: {systemd}")?;
  writeln!(o, "- CPUs: {cpus}, RAM: {ram}")?;
  writeln!(o, "- Session: {desktop} on {session}\n")?;

  Ok(())
}

/// PSI, the cgroup2 mount, and controller delegation to the user manager.
fn floors(o: &mut String, ctx: &Ctx) -> Result<()> {
  let parses =
    |p: PathBuf| read(p).is_some_and(|s| Pressure::parse(&s).is_ok());
  let sys_psi = Resource::ALL
    .iter()
    .all(|r| parses(PathBuf::from(format!("/proc/pressure/{}", r.as_str()))));

  writeln!(o, "### Floors\n")?;
  writeln!(
    o,
    "- System PSI (`/proc/pressure/*`) readable and parseable: {}",
    yn(sys_psi)
  )?;

  for r in Resource::ALL {
    let ok = parses(ctx.session.join(r.file_name()));

    writeln!(
      o,
      "- `session.slice/{}` readable: {}",
      r.file_name(),
      yn(ok)
    )?;
  }

  let mounts = read("/proc/mounts").unwrap_or_default();
  let cg2 = mounts
    .lines()
    .find(|l| l.split(' ').nth(2) == Some("cgroup2"));
  let opts = cg2.and_then(|l| l.split(' ').nth(3)).unwrap_or("");
  let recursiveprot = opts.split(',').any(|x| x == "memory_recursiveprot");

  writeln!(o, "- cgroup2 mounted: {}", yn(cg2.is_some()))?;
  writeln!(
    o,
    "- `memory_recursiveprot`: {} (options: `{opts}`)",
    yn(recursiveprot)
  )?;
  writeln!(o, "- User manager cgroup: `{}`", rel(&ctx.root))?;

  let stc = read(ctx.root.join("cgroup.subtree_control")).unwrap_or_default();
  let missing: Vec<_> = ["cpu", "io", "memory"]
    .into_iter()
    .filter(|c| !stc.split(' ').any(|x| x == *c))
    .collect();
  let missing_note = if missing.is_empty() {
    String::new()
  } else {
    format!(" (missing: {})", missing.join(", "))
  };
  let unit = format!("user@{}.service", ctx.uid);
  let dl = show(false, &unit, &["Delegate", "DelegateControllers"]);
  let get = |k: &str| dl.get(k).map_or("?", String::as_str);

  writeln!(
    o,
    "- `{unit}/cgroup.subtree_control`: `{stc}` → cpu/io/memory \
     delegated: {}{missing_note}",
    yn(missing.is_empty())
  )?;
  writeln!(
    o,
    "- `{unit}` Delegate={} DelegateControllers=`{}`\n",
    get("Delegate"),
    get("DelegateControllers")
  )?;

  Ok(())
}

/// The root disk's scheduler and whether io.cost is on for it.
fn block_io(o: &mut String) -> Result<()> {
  writeln!(o, "### I/O\n")?;

  let Some(d) = root_disk() else {
    writeln!(o, "- Could not resolve the root block device\n")?;

    return Ok(());
  };
  let qos =
    read(Path::new(CGROUP_ROOT).join("io.cost.qos")).unwrap_or_default();
  let line = qos
    .lines()
    .find(|l| l.split(' ').next() == Some(d.devno.as_str()));
  let on = line.is_some_and(|l| l.split(' ').any(|f| f == "enable=1"));
  let detail = line.map(|l| format!(" (`{l}`)")).unwrap_or_default();

  writeln!(
    o,
    "- Root filesystem on `{}` (disk `{}`, {}), rotational: {}",
    d.part, d.disk, d.devno, d.rotational
  )?;
  writeln!(o, "- I/O scheduler: `{}`", d.scheduler)?;
  writeln!(o, "- io.cost enabled on root disk: {}{detail}", yn(on))?;

  if !on && !d.scheduler.contains("[bfq]") {
    writeln!(
      o,
      "- ⇒ `IOWeight` has no effect on this disk (no io.cost, no BFQ)"
    )?;
  }

  writeln!(o)?;

  Ok(())
}

/// Swap devices, totals, and zswap.
fn swap(o: &mut String) -> Result<()> {
  let swaps = read("/proc/swaps").unwrap_or_default();
  let kib = |s: &str| s.parse::<u64>().unwrap_or(0) * 1024;
  let mut any = false;

  writeln!(o, "### Swap\n")?;

  for l in swaps.lines().skip(1) {
    let f: Vec<_> = l.split_whitespace().collect();

    if f.len() < 5 {
      continue;
    }

    let kind = if f[0].starts_with("/dev/zram") {
      "zram"
    } else {
      f[1]
    };

    any = true;

    writeln!(
      o,
      "- `{}`: {kind}, size {}, used {}, priority {}",
      f[0],
      human_bytes(kib(f[2])),
      human_bytes(kib(f[3])),
      f[4]
    )?;
  }

  if !any {
    writeln!(o, "- **No swap**")?;
  }

  let total = meminfo("SwapTotal").map_or("?".into(), human_bytes);
  let free = meminfo("SwapFree").map_or("?".into(), human_bytes);
  let zswap = read("/sys/module/zswap/parameters/enabled")
    .unwrap_or_else(|| "n/a".into());

  writeln!(o, "- SwapTotal {total}, SwapFree {free}")?;
  writeln!(o, "- zswap enabled: `{zswap}`\n")?;

  Ok(())
}

/// systemd-oomd: whether it runs, `ManagedOOM*` up the tree, oomd.conf.
fn oomd(o: &mut String, ctx: &Ctx) -> Result<()> {
  let system_units = [
    "-.slice".to_owned(),
    "user.slice".to_owned(),
    format!("user-{}.slice", ctx.uid),
    format!("user@{}.service", ctx.uid),
  ];
  let user_units = ["session.slice", "app.slice", "background.slice"];
  let conf = oomd_conf();

  writeln!(o, "### systemd-oomd\n")?;
  writeln!(
    o,
    "- `systemd-oomd.service`: {}",
    is_active(false, "systemd-oomd.service")
  )?;

  for unit in &system_units {
    let props = oom_props_line(&show(false, unit, &OOM_PROPS));

    writeln!(o, "- `{unit}` (system): {props}")?;
  }

  for unit in user_units {
    let props = oom_props_line(&show(true, unit, &OOM_PROPS));

    writeln!(o, "- `{unit}` (user): {props}")?;
  }

  for (key, default) in OOMD_KEYS {
    match conf.get(key) {
      Some((v, src)) => writeln!(o, "- oomd.conf `{key}={v}` (from `{src}`)")?,
      None => writeln!(o, "- oomd.conf `{key}` unset → default {default}")?,
    }
  }

  writeln!(o)?;

  Ok(())
}

/// `ManagedOOM*` properties as `Name=value` pairs, prefix dropped.
fn oom_props_line(m: &BTreeMap<String, String>) -> String {
  OOM_PROPS
    .iter()
    .map(|p| {
      let v = m.get(*p).map_or("?", String::as_str);

      format!("{}={v}", p.trim_start_matches("ManagedOOM"))
    })
    .collect::<Vec<_>>()
    .join(" ")
}

/// uresourced, system76-scheduler and sched_ext, which rgd must coexist
/// with.
fn coexistence(o: &mut String) -> Result<()> {
  let ures_sys = is_active(false, "uresourced.service");
  let ures_user = is_active(true, "uresourced.service");
  let s76 = is_active(false, "com.system76.Scheduler.service");
  let scx =
    read("/sys/kernel/sched_ext/state").unwrap_or_else(|| "absent".into());
  let ops = read("/sys/kernel/sched_ext/root/ops")
    .filter(|s| !s.is_empty())
    .map(|s| format!(" (ops `{s}`)"))
    .unwrap_or_default();

  writeln!(o, "### Coexistence\n")?;
  writeln!(o, "- uresourced (system): {ures_sys}, (user): {ures_user}")?;
  writeln!(o, "- system76-scheduler: {s76}")?;
  writeln!(o, "- sched_ext: `{scx}`{ops}\n")?;

  Ok(())
}

/// Existing weights and memory protection on the user manager's slices, and
/// `memory.low` up the ancestor chain.
fn slices(o: &mut String, ctx: &Ctx) -> Result<()> {
  writeln!(o, "### Slices (user manager)\n")?;
  writeln!(
    o,
    "| Unit | CPUWeight | IOWeight | MemoryLow | memory.current |"
  )?;
  writeln!(o, "|---|---|---|---|---|")?;

  for unit in ["session.slice", "app.slice", "background.slice"] {
    let m = show(true, unit, &["CPUWeight", "IOWeight", "MemoryLow"]);
    let g = |k: &str| m.get(k).cloned().unwrap_or_else(|| "?".into());
    let cur = read(ctx.root.join(unit).join("memory.current"))
      .and_then(|s| s.parse().ok())
      .map_or("?".into(), human_bytes);

    writeln!(
      o,
      "| `{unit}` | {} | {} | {} | {cur} |",
      g("CPUWeight"),
      g("IOWeight"),
      g("MemoryLow")
    )?;
  }

  writeln!(
    o,
    "\n`memory.low` up the ancestor chain from `session.slice`:\n"
  )?;

  let mut p = ctx.session.clone();

  while p.starts_with(CGROUP_ROOT) && p != Path::new(CGROUP_ROOT) {
    let low = read(p.join("memory.low")).unwrap_or_else(|| "?".into());
    let min = read(p.join("memory.min")).unwrap_or_else(|| "?".into());

    writeln!(o, "- `{}`: low={low} min={min}", rel(&p))?;

    p.pop();
  }

  writeln!(o)?;

  Ok(())
}

/// Where the compositor lives, what's in `session.slice`, which app units
/// have child cgroups, and where snaps and flatpaks land.
fn tree_shape(o: &mut String, ctx: &Ctx) -> Result<()> {
  writeln!(o, "### Tree shape\n")?;

  match wayland_peer() {
    Ok((pid, comm, cg)) => writeln!(
      o,
      "- Wayland socket peer: pid {pid} (`{comm}`) in `{}` → in \
       session.slice: {}",
      rel(&cg),
      yn(cg.starts_with(&ctx.session))
    )?,
    Err(e) => writeln!(o, "- Wayland socket peer: unavailable ({e})")?,
  }

  let units = child_dirs(&ctx.session);

  writeln!(
    o,
    "- `session.slice` units ({}): {}",
    units.len(),
    ticked(&units)
  )?;

  for slice in ["app.slice", "background.slice"] {
    let dir = ctx.root.join(slice);
    let units = child_dirs(&dir);
    let with_kids: Vec<_> = units
      .iter()
      .filter(|u| !child_dirs(&dir.join(u)).is_empty())
      .collect();

    writeln!(
      o,
      "- `{slice}`: {} units, {} with child cgroups",
      units.len(),
      with_kids.len()
    )?;

    for u in with_kids {
      let kids = child_dirs(&dir.join(u));
      let files = control_files(&dir.join(u).join(&kids[0]));

      writeln!(
        o,
        "  - `{u}` → {} (control files in `{}`: {files})",
        ticked(&kids),
        kids[0]
      )?;
    }
  }

  let mut sandboxed = Vec::new();

  walk(&ctx.root, &mut |p| {
    let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");

    if name.starts_with("snap.") || name.starts_with("app-flatpak-") {
      sandboxed.push(rel(p));
    }
  });

  if sandboxed.is_empty() {
    writeln!(o, "- Snaps / flatpaks running: none")?;
  } else {
    writeln!(o, "- Snaps / flatpaks running:")?;

    for s in sandboxed {
      writeln!(o, "  - `{s}`")?;
    }
  }

  Ok(())
}

/// A file's contents, trimmed, or `None` if it can't be read.
fn read(p: impl AsRef<Path>) -> Option<String> {
  fs::read_to_string(p).ok().map(|s| s.trim().to_owned())
}

/// Run a command and return its trimmed stdout. `None` if it can't run, or
/// if it fails with no output (`systemctl is-active` prints and exits 3).
fn cmd(prog: &str, args: &[&str]) -> Option<String> {
  let out = Command::new(prog).args(args).output().ok()?;
  let s = String::from_utf8_lossy(&out.stdout).trim().to_owned();

  (out.status.success() || !s.is_empty()).then_some(s)
}

/// `systemctl [--user] show --property=… -- unit` as a map.
fn show(user: bool, unit: &str, props: &[&str]) -> BTreeMap<String, String> {
  let props = format!("--property={}", props.join(","));
  let mut args = vec!["show", props.as_str(), "--", unit];

  if user {
    args.insert(0, "--user");
  }

  cmd("systemctl", &args)
    .unwrap_or_default()
    .lines()
    .filter_map(|l| l.split_once('='))
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .collect()
}

/// `systemctl [--user] is-active unit`, or `unknown`.
fn is_active(user: bool, unit: &str) -> String {
  let mut args = vec!["is-active", unit];

  if user {
    args.insert(0, "--user");
  }

  cmd("systemctl", &args).unwrap_or_else(|| "unknown".into())
}

/// `yes`, or a bold `NO` so failures stand out in the report.
fn yn(b: bool) -> &'static str {
  if b { "yes" } else { "**NO**" }
}

/// Bytes in binary units with one decimal, e.g. `14.7 GiB`.
fn human_bytes(b: u64) -> String {
  const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];

  let mut v = b as f64;
  let mut i = 0;

  while v >= 1024.0 && i < UNITS.len() - 1 {
    v /= 1024.0;
    i += 1;
  }

  format!("{v:.1} {}", UNITS[i])
}

/// Names in backticks, comma-separated.
fn ticked(names: &[String]) -> String {
  names
    .iter()
    .map(|n| format!("`{n}`"))
    .collect::<Vec<_>>()
    .join(", ")
}

/// Our UID, from the owner of `/proc/self`.
fn uid() -> u32 {
  fs::metadata("/proc/self").map(|m| m.uid()).unwrap_or(0)
}

/// The user manager's cgroup directory, from our own cgroup or, failing
/// that, the standard path for `uid`.
fn user_root(uid: u32) -> PathBuf {
  cgroup::own_cgroup()
    .ok()
    .and_then(|p| cgroup::user_manager_root(&p))
    .unwrap_or_else(|| {
      Path::new(CGROUP_ROOT)
        .join(format!("user.slice/user-{uid}.slice/user@{uid}.service"))
    })
}

/// A cgroupfs path relative to the hierarchy root, for display.
fn rel(p: &Path) -> String {
  p.strip_prefix(CGROUP_ROOT)
    .unwrap_or(p)
    .display()
    .to_string()
}

/// A `/proc/meminfo` value in bytes.
fn meminfo(key: &str) -> Option<u64> {
  read("/proc/meminfo")?
    .lines()
    .find_map(|l| l.strip_prefix(key)?.strip_prefix(':').map(str::to_owned))
    .and_then(|v| v.split_whitespace().next()?.parse::<u64>().ok())
    .map(|kib| kib * 1024)
}

/// Resolve `/` to its whole-disk block device: partition → parent disk,
/// device-mapper → first slave, a few levels deep at most.
fn root_disk() -> Option<RootDisk> {
  let mountinfo = read("/proc/self/mountinfo")?;
  let devno = mountinfo.lines().find_map(|l| {
    let f: Vec<_> = l.split(' ').collect();

    (f.get(4) == Some(&"/")).then(|| f[2].to_owned())
  })?;
  let mut sys = fs::canonicalize(format!("/sys/dev/block/{devno}")).ok()?;
  let part = sys.file_name()?.to_str()?.to_owned();

  for _ in 0..8 {
    if sys.join("partition").exists() {
      sys.pop();

      continue;
    }

    let slaves = child_names(&sys.join("slaves"));

    match slaves.first() {
      Some(s) => sys = fs::canonicalize(sys.join("slaves").join(s)).ok()?,
      None => break,
    }
  }

  let unknown = || "?".to_owned();

  Some(RootDisk {
    part,
    disk: sys.file_name()?.to_str()?.to_owned(),
    devno: read(sys.join("dev"))?,
    scheduler: read(sys.join("queue/scheduler")).unwrap_or_else(unknown),
    rotational: read(sys.join("queue/rotational")).unwrap_or_else(unknown),
  })
}

/// Effective oomd.conf `[OOM]` keys, each with the file it came from. The
/// main file comes first, then drop-ins in file-name order; a drop-in name
/// in a later directory replaces the same name in an earlier one.
fn oomd_conf() -> BTreeMap<String, (String, String)> {
  let mut files = vec![PathBuf::from("/etc/systemd/oomd.conf")];
  let mut dropins: BTreeMap<String, PathBuf> = BTreeMap::new();
  let mut out = BTreeMap::new();

  for d in OOMD_DROPIN_DIRS {
    for e in fs::read_dir(d).into_iter().flatten().flatten() {
      let name = e.file_name().to_string_lossy().into_owned();

      if name.ends_with(".conf") {
        dropins.insert(name, e.path());
      }
    }
  }

  files.extend(dropins.into_values());

  for f in files {
    let Some(s) = read(&f) else { continue };
    let mut in_oom = false;

    for l in s.lines().map(str::trim) {
      if l.starts_with('[') {
        in_oom = l == "[OOM]";
      } else if in_oom
        && !l.starts_with('#')
        && !l.starts_with(';')
        && let Some((k, v)) = l.split_once('=')
      {
        let source = f.display().to_string();

        out.insert(k.trim().to_owned(), (v.trim().to_owned(), source));
      }
    }
  }

  out
}

/// The process that created the Wayland socket: pid, comm and cgroup.
fn wayland_peer() -> Result<(i32, String, PathBuf)> {
  let rt = std::env::var("XDG_RUNTIME_DIR")?;
  let display = std::env::var("WAYLAND_DISPLAY")?;
  let sock = Path::new(&rt).join(display);
  let stream = UnixStream::connect(&sock)?;
  let pid = getsockopt(&stream, PeerCredentials)?.pid();
  let comm = read(format!("/proc/{pid}/comm")).unwrap_or_default();

  Ok((pid, comm, cgroup::pid_cgroup(pid as u32)?))
}

/// Names of the child directories (cgroups) of `dir`, sorted.
fn child_dirs(dir: &Path) -> Vec<String> {
  let mut v: Vec<_> = fs::read_dir(dir)
    .into_iter()
    .flatten()
    .flatten()
    .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
    .map(|e| e.file_name().to_string_lossy().into_owned())
    .collect();

  v.sort();

  v
}

/// Names of every entry in `dir`, symlinks included (for sysfs `slaves/`),
/// sorted.
fn child_names(dir: &Path) -> Vec<String> {
  let mut v: Vec<_> = fs::read_dir(dir)
    .into_iter()
    .flatten()
    .flatten()
    .map(|e| e.file_name().to_string_lossy().into_owned())
    .collect();

  v.sort();

  v
}

/// Which limit and weight files exist in a cgroup, in backticks.
fn control_files(dir: &Path) -> String {
  let candidates = [
    "cpu.max",
    "cpu.weight",
    "memory.high",
    "memory.max",
    "io.max",
    "io.weight",
  ];
  let present: Vec<_> = candidates
    .into_iter()
    .filter(|f| dir.join(f).exists())
    .map(|f| format!("`{f}`"))
    .collect();

  if present.is_empty() {
    return "none".into();
  }

  present.join(" ")
}

/// Call `f` on every cgroup below `dir`, depth first.
fn walk(dir: &Path, f: &mut dyn FnMut(&Path)) {
  for name in child_dirs(dir) {
    let p = dir.join(name);

    f(&p);
    walk(&p, f);
  }
}
