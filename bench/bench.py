#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""rgd A/B bench harness.

Runs fixed scenarios with rgd-probe inside session.slice while hogs run in
app scopes, under one of two arms. No rgd code runs in either arm.

- A, stock: nothing rgd-related installed.
- B, manual baseline: the root parts come from
  `sudo bench/arm-b-root.sh install` (then log out and back in); the
  user-manager part is applied by this script for the length of the run
  and reverted afterwards.

Usage:

  bench/bench.py check
  bench/bench.py run --arm A
  bench/bench.py summarize bench/results/<dir> [<dir> ...]
  bench/bench.py run --arm B --with-rgd --ramp-s 0 --memory-ramp-s 0
  bench/bench.py detect bench/results/<dir> [<dir> ...]

See bench/README.md for the full procedure.
"""

import argparse
import json
import math
import os
import re
import shutil
import statistics
import subprocess
import sys
import time
from contextlib import nullcontext
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
"""Repository root."""

RESULTS = REPO / "bench" / "results"
"""Where run directories go."""

MEMHOG = REPO / "bench" / "memhog.py"
"""The incompressible memory hog (stress-ng's patterns compress into zram
for almost nothing)."""

SCENARIOS = ("idle", "cpu", "io", "memory", "mixed")
"""Every scenario, in run order. Memory-heavy ones go last in each round
because they leave swap and page cache disturbed for whatever comes next."""

MEMORY_SCENARIOS = ("memory", "mixed")
"""Scenarios with a memory hog: they get a longer ramp and cooldown."""

PROFILES = {
  "quick": {
    "scenarios": ["idle", "cpu", "io", "memory"],
    "duration_s": 20,
    "window_s": 5,
    "ramp_s": 5,
    "memory_ramp_s": 10,
    "cooldown_s": 5,
    "memory_cooldown_s": 15,
    "io_interval_ms": 25,
  },
  "thorough": {
    "scenarios": list(SCENARIOS),
    "duration_s": 60,
    "window_s": 10,
    "ramp_s": 5,
    "memory_ramp_s": 10,
    "cooldown_s": 20,
    "memory_cooldown_s": 20,
    "io_interval_ms": 100,
  },
}
"""Run settings per profile; any flag given on the command line wins.

`quick` (about 12 minutes per arm) measures 20 s per run and drops
`mixed`, which the gate doesn't use. Its probe reads every 25 ms so the
I/O p99 still rests on ~800 samples. `thorough` (about 40 minutes per arm)
is the original 60 s protocol with every scenario."""

CGROUP = Path("/sys/fs/cgroup")
"""cgroup v2 mount point."""

ETC_UNITS = Path("/etc/systemd/system")
"""Where `arm-b-root.sh` installs the root parts."""

ROOT_DROPINS = (
  "user.slice.d/50-rgd.conf",
  "user-.slice.d/50-rgd.conf",
  "user@.service.d/50-rgd.conf",
)
"""Arm B's root drop-ins, relative to ETC_UNITS."""

ARM_B_PROPS = {
  "session.slice": ("CPUWeight=1000", "IOWeight=1000", "MemoryLow=15%"),
  "background.slice": ("CPUWeight=20", "IOWeight=20"),
}
"""Arm B's user-manager properties, applied with `set-property
--runtime`."""

ARM_B_CPU_WEIGHT = {"session.slice": 1000, "background.slice": 20}
"""The `cpu.weight` each slice must show once ARM_B_PROPS is applied."""

LOOPS = ("wakeup", "fault", "io_read", "io_write_sync")
"""Probe loop names, as in `hist` records."""

GATE = (
  ("cpu", "cpu", "wakeup"),
  ("memory", "memory", "fault"),
  ("io", "io", "io_read"),
)
"""The ladder gate: (resource, scenario that loads it, matching probe loop)."""

GATE_STALL_PCT = 2.0
"""A gate pass needs the session's `some` stall below this % of the run."""

GATE_P99_FACTOR = 2.0
"""A gate pass needs the loop's p99 below this multiple of its idle p99, or
below the loop's GATE_P99_FLOOR_US, whichever is higher."""

GATE_P99_FLOOR_US = {"wakeup": 1000.0, "fault": 1000.0, "io_read": 10000.0}
"""Per loop, a p99 that passes regardless of the idle p99, µs. Idle p99s of
a few µs would otherwise fail runs on noise far below anything
perceptible."""

GATE_PASS_SHARE = 0.8
"""A ladder is retired when at least this share of runs pass (4 of 5)."""

RGD_HOT = {"cpu": 0.20, "memory": 0.05, "io": 0.10}
"""rgd's default session hot thresholds (share of a 1 s window), which
`detect` checks the probe's 1 s windows against."""

DETECT_LIMIT_S = 1.0
"""`detect` passes a resource when rgd turns hot within this long of the
probe first seeing the threshold crossed, s."""

KERNEL_KILL = re.compile(
  r"(?:Memory cgroup out of memory|Out of memory): "
  r"Killed process (\d+) \(([^)]*)\)"
)
"""A kernel OOM kill line in the kernel log."""


@dataclass
class Config:
  """Settings for one `run` invocation."""

  arm: str
  """`A`, `B` or `C`."""

  profile: str
  """`quick` or `thorough` (see PROFILES)."""

  runs: int
  """Runs per scenario."""

  scenarios: list[str]
  """Scenarios to run, in order."""

  duration_s: int
  """Probe measurement length per run, s."""

  window_s: int
  """Probe window length, s."""

  ramp_s: int
  """Time between starting the hogs and starting the probe, s."""

  memory_ramp_s: int
  """Ramp for MEMORY_SCENARIOS, so the hog gets past RAM first, s."""

  cooldown_s: int
  """Pause between runs, s."""

  memory_cooldown_s: int
  """Pause after MEMORY_SCENARIOS, which leave swap disturbed, s."""

  io_interval_ms: int
  """The probe io loop's read interval, ms."""

  probe: Path
  """The rgd-probe binary."""

  mem_factor: float
  """Memory hog size as a multiple of MemTotal."""

  vm_workers: int
  """Memory hog worker count; the hog size is split between them."""

  fio_dir: Path
  """Directory for fio's files."""

  fio_size: str
  """Size of each fio job's file (fio syntax, e.g. `2G`)."""

  fio_jobs: int
  """fio job count."""

  dry_run: bool
  """Print what would run instead of running it."""

  results: Path
  """Parent directory for this invocation's run directory."""

  rgd: Path | None = None
  """The rgd binary to run as an observer alongside the arm, if any."""


@dataclass
class HogSpec:
  """One hog process to run in its own app scope."""

  name: str
  """Short name: `cpu`, `io` or `memory`."""

  argv: list[str]
  """Command line."""


@dataclass
class ArmState:
  """Where the machine stands with respect to arm B's parts."""

  dropins: dict[str, bool]
  """Each root drop-in (relative to ETC_UNITS) and whether it's installed."""

  iocost_unit: bool
  """Whether `rgd-iocost.service` is installed."""

  iocost_enabled: bool
  """Whether io.cost is enabled on the root disk."""

  io_delegated: bool
  """Whether the user manager's subtree has the io controller."""

  user_slice_low: int
  """`memory.low` of user.slice, bytes."""

  runtime_dropins: list[str] = field(default_factory=list)
  """`set-property --runtime` drop-ins on the arm B slices."""

  def problems(self, arm: str) -> list[str]:
    """Why the machine doesn't match `arm`; empty when it does. Arm C
    shares arm B's root parts; its runtime drop-ins are rgd's baseline."""
    out = []

    if self.runtime_dropins and arm != "C":
      out.append(
        "runtime drop-ins already exist (remove them first): "
        + ", ".join(self.runtime_dropins)
      )

    if arm == "A":
      out += [f"{d} is installed" for d, on in self.dropins.items() if on]

      if self.iocost_unit or self.iocost_enabled:
        out.append("io.cost is installed or enabled")

      if self.io_delegated:
        out.append("io is delegated to the user manager")

      if self.user_slice_low:
        out.append(f"user.slice memory.low is {self.user_slice_low}")

    if arm in ("B", "C"):
      out += [f"{d} is missing" for d, on in self.dropins.items() if not on]

      if not self.iocost_enabled:
        out.append("io.cost is not enabled on the root disk")

      if not self.io_delegated:
        out.append(
          "io is not delegated to the user manager (log out and back in "
          "after arm-b-root.sh install)"
        )

      if not self.user_slice_low:
        out.append("user.slice memory.low is 0")

    return out


@dataclass
class Run:
  """One finished run, loaded back from its result files."""

  arm: str
  """`A`, `B` or `C`."""

  profile: str
  """Bench profile the run used (`?` for runs that predate profiles)."""

  scenario: str
  """Scenario name."""

  n: int
  """Run number within the scenario, from 1."""

  hist: dict[str, dict]
  """`hist` records with `scope=run`, by loop name."""

  psi: dict
  """The `psi` record with `scope=run`."""

  kills: int
  """Kernel OOM plus systemd-oomd kills seen during the run."""

  stale_memhog: bool
  """The memory hog was stress-ng, whose pages compress into zram for
  almost nothing, so the run never loaded memory."""

  def stall_pct(self, resource: str) -> float:
    """Session `some` stall for `resource` as a % of the probe run."""
    span_us = self.psi["span_s"] * 1e6

    return 100.0 * self.psi[f"{resource}_some_us"] / span_us

  def metrics(self) -> dict[str, float]:
    """Every summary metric of this run, keyed as in COLUMNS."""
    out: dict[str, float] = {}

    for loop in ("wakeup", "fault", "io_read"):
      out[f"{loop}_p99"] = self.hist[loop]["p99_us"]
      out[f"{loop}_p999"] = self.hist[loop]["p999_us"]

    for r in ("cpu", "memory", "io"):
      out[f"{r}_stall"] = self.stall_pct(r)

    out["majflt"] = self.psi["pgmajfault"]
    out["kills"] = self.kills

    return out


def fmt_us(v: float) -> str:
  """A latency in µs, or in ms from 10 ms up."""
  if v >= 10_000:
    return f"{v / 1000:.0f} ms"

  if v >= 100:
    return f"{v:.0f}"

  return f"{v:.1f}"


def fmt_us_unit(v: float) -> str:
  """Like fmt_us, but always with a unit: `8.2 µs`, `340 µs`, `33 ms`."""
  text = fmt_us(v)

  return text if text.endswith("ms") else f"{text} µs"


def fmt_pct(v: float) -> str:
  """A percentage with two decimals."""
  return f"{v:.2f}%"


def fmt_int(v: float) -> str:
  """A count."""
  return f"{v:.0f}"


LATENCY_COLUMNS = (
  ("wakeup p99", "wakeup_p99", fmt_us),
  ("wakeup p99.9", "wakeup_p999", fmt_us),
  ("fault p99", "fault_p99", fmt_us),
  ("fault p99.9", "fault_p999", fmt_us),
  ("io p99", "io_read_p99", fmt_us),
  ("io p99.9", "io_read_p999", fmt_us),
)
"""Latency table columns: (header, metric key, formatter). Values in µs."""

STALL_COLUMNS = (
  ("cpu some", "cpu_stall", fmt_pct),
  ("mem some", "memory_stall", fmt_pct),
  ("io some", "io_stall", fmt_pct),
  ("major faults", "majflt", fmt_int),
  ("kills", "kills", fmt_int),
)
"""Session stall table columns: (header, metric key, formatter)."""


def log(msg: str) -> None:
  """Print a progress line to stderr."""
  print(f"bench: {msg}", file=sys.stderr, flush=True)


def capture(argv: list[str]) -> str | None:
  """Run a command and return its stdout, or None if it fails."""
  r = subprocess.run(argv, capture_output=True, text=True)

  if r.returncode != 0:
    return None

  return r.stdout


def read(path: Path) -> str | None:
  """A file's contents, stripped, or None if it can't be read."""
  try:
    return path.read_text().strip()
  except OSError:
    return None


def user_manager_cgroup() -> Path:
  """This user's `user@UID.service` cgroup directory."""
  uid = os.getuid()

  return CGROUP / f"user.slice/user-{uid}.slice/user@{uid}.service"


def user_control_dir() -> Path:
  """Where the user manager keeps `set-property --runtime` drop-ins."""
  return Path(f"/run/user/{os.getuid()}/systemd/user.control")


def root_disk_devno() -> str | None:
  """`MAJ:MIN` of the whole disk under `/`, as rgd-iocost.service finds it."""
  src = capture(["findmnt", "-nvo", "SOURCE", "/"])

  if not src:
    return None

  tree = capture(["lsblk", "-snro", "TYPE,MAJ:MIN", src.strip()]) or ""

  for line in tree.splitlines():
    kind, _, devno = line.partition(" ")

    if kind == "disk":
      return devno

  return None


def mem_total() -> int:
  """MemTotal in bytes."""
  for line in Path("/proc/meminfo").read_text().splitlines():
    if line.startswith("MemTotal:"):
      return int(line.split()[1]) * 1024

  raise RuntimeError("no MemTotal in /proc/meminfo")


def runtime_dropins() -> list[str]:
  """Existing runtime drop-in files on the arm B slices."""
  out = []

  for unit in ARM_B_PROPS:
    d = user_control_dir() / f"{unit}.d"

    if d.is_dir():
      out += [str(p) for p in sorted(d.iterdir())]

  return out


def rgd_main_pid() -> int:
  """The running rgd service's main PID, 0 when it isn't running."""
  out = capture(["systemctl", "--user", "show", "rgd", "-p", "MainPID"])
  pid = (out or "MainPID=0").strip().partition("=")[2]

  return int(pid) if pid.isdigit() else 0


def rgd_problems(arm: str) -> list[str]:
  """Why the rgd user service doesn't match `arm`: arm C needs it running
  and acting; arms A and B need it stopped, or it would act during them."""
  pid = rgd_main_pid()

  if arm != "C":
    return ["rgd.service is running (systemctl --user stop rgd)"] if pid else []

  if not pid:
    return ["rgd.service is not running (systemctl --user start rgd)"]

  argv = (read(Path(f"/proc/{pid}/cmdline")) or "").split("\0")

  if "--dry-run" in argv:
    return [
      "rgd is in dry-run (clear RGD_ARGS in ~/.config/rgd/rgd.env, then "
      "systemctl --user restart rgd)"
    ]

  return []


def rgd_version() -> str | None:
  """`rgd --version` of the running service's binary."""
  pid = rgd_main_pid()
  exe = Path(f"/proc/{pid}/exe") if pid else None
  path = str(exe.resolve()) if exe and exe.exists() else "rgd"
  out = capture([path, "--version"])

  return out.strip() if out else None


def arm_state() -> ArmState:
  """Read where the machine stands with respect to arm B."""
  devno = root_disk_devno()
  qos = read(CGROUP / "io.cost.qos") or ""
  line = next(
    (l for l in qos.splitlines() if devno and l.startswith(devno + " ")), ""
  )
  subtree = read(user_manager_cgroup() / "cgroup.subtree_control") or ""
  low = read(CGROUP / "user.slice" / "memory.low") or "0"

  return ArmState(
    dropins={d: (ETC_UNITS / d).exists() for d in ROOT_DROPINS},
    iocost_unit=(ETC_UNITS / "rgd-iocost.service").exists(),
    iocost_enabled="enable=1" in line.split(),
    io_delegated="io" in subtree.split(),
    user_slice_low=0 if low == "max" else int(low),
    runtime_dropins=runtime_dropins(),
  )


class ArmBUserProps:
  """Context manager: apply ARM_B_PROPS on entry, remove them on exit.

  Removal deletes exactly the runtime drop-in files that applying created
  and reloads the user manager, so the slices go back to whatever they had
  before. Refuses to start if runtime drop-ins already exist, since it
  couldn't tell its own files from those.
  """

  def __init__(self) -> None:
    """Nothing applied yet."""
    self.created: list[Path] = []
    """Drop-in files this instance created."""

    self.before: dict[str, str | None] = {}
    """`cpu.weight` of each slice before applying, for the exit check."""

  def __enter__(self) -> "ArmBUserProps":
    """Apply the properties and check that they took effect."""
    existing = runtime_dropins()

    if existing:
      raise RuntimeError(f"runtime drop-ins already exist: {existing}")

    root = user_manager_cgroup()

    # Record what was created even if a later call fails, so it's removed.
    try:
      for unit, props in ARM_B_PROPS.items():
        self.before[unit] = read(root / unit / "cpu.weight")
        subprocess.run(
          ["systemctl", "--user", "set-property", "--runtime", unit, *props],
          check=True,
        )
    except BaseException:
      self.created = [Path(p) for p in runtime_dropins()]
      self.__exit__(None, None, None)

      raise

    self.created = [Path(p) for p in runtime_dropins()]

    for unit, want in ARM_B_CPU_WEIGHT.items():
      got = read(root / unit / "cpu.weight")

      if got != str(want):
        self.__exit__(None, None, None)

        raise RuntimeError(f"{unit} cpu.weight is {got}, wanted {want}")

    log(f"arm B user properties applied ({len(self.created)} drop-ins)")

    return self

  def __exit__(self, *exc: object) -> None:
    """Remove the drop-ins and reload; warn if a slice didn't go back."""
    dirs = {p.parent for p in self.created}

    for p in self.created:
      p.unlink(missing_ok=True)

    for d in dirs:
      if d.is_dir() and not any(d.iterdir()):
        d.rmdir()

    subprocess.run(["systemctl", "--user", "daemon-reload"], check=False)

    root = user_manager_cgroup()

    for unit, was in self.before.items():
      now = read(root / unit / "cpu.weight")

      if now != was:
        log(f"WARNING: {unit} cpu.weight is {now} after revert, was {was}")

    self.created = []
    log("arm B user properties reverted")


class Hog:
  """A hog running in its own transient app scope."""

  def __init__(self, spec: HogSpec, unit: str, max_s: int, log_path: Path):
    """Prepare (but don't start) `spec` as scope `unit`."""
    self.spec = spec
    """What to run."""

    self.unit = unit
    """Scope name, e.g. `app-rgdbench-cpu-1234-0.scope`."""

    self.max_s = max_s
    """Dead-man: `RuntimeMaxSec=` on the scope."""

    self.log_path = log_path
    """Where the hog's output goes."""

    self.proc: subprocess.Popen | None = None
    """The `systemd-run --scope` process (becomes the hog itself)."""

  def argv(self) -> list[str]:
    """The full `systemd-run` command line."""
    return [
      "systemd-run",
      "--user",
      "--scope",
      "--quiet",
      "--collect",
      f"--unit={self.unit}",
      "--slice=app.slice",
      f"--property=RuntimeMaxSec={self.max_s}",
      "--",
      *self.spec.argv,
    ]

  def start(self) -> None:
    """Start the hog in the background."""
    with open(self.log_path, "wb") as out:
      self.proc = subprocess.Popen(
        self.argv(),
        stdin=subprocess.DEVNULL,
        stdout=out,
        stderr=subprocess.STDOUT,
      )

  def stop(self) -> int | None:
    """Stop the scope if it's still running and return the exit code."""
    if self.proc is None:
      return None

    if self.proc.poll() is None:
      subprocess.run(
        ["systemctl", "--user", "stop", self.unit],
        check=False,
        timeout=30,
      )

    try:
      self.proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
      self.proc.kill()
      self.proc.wait()

    return self.proc.returncode


class RgdObserver:
  """rgd running read-only in session.slice for the length of an arm, its
  JSON log going to `rgd.jsonl` in the run directory."""

  def __init__(self, binary: Path, log_path: Path):
    """Prepare (but don't start) `binary`, logging to `log_path`."""
    self.binary = binary
    """The rgd binary."""

    self.log_path = log_path
    """Where its JSON lines go."""

    self.unit = f"rgd-bench-observer-{os.getpid()}.scope"
    """Its scope's name."""

    self.proc: subprocess.Popen | None = None
    """The `systemd-run --scope` process (becomes rgd itself)."""

  def __enter__(self) -> "RgdObserver":
    """Start rgd and give it time to fill its first window."""
    argv = [
      "systemd-run",
      "--user",
      "--scope",
      "--quiet",
      "--collect",
      "--slice=session.slice",
      f"--unit={self.unit}",
      "--",
      str(self.binary),
      "--json",
      "--dry-run",
    ]

    with open(self.log_path, "wb") as out:
      self.proc = subprocess.Popen(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=out,
        stderr=subprocess.STDOUT,
      )

    time.sleep(2)

    if self.proc.poll() is not None:
      raise RuntimeError(f"rgd exited at once; see {self.log_path}")

    log(f"rgd observing, log in {self.log_path}")

    return self

  def __exit__(self, *exc: object) -> None:
    """Stop rgd."""
    if self.proc is None:
      return

    subprocess.run(
      ["systemctl", "--user", "stop", self.unit],
      check=False,
      timeout=30,
    )

    try:
      self.proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
      self.proc.kill()
      self.proc.wait()


def hog_specs(scenario: str, cfg: Config, hog_s: int, fio_out: Path):
  """The hogs for `scenario`, each set to stop on its own after `hog_s`."""
  ncpu = os.cpu_count() or 1
  vm_bytes = int(mem_total() * cfg.mem_factor / cfg.vm_workers)
  cpu = HogSpec(
    "cpu",
    ["stress-ng", "--cpu", str(ncpu), "--timeout", f"{hog_s}s", "--quiet"],
  )
  memory = HogSpec(
    "memory",
    [
      sys.executable,
      str(MEMHOG),
      "--bytes",
      str(vm_bytes),
      "--workers",
      str(cfg.vm_workers),
      "--timeout",
      str(hog_s),
    ],
  )
  io = HogSpec("io", fio_argv(cfg, hog_s, fio_out))
  table = {
    "idle": [],
    "cpu": [cpu],
    "io": [io],
    "memory": [memory],
    "mixed": [cpu, io, memory],
  }

  return table[scenario]


def fio_argv(cfg: Config, runtime_s: int, out: Path | None) -> list[str]:
  """fio buffered 4 KiB random writes. Buffered, not O_DIRECT: dirty-page
  writeback is what hurts a desktop. `out=None` lays the files out only."""
  argv = [
    "fio",
    "--name=rgdbench",
    f"--directory={cfg.fio_dir}",
    "--rw=randwrite",
    "--bs=4k",
    f"--size={cfg.fio_size}",
    f"--numjobs={cfg.fio_jobs}",
    "--ioengine=psync",
    "--direct=0",
    "--group_reporting",
  ]

  if out is None:
    return argv + ["--create_only=1"]

  return argv + [
    "--time_based",
    f"--runtime={runtime_s}",
    "--output-format=json",
    f"--output={out}",
  ]


def run_probe(cfg: Config, out: Path, unit: str) -> None:
  """Run rgd-probe in session.slice for `cfg.duration_s` and wait."""
  argv = [
    "systemd-run",
    "--user",
    "--quiet",
    "--wait",
    "--collect",
    "--pipe",
    "--slice=session.slice",
    f"--unit={unit}",
    f"--property=RuntimeMaxSec={cfg.duration_s + 60}",
    str(cfg.probe),
    "run",
    f"--duration-s={cfg.duration_s}",
    f"--window-s={cfg.window_s}",
    f"--io-interval-ms={cfg.io_interval_ms}",
    f"--out={out}",
  ]

  subprocess.run(
    argv,
    check=True,
    stdin=subprocess.DEVNULL,
    timeout=cfg.duration_s + 120,
  )


def journal_kills(since: float) -> dict:
  """Kernel OOM kills and systemd-oomd kills logged since `since` (epoch)."""

  def lines(extra: list[str]) -> list[str] | None:
    """Journal messages matching `extra`, or None if unreadable."""
    argv = ["journalctl", "--no-pager", "-q", "-o", "cat"]
    out = capture(argv + [f"--since=@{int(since) - 1}", *extra])

    if out is None:
      return None

    return out.splitlines()

  kernel = lines(["-k"])
  oomd = lines(["-u", "systemd-oomd.service"])
  kernel_kills = [
    f"{m.group(2)} (pid {m.group(1)})"
    for m in map(KERNEL_KILL.search, kernel or [])
    if m
  ]

  return {
    "journal_ok": kernel is not None and oomd is not None,
    "kernel_oom": kernel_kills,
    "oomd": [l for l in (oomd or []) if "Killed" in l],
  }


def run_one(
  cfg: Config, run_dir: Path, scenario: str, n: int, seq: int
) -> bool:
  """Run scenario `scenario` once and write its result files. True when the
  run was clean: no kills, and no hog exited before the probe."""
  tag = f"{scenario}-{n}"
  fio_out = run_dir / f"{tag}.fio.json"
  ramp = {
    "idle": 0,
    **{m: cfg.memory_ramp_s for m in MEMORY_SCENARIOS},
  }.get(scenario, cfg.ramp_s)
  hog_s = ramp + cfg.duration_s + 5
  specs = hog_specs(scenario, cfg, hog_s, fio_out)
  hogs = [
    Hog(
      s,
      f"app-rgdbench-{s.name}-{os.getpid()}-{seq}.scope",
      hog_s + 15,
      run_dir / f"{tag}.{s.name}.log",
    )
    for s in specs
  ]
  probe_unit = f"rgd-bench-probe-{os.getpid()}-{seq}"
  out = run_dir / f"{tag}.jsonl"

  if cfg.dry_run:
    for h in hogs:
      print(" ".join(h.argv()))

    print(f"(probe {cfg.duration_s}s into {out.name} as {probe_unit})")

    return True

  log(f"{tag}: {', '.join(s.name for s in specs) or 'no hog'}")

  start = time.time()
  start_mono_ns = time.monotonic_ns()
  early_exit: list[str] = []
  codes: dict[str, int | None] = {}

  try:
    for h in hogs:
      h.start()

    time.sleep(ramp)

    early_exit = [h.spec.name for h in hogs if h.proc.poll() is not None]

    if early_exit:
      log(f"WARNING: {tag}: hog exited before the probe: {early_exit}")

    run_probe(cfg, out, probe_unit)
  finally:
    for h in hogs:
      codes[h.spec.name] = h.stop()

  meta = {
    "scenario": scenario,
    "run": n,
    "arm": cfg.arm,
    "start": start,
    "end": time.time(),
    "start_mono_ns": start_mono_ns,
    "end_mono_ns": time.monotonic_ns(),
    "hogs": {h.spec.name: h.argv() for h in hogs},
    "hog_exit": codes,
    "hog_exited_early": early_exit,
    "kills": journal_kills(start),
  }

  (run_dir / f"{tag}.meta.json").write_text(json.dumps(meta, indent=2))

  if cfg.arm == "C":
    save_rgd_log(run_dir / f"{tag}.rgd.log", meta["start"], meta["end"])

  log(f"{tag}: {one_line(out, meta['kills'])}")

  kills = meta["kills"]

  return not (early_exit or kills["kernel_oom"] or kills["oomd"])


def save_rgd_log(path: Path, start: float, end: float) -> None:
  """Save the rgd service's journal between `start` and `end` (unix s)."""
  text = capture(
    [
      "journalctl",
      "--user",
      "-u",
      "rgd",
      "--since",
      f"@{int(start)}",
      "--until",
      f"@{int(end) + 1}",
      "--no-pager",
      "-o",
      "short-monotonic",
    ]
  )

  path.write_text(text or "(no journal output)\n")


def one_line(out: Path, kills: dict) -> str:
  """A short progress summary of a finished run."""
  recs = [json.loads(l) for l in out.read_text().splitlines()]
  run = {
    r.get("loop", "psi"): r
    for r in recs
    if r.get("scope") == "run"
  }
  p99 = {
    k: fmt_us_unit(run[k]["p99_us"]) for k in ("wakeup", "fault", "io_read")
  }
  span_us = run["psi"]["span_s"] * 1e6
  mem = 100 * run["psi"]["memory_some_us"] / span_us
  nkills = len(kills["kernel_oom"]) + len(kills["oomd"])

  return (
    f"p99 wakeup {p99['wakeup']}, fault {p99['fault']}, "
    f"io {p99['io_read']}; mem stall {mem:.2f}%; kills {nkills}"
  )


def preflight(cfg: Config) -> list[str]:
  """Problems that must be fixed before running; empty when ready."""
  out = []
  needs = set()

  if any(s in ("cpu", "mixed") for s in cfg.scenarios):
    needs.add("stress-ng")

  if any(s in ("io", "mixed") for s in cfg.scenarios):
    needs.add("fio")

  for tool in sorted(needs):
    if shutil.which(tool) is None:
      out.append(f"{tool} is not installed (sudo apt install {tool})")

  if not cfg.probe.is_file():
    out.append(f"{cfg.probe} not found (cargo build --release)")

  if cfg.rgd is not None and not cfg.rgd.is_file():
    out.append(f"{cfg.rgd} not found (cargo build --release)")

  if capture(["journalctl", "-k", "-n", "1", "-q", "--no-pager"]) is None:
    out.append("cannot read the kernel log (join the adm group)")

  if cfg.arm == "C" and cfg.rgd is not None:
    out.append(
      "--with-rgd would start a second rgd; arm C measures the running "
      "service"
    )

  out += arm_state().problems(cfg.arm)
  out += rgd_problems(cfg.arm)

  return out


def git_rev() -> str:
  """Short commit id, with `-dirty` for uncommitted changes."""
  rev = capture(["git", "-C", str(REPO), "rev-parse", "--short", "HEAD"])
  dirty = capture(["git", "-C", str(REPO), "status", "--porcelain"])

  if rev is None:
    return "no-commit"

  return rev.strip() + ("-dirty" if dirty else "")


def cmd_check(_args: argparse.Namespace) -> int:
  """`check`: print the arm state and what each arm still needs."""
  state = arm_state()

  print(json.dumps(asdict(state), indent=2))

  for arm in ("A", "B", "C"):
    problems = state.problems(arm) + rgd_problems(arm)
    status = "ready" if not problems else "; ".join(problems)

    print(f"arm {arm}: {status}")

  return 0


def cmd_run(args: argparse.Namespace) -> int:
  """`run`: run every scenario `--runs` times, interleaved."""
  profile = "thorough" if args.thorough else "quick"
  given = {k: getattr(args, k) for k in PROFILES[profile]}
  settings = {
    k: v if given[k] is None else given[k]
    for k, v in PROFILES[profile].items()
  }
  cfg = Config(
    arm=args.arm,
    profile=profile,
    runs=args.runs,
    probe=args.probe,
    **settings,
    mem_factor=args.mem_factor,
    vm_workers=args.vm_workers,
    fio_dir=args.fio_dir,
    fio_size=args.fio_size,
    fio_jobs=args.fio_jobs,
    dry_run=args.dry_run,
    results=args.results,
    rgd=args.rgd if args.with_rgd else None,
  )
  problems = [] if cfg.dry_run else preflight(cfg)
  virt = (capture(["systemd-detect-virt"]) or "none").strip()

  if problems:
    for p in problems:
      log(f"not ready: {p}")

    return 1

  if virt == "none" and set(cfg.scenarios) & set(MEMORY_SCENARIOS):
    log(
      "NOTE: memory hog on bare metal. If you haven't yet, do the staged "
      "first run in bench/README.md (Memory safety) before a full arm."
    )

  stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
  run_dir = cfg.results / f"{stamp}-arm{cfg.arm}"

  if not cfg.dry_run:
    run_dir.mkdir(parents=True)
    cfg.fio_dir.mkdir(parents=True, exist_ok=True)
    write_run_meta(cfg, run_dir, virt)

  if not cfg.dry_run and any(s in ("io", "mixed") for s in cfg.scenarios):
    log(f"laying out fio files in {cfg.fio_dir}")
    subprocess.run(
      fio_argv(cfg, 0, None),
      check=True,
      stdout=subprocess.DEVNULL,
    )

  arm_b = cfg.arm == "B" and not cfg.dry_run
  seq = 0
  total = cfg.runs * len(cfg.scenarios)
  unclean = []

  observer = (
    RgdObserver(cfg.rgd, run_dir / "rgd.jsonl")
    if cfg.rgd is not None and not cfg.dry_run
    else nullcontext()
  )

  with ArmBUserProps() if arm_b else nullcontext(), observer:
    for n in range(1, cfg.runs + 1):
      for scenario in cfg.scenarios:
        if not run_one(cfg, run_dir, scenario, n, seq):
          unclean.append(f"{scenario}-{n}")

        seq += 1

        if seq < total and not cfg.dry_run:
          pause = (
            cfg.memory_cooldown_s
            if scenario in MEMORY_SCENARIOS
            else cfg.cooldown_s
          )

          time.sleep(pause)

  if not cfg.dry_run:
    log(f"results in {run_dir}")
    print(summarize([run_dir]))

  if unclean:
    log(f"NOT CLEAN (a kill or an early hog exit): {', '.join(unclean)}")

    return 3

  return 0


def write_run_meta(cfg: Config, run_dir: Path, virt: str) -> None:
  """Record the configuration, machine state and environment report."""
  meta = {
    "arm": cfg.arm,
    "config": {k: str(v) for k, v in asdict(cfg).items()},
    "arm_state": asdict(arm_state()),
    "git": git_rev(),
    "rgd": rgd_version() if cfg.arm == "C" else None,
    "kernel": read(Path("/proc/sys/kernel/osrelease")),
    "virt": virt,
    "mem_total": mem_total(),
    "cpus": os.cpu_count(),
  }
  env = capture([str(cfg.probe), "env"]) or "(rgd-probe env failed)\n"

  (run_dir / "meta.json").write_text(json.dumps(meta, indent=2))
  (run_dir / "env.md").write_text(env)


def load_runs(run_dir: Path) -> list[Run]:
  """Every finished run in `run_dir`."""
  meta = json.loads((run_dir / "meta.json").read_text())
  arm = meta["arm"]
  profile = meta["config"].get("profile", "?")
  out = []

  for path in sorted(run_dir.glob("*-*.jsonl")):
    scenario, _, n = path.stem.rpartition("-")
    recs = [json.loads(l) for l in path.read_text().splitlines()]
    hist = {
      r["loop"]: r
      for r in recs
      if r["t"] == "hist" and r["scope"] == "run"
    }
    psi = next(r for r in recs if r["t"] == "psi" and r["scope"] == "run")
    run_meta = json.loads((run_dir / f"{path.stem}.meta.json").read_text())
    kills = run_meta["kills"]
    memhog = run_meta["hogs"].get("memory", [])

    out.append(
      Run(
        arm=arm,
        profile=profile,
        scenario=scenario,
        n=int(n),
        hist=hist,
        psi=psi,
        kills=len(kills["kernel_oom"]) + len(kills["oomd"]),
        stale_memhog="stress-ng" in memhog,
      )
    )

  return out


def cell(values: list[float], fmt) -> str:
  """`median (min–max)` of `values`."""
  med = statistics.median(values)

  return f"{fmt(med)} ({fmt(min(values))}–{fmt(max(values))})"


def table(runs: list[Run], columns) -> list[str]:
  """A Markdown table: one row per scenario, one column per metric."""
  header = ["scenario", "n"] + [c[0] for c in columns]
  lines = [
    "| " + " | ".join(header) + " |",
    "|" + "---|" * len(header),
  ]

  for scenario in SCENARIOS:
    sr = [r for r in runs if r.scenario == scenario]

    if not sr:
      continue

    ms = [r.metrics() for r in sr]
    cells = [cell([m[key] for m in ms], fmt) for _, key, fmt in columns]

    lines.append(f"| {scenario} | {len(sr)} | " + " | ".join(cells) + " |")

  return lines


def gate(runs: list[Run]) -> list[str]:
  """The ladder gate on one arm's runs (meant for arm B)."""
  idle = [r for r in runs if r.scenario == "idle"]
  lines = [
    "| ladder | scenario | passes | idle p99 | p99 limit | verdict |",
    "|---|---|---|---|---|---|",
  ]

  for resource, scenario, loop in GATE:
    sr = [r for r in runs if r.scenario == scenario]

    if not idle or len(sr) < 5:
      lines.append(
        f"| {resource} | {scenario} | – | – | – | "
        "needs idle and ≥5 runs |"
      )

      continue

    idle_p99 = statistics.median(r.hist[loop]["p99_us"] for r in idle)
    limit = max(GATE_P99_FACTOR * idle_p99, GATE_P99_FLOOR_US[loop])
    passes = sum(
      1
      for r in sr
      if r.stall_pct(resource) < GATE_STALL_PCT
      and r.hist[loop]["p99_us"] < limit
    )
    need = math.ceil(GATE_PASS_SHARE * len(sr))
    verdict = "retired" if passes >= need else "keep"

    lines.append(
      f"| {resource} | {scenario} | {passes}/{len(sr)} (need {need}) | "
      f"{fmt_us_unit(idle_p99)} | {fmt_us_unit(limit)} | {verdict} |"
    )

  return lines


def compare(a: list[Run], b: list[Run]) -> list[str]:
  """Median of each key metric, from arm `a` to arm `b`, per scenario."""
  keys = LATENCY_COLUMNS[0::2] + STALL_COLUMNS[:3]
  header = ["scenario"] + [c[0] for c in keys]
  lines = [
    "| " + " | ".join(header) + " |",
    "|" + "---|" * len(header),
  ]

  for scenario in SCENARIOS:
    ma = [r.metrics() for r in a if r.scenario == scenario]
    mb = [r.metrics() for r in b if r.scenario == scenario]

    if not ma or not mb:
      continue

    cells = []

    for _, key, fmt in keys:
      va = statistics.median(m[key] for m in ma)
      vb = statistics.median(m[key] for m in mb)

      cells.append(f"{fmt(va)} → {fmt(vb)}")

    lines.append(f"| {scenario} | " + " | ".join(cells) + " |")

  return lines


def summarize(dirs: list[Path]) -> str:
  """Markdown summary of one or more run directories, grouped by arm."""
  loaded = [r for d in dirs for r in load_runs(d)]
  runs = [r for r in loaded if not r.stale_memhog]
  stale = len(loaded) - len(runs)
  by_arm = {
    arm: [r for r in runs if r.arm == arm]
    for arm in sorted({r.arm for r in runs})
  }
  out = [
    "Cells are median (min–max) across runs. Latencies in µs unless "
    "marked ms. Stall is session.slice `some` as % of the probe run.",
    "",
  ]

  profiles = sorted({r.profile for r in runs})

  if stale:
    out += [
      f"Left out: {stale} run(s) whose memory hog was stress-ng. Its "
      "pages compress into zram for almost nothing, so memory was never "
      "loaded.",
      "",
    ]

  if len(profiles) > 1:
    out += [
      f"Warning: these runs mix profiles ({', '.join(profiles)}); "
      "their numbers aren't directly comparable.",
      "",
    ]

  for arm, ar in by_arm.items():
    names = "/".join(sorted({r.profile for r in ar}))

    out += [f"#### Arm {arm} ({names} profile): latency", ""]
    out += table(ar, LATENCY_COLUMNS) + [""]
    out += [f"#### Arm {arm}: session stall, faults, kills", ""]
    out += table(ar, STALL_COLUMNS) + [""]

  pairs = [("A", "B"), ("B", "C")]

  if "B" not in by_arm:
    pairs.append(("A", "C"))

  for x, y in pairs:
    if x in by_arm and y in by_arm:
      out += [f"#### Arm {x} → arm {y} (medians)", ""]
      out += compare(by_arm[x], by_arm[y]) + [""]

  if "B" in by_arm:
    out += ["#### Gate (arm B)", ""]
    out += gate(by_arm["B"]) + [""]

  return "\n".join(out)


def rgd_events(run_dir: Path) -> list[dict]:
  """rgd's session hot/calm and culprit events from `rgd.jsonl`, oldest
  first; empty when rgd didn't run. Focused-app hot/calm is left out."""
  path = run_dir / "rgd.jsonl"

  if not path.is_file():
    return []

  events = []

  for line in path.read_text().splitlines():
    try:
      e = json.loads(line)
    except json.JSONDecodeError:
      continue

    if e.get("event") == "state" and e.get("victim", "session") != "session":
      continue

    if e.get("event") in ("state", "culprit"):
      events.append(e)

  return sorted(events, key=lambda e: e["mono_ns"])


def probe_windows(path: Path) -> tuple[int, list[tuple[int, dict]]] | None:
  """The probe's t0 and its 1 s PSI windows as (end, share per resource),
  with CLOCK_MONOTONIC ns times. `None` for probes without `t0_mono_ns`."""
  recs = [json.loads(l) for l in path.read_text().splitlines()]
  start = next((r for r in recs if r["t"] == "start"), {})
  t0 = start.get("t0_mono_ns")

  if t0 is None:
    return None

  windows = [
    (
      t0 + int(r["elapsed_s"] * 1e9),
      {
        res: r[f"{res}_some_us"] / (r["span_s"] * 1e6)
        for res in RGD_HOT
      },
    )
    for r in recs
    if r["t"] == "psi" and r["scope"] == "window"
  ]

  return t0, windows


def detect_run(
  meta: dict, probe: tuple[int, list], events: list[dict]
) -> list[list[str]]:
  """Detection rows for one run: per resource the probe saw cross or rgd
  turned hot, when each happened (s after the hogs started) and a
  verdict."""
  start, end = meta["start_mono_ns"], meta["end_mono_ns"]
  t0, windows = probe
  rows = []

  def rel(m: int | None) -> str:
    """`m` as seconds after the run start, or a dash."""
    return "–" if m is None else f"{(m - start) / 1e9:.1f}"

  hog_prefix = f"app-rgdbench-{meta['scenario']}-"

  for res, threshold in RGD_HOT.items():
    mine = [
      e for e in events if e["resource"] == res and e["event"] == "state"
    ]
    culprit = next(
      (
        e
        for e in events
        if e["event"] == "culprit"
        and e["resource"] == res
        and start <= e["mono_ns"] <= end
      ),
      None,
    )
    before = [e for e in mine if e["mono_ns"] < start]
    hot_at_start = bool(before) and before[-1]["state"] == "hot"
    hots = [
      e["mono_ns"]
      for e in mine
      if e["state"] == "hot" and start <= e["mono_ns"] <= end
    ]
    first_hot = hots[0] if hots else None
    crossing = next(
      (at for at, share in windows if share[res] >= threshold),
      None,
    )

    if first_hot is None and crossing is None:
      continue

    lag = "–"

    if crossing is not None and first_hot is not None:
      delta = (first_hot - crossing) / 1e9
      lag = f"{delta:+.1f}"
      verdict = "ok" if delta <= DETECT_LIMIT_S else "late"
    elif crossing is not None:
      verdict = "already hot" if hot_at_start else "missed"
    elif first_hot < t0:
      verdict = "hot before probe"
    else:
      verdict = "no crossing seen"

    if culprit is None:
      blamed = "–"
    else:
      name = culprit["cgroup"].rsplit("/", 1)[-1]
      mark = "hog" if hog_prefix in culprit["cgroup"] else "NOT the hog"
      blamed = f"#{culprit['rank']} {name} ({mark})"

    rows.append(
      [
        res,
        "yes" if hot_at_start else "no",
        rel(crossing),
        rel(first_hot),
        lag,
        blamed,
        verdict,
      ]
    )

  return rows


def detect(dirs: list[Path]) -> str:
  """Markdown report of rgd's detection against the probe's samples."""
  out = [
    "Times are s after the hogs started. Crossed: end of the probe's "
    "first 1 s window at or over rgd's threshold "
    f"({', '.join(f'{r} {t:.0%}' for r, t in RGD_HOT.items())}). "
    f"ok: rgd hot within {DETECT_LIMIT_S:.0f} s of that. First culprit: "
    "the first one rgd named for that resource during the run, and "
    "whether it's the scenario's hog.",
    "",
    "| run | resource | hot at start | crossed | rgd hot | lag | "
    "first culprit | verdict |",
    "|---|---|---|---|---|---|---|---|",
  ]
  verdicts: dict[str, int] = {}

  for d in dirs:
    events = rgd_events(d)

    if not events and not (d / "rgd.jsonl").is_file():
      out.append(f"| {d.name} | " + "– | " * 6 + "no rgd.jsonl |")

      continue

    for meta_path in sorted(d.glob("*-*.meta.json")):
      meta = json.loads(meta_path.read_text())
      tag = meta_path.name.removesuffix(".meta.json")
      probe = probe_windows(d / f"{tag}.jsonl")

      if "start_mono_ns" not in meta or probe is None:
        continue

      for row in detect_run(meta, probe, events):
        verdicts[row[-1]] = verdicts.get(row[-1], 0) + 1

        out.append(f"| {d.name}/{tag} | " + " | ".join(row) + " |")

  out += [
    "",
    "Verdicts: "
    + (", ".join(f"{v} {n}" for v, n in sorted(verdicts.items())) or "none"),
  ]

  return "\n".join(out)


def cmd_detect(args: argparse.Namespace) -> int:
  """`detect`: print the detection report for the given run dirs."""
  print(detect(args.dirs))

  return 0


def cmd_summarize(args: argparse.Namespace) -> int:
  """`summarize`: print the Markdown summary of the given run dirs."""
  print(summarize(args.dirs))

  return 0


def parse_args(argv: list[str]) -> argparse.Namespace:
  """Parse the command line."""
  p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
  sub = p.add_subparsers(dest="cmd", required=True)
  check = sub.add_parser("check", help="show the arm state")
  run = sub.add_parser("run", help="run the scenarios for one arm")
  summ = sub.add_parser("summarize", help="summarize run directories")
  det = sub.add_parser(
    "detect",
    help="check rgd's hot detection against the probe (runs made with "
    "--with-rgd)",
  )
  home = Path.home()

  check.set_defaults(func=cmd_check)
  run.set_defaults(func=cmd_run)
  summ.set_defaults(func=cmd_summarize)
  det.set_defaults(func=cmd_detect)
  run.add_argument("--arm", choices=("A", "B", "C"), required=True)
  run.add_argument("--runs", type=int, default=5)
  run.add_argument(
    "--thorough",
    action="store_true",
    help="60 s runs with every scenario (default: the quick profile)",
  )
  run.add_argument(
    "--scenarios",
    type=lambda s: [x for x in s.split(",") if x],
    help="comma-separated subset of " + ",".join(SCENARIOS),
  )

  for flag in (
    "duration-s",
    "window-s",
    "ramp-s",
    "memory-ramp-s",
    "cooldown-s",
    "memory-cooldown-s",
    "io-interval-ms",
  ):
    run.add_argument(f"--{flag}", type=int)

  run.add_argument(
    "--probe",
    type=Path,
    default=REPO / "target" / "release" / "rgd-probe",
  )
  run.add_argument("--mem-factor", type=float, default=1.2)
  run.add_argument("--vm-workers", type=int, default=4)
  run.add_argument(
    "--fio-dir",
    type=Path,
    default=home / ".cache" / "rgd-bench" / "fio",
  )
  run.add_argument("--fio-size", default="2G")
  run.add_argument("--fio-jobs", type=int, default=4)
  run.add_argument(
    "--with-rgd",
    action="store_true",
    help="run rgd as a read-only observer and log its state changes",
  )
  run.add_argument(
    "--rgd",
    type=Path,
    default=REPO / "target" / "release" / "rgd",
  )
  run.add_argument("--dry-run", action="store_true")
  run.add_argument("--results", type=Path, default=RESULTS)
  summ.add_argument("dirs", type=Path, nargs="+")
  det.add_argument("dirs", type=Path, nargs="+")

  args = p.parse_args(argv)

  if args.cmd == "run":
    bad = [s for s in args.scenarios or [] if s not in SCENARIOS]

    if bad:
      p.error(f"unknown scenarios: {bad}")

  return args


def main() -> int:
  """Entry point."""
  args = parse_args(sys.argv[1:])

  return args.func(args)


if __name__ == "__main__":
  sys.exit(main())
