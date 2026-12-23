#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Core dump scenario for the rgd bench: how long does dumping a large
crashed app take, and how much does the session stall meanwhile?

A crashed process is written out by systemd-coredump, a root service in
`system.slice` where rgd cannot act. It first writes the whole core to
disk and then compresses it, and the dead process keeps its memory until
that ends. With the stock 32G limit, a multi-GB crash stalled the desktop
for one to two and a half minutes at a time (DECISIONS.md, 2026-12-15).

Each run starts a transient service in `app.slice` that fills `--gib` of
anonymous memory with incompressible data and aborts. The run measures
the time from the crash until systemd-coredump is done, and the `some`
stall of `session.slice` and of the whole system over that time.

`--cap` sets `LimitCORE=` on the crashing service. systemd-coredump
stores no more than the process's core limit, the same way it applies
`ExternalSizeMax=` and `ProcessSizeMax=` from coredump.conf, so this
measures what a coredump.conf cap would do without needing root. `--cap
none` leaves the limit to coredump.conf.

Usage:

  bench/coredump.py --gib 4 --cap 1G --runs 3
  bench/coredump.py --gib 4 --cap none --runs 3

The uncapped arm is the stall being measured: expect the desktop to
stutter for its duration. No root needed. Results go to stdout, one JSON
line per run and a summary.
"""

import argparse
import json
import mmap
import os
import statistics
import subprocess
import sys
import time
from pathlib import Path

BLOCK = 64 << 20
"""Size of the random block copied over the buffer, bytes."""

CGROUP = Path("/sys/fs/cgroup")
"""The cgroup v2 mount point."""

DUMP_TIMEOUT_S = 900
"""Give up waiting for systemd-coredump after this long, s."""


def log(msg: str) -> None:
  """Print a progress line to stderr, flushed."""
  print(f"coredump: {msg}", file=sys.stderr, flush=True)


def child(gib: float) -> None:
  """Fill `gib` GiB with incompressible data, then abort."""
  try:
    with open("/proc/self/oom_score_adj", "w") as f:
      f.write("1000")
  except OSError:
    pass

  size = int(gib * (1 << 30))
  block = os.urandom(min(BLOCK, size))
  buf = mmap.mmap(-1, size, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)

  for off in range(0, size, len(block)):
    n = min(len(block), size - off)

    buf[off : off + n] = block[:n]

  print(f"filled {size >> 20} MiB, aborting", flush=True)
  os.abort()


def session_slice() -> Path:
  """The calling user's `session.slice` cgroup."""
  uid = os.getuid()

  return (
    CGROUP
    / "user.slice"
    / f"user-{uid}.slice"
    / f"user@{uid}.service"
    / "session.slice"
  )


def some_us(path: Path) -> int:
  """The `some` line's `total=` of a pressure file, µs."""
  for line in path.read_text().splitlines():
    if line.startswith("some"):
      return int(line.rsplit("total=", 1)[1])

  return 0


def pressure() -> dict[str, int]:
  """Cumulative `some` stall, µs, for the session and the system."""
  s = session_slice()

  return {
    "session_io": some_us(s / "io.pressure"),
    "session_memory": some_us(s / "memory.pressure"),
    "system_io": some_us(Path("/proc/pressure/io")),
    "system_memory": some_us(Path("/proc/pressure/memory")),
  }


def mem_available() -> int:
  """`MemAvailable`, bytes."""
  for line in Path("/proc/meminfo").read_text().splitlines():
    if line.startswith("MemAvailable:"):
      return int(line.split()[1]) << 10

  return 0


def main_pid(unit: str) -> int:
  """The unit's main PID, 0 once it has none."""
  out = subprocess.run(
    ["systemctl", "--user", "show", "-p", "MainPID", "--value", unit],
    capture_output=True,
    text=True,
    check=False,
  ).stdout.strip()

  return int(out or 0)


def dump_entry(pid: int) -> dict | None:
  """The journal's core dump record for `pid`, once it's written."""
  out = subprocess.run(
    ["coredumpctl", "list", "--json=short", "--no-pager", str(pid)],
    capture_output=True,
    text=True,
    check=False,
  ).stdout.strip()

  if not out:
    return None

  try:
    entries = json.loads(out)
  except json.JSONDecodeError:
    return None

  return entries[-1] if entries else None


def run_once(n: int, gib: float, cap: str) -> dict:
  """One crash: returns the dump's duration, size and stall."""
  unit = f"app-rgdbench-crash-{os.getpid()}-{n}.service"
  argv = [
    "systemd-run",
    "--user",
    "--quiet",
    "--collect",
    f"--unit={unit}",
    "--slice=app.slice",
    "--property=RuntimeMaxSec=900",
  ]

  if cap != "none":
    argv.append(f"--property=LimitCORE={cap}")

  argv += ["--", sys.executable, str(Path(__file__).resolve()), "--child"]
  argv += ["--gib", str(gib)]

  subprocess.run(argv, check=True)

  pid = 0

  while pid == 0:
    time.sleep(0.05)

    pid = main_pid(unit)

  log(f"run {n}: PID {pid} filling {gib:g} GiB (cap {cap})")

  while main_pid(unit) == pid and Path(f"/proc/{pid}/exe").exists():
    status = Path(f"/proc/{pid}/status")

    try:
      if "CoreDumping:\t1" in status.read_text():
        break
    except OSError:
      break

    time.sleep(0.02)

  start = time.monotonic()
  before = pressure()
  entry = None

  while entry is None and time.monotonic() - start < DUMP_TIMEOUT_S:
    time.sleep(0.25)

    entry = dump_entry(pid)

  took = time.monotonic() - start
  after = pressure()
  stall = {k: (after[k] - before[k]) / 1e6 for k in before}
  result = {
    "run": n,
    "gib": gib,
    "cap": cap,
    "dump_s": round(took, 2),
    "corefile": (entry or {}).get("corefile", "no record"),
    "stored_mib": ((entry or {}).get("size") or 0) >> 20,
    **{f"{k}_stall_s": round(v, 2) for k, v in stall.items()},
    **{f"{k}_pct": round(100 * v / took, 1) for k, v in stall.items()},
  }

  subprocess.run(
    ["systemctl", "--user", "reset-failed", unit],
    capture_output=True,
    check=False,
  )

  return result


def main() -> int:
  """Run the crashes and print the results."""
  p = argparse.ArgumentParser(description=__doc__.splitlines()[0])

  p.add_argument("--gib", type=float, default=2.0, help="process size")
  p.add_argument("--cap", default="none", help="LimitCORE=, or none")
  p.add_argument("--runs", type=int, default=1)
  p.add_argument("--pause", type=float, default=15.0, help="between runs, s")
  p.add_argument("--force", action="store_true", help="skip the RAM check")
  p.add_argument("--child", action="store_true", help=argparse.SUPPRESS)

  args = p.parse_args()

  if args.child:
    child(args.gib)

    return 0

  need = int((args.gib + 2) * (1 << 30))

  if mem_available() < need and not args.force:
    log(
      f"MemAvailable is under {need >> 30} GiB: the hog would not fit "
      "in RAM (--force to run anyway)"
    )

    return 1

  results = []

  for n in range(1, args.runs + 1):
    if n > 1:
      time.sleep(args.pause)

    r = run_once(n, args.gib, args.cap)

    print(json.dumps(r), flush=True)
    results.append(r)

  def med(key: str) -> float:
    """The median of `key` over the runs."""
    return statistics.median(r[key] for r in results)

  log(
    f"{args.gib:g} GiB, cap {args.cap}, {len(results)} runs: dump "
    f"{med('dump_s'):.1f} s (median), session I/O stall "
    f"{med('session_io_pct'):.1f}%, session memory stall "
    f"{med('session_memory_pct'):.1f}%, system I/O stall "
    f"{med('system_io_pct'):.1f}%"
  )

  return 0


if __name__ == "__main__":
  sys.exit(main())
