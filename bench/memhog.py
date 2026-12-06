#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Incompressible memory hog for the rgd bench.

stress-ng's vm patterns compress so well that zram swallows any overflow
for almost no RAM, so the session never feels pressure. This hog fills
anonymous memory with copies of one random block instead. zram compresses
each page on its own and doesn't deduplicate, so every page costs a full
page wherever it lives. After the first fill, each worker keeps rewriting
its whole buffer, so the working set stays as large as the allocation.

Usage:

  bench/memhog.py --bytes 4724990361 --workers 4 --timeout 35

Each worker allocates `--bytes`. Workers set their own oom_score_adj to
1000, so the kernel OOM killer (or Alt+SysRq+F) takes them first.
"""

import argparse
import mmap
import os
import signal
import sys
import time

BLOCK = 64 << 20
"""Size of the random block copied over each buffer, bytes."""


def log(msg: str) -> None:
  """Print a progress line, flushed so the bench log keeps it."""
  print(f"memhog[{os.getpid()}]: {msg}", flush=True)


def worker(size: int, deadline: float) -> None:
  """Fill `size` bytes, then keep rewriting them until `deadline`."""
  try:
    with open("/proc/self/oom_score_adj", "w") as f:
      f.write("1000")
  except OSError as e:
    log(f"cannot set oom_score_adj: {e}")

  block = os.urandom(min(BLOCK, size))
  buf = mmap.mmap(-1, size, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
  start = time.monotonic()
  passes = 0

  while time.monotonic() < deadline:
    for off in range(0, size, len(block)):
      n = min(len(block), size - off)

      buf[off : off + n] = block[:n]

      if time.monotonic() >= deadline:
        break

    passes += 1

    if passes == 1:
      log(f"filled {size >> 20} MiB in {time.monotonic() - start:.1f} s")

  log(f"done after {passes} passes")


def main() -> int:
  """Fork the workers and wait for them."""
  p = argparse.ArgumentParser(description=__doc__.splitlines()[0])

  p.add_argument("--bytes", type=int, required=True, help="per worker")
  p.add_argument("--workers", type=int, default=1)
  p.add_argument("--timeout", type=float, required=True, help="seconds")

  args = p.parse_args()
  deadline = time.monotonic() + args.timeout
  children = []

  for _ in range(args.workers):
    pid = os.fork()

    if pid == 0:
      worker(args.bytes, deadline)
      os._exit(0)

    children.append(pid)

  def stop(signum: int, _frame: object) -> None:
    """Pass a stop signal on to the workers and exit."""
    for c in children:
      try:
        os.kill(c, signum)
      except ProcessLookupError:
        pass

    sys.exit(128 + signum)

  signal.signal(signal.SIGTERM, stop)
  signal.signal(signal.SIGINT, stop)
  status = 0

  for c in children:
    _, st = os.waitpid(c, 0)

    if os.waitstatus_to_exitcode(st) != 0:
      status = 1

  return status


if __name__ == "__main__":
  sys.exit(main())
