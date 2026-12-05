# rgd bench harness

A/B measurement of how well the session stays responsive under load, with
no rgd code in either arm. The output feeds the gate: any ladder whose
resource the static baseline already handles is retired.

## Scenarios

Every run measures with `rgd-probe` inside `session.slice` for
`--duration-s` (default 60 s). Each hog starts `--ramp-s` (5 s) before the
probe, in its own app scope (`app-rgdbench-<hog>-….scope` in `app.slice`).
Each hog has a dead-man: its own `--timeout`/`--runtime`, plus
`RuntimeMaxSec=` on the scope.

| Scenario | Hog |
|---|---|
| `idle` | none (the reference for the gate's "2× idle p99") |
| `cpu` | `stress-ng --cpu $(nproc)` |
| `io` | `fio` buffered 4 KiB random writes, 4 jobs × 2 GiB |
| `memory` | `stress-ng --vm 4 --vm-keep`, 1.2 × MemTotal in total |
| `mixed` | all three at once |

Runs are interleaved (round 1 of every scenario, then round 2, and so on),
with a 20 s cooldown between runs. After each run, the kernel log and
systemd-oomd's journal are checked for kills.

## Arms

- **A, stock.** Nothing rgd-related installed.
- **B, manual baseline.** Root parts: the three `MemoryLow=15%`
  drop-ins (the `user@.service` one also delegates `io`) plus
  `rgd-iocost.service`. User parts: `session.slice` `CPUWeight=1000
  IOWeight=1000 MemoryLow=15%` and `background.slice` `CPUWeight=20
  IOWeight=20`. `bench.py` applies the user parts as runtime properties
  for the length of the run and removes them afterwards.

## Procedure

Plug in to AC, close heavy apps, and leave the machine alone during runs.
A full arm takes about 40 minutes (5 scenarios × 5 runs × ~90 s).

```sh
sudo apt install stress-ng fio
cargo build --release

# 1. Arm A (stock). `check` must say "arm A: ready".
bench/bench.py check
bench/bench.py run --arm A

# 2. Install arm B's root parts, then log out and back in
#    (user@.service only picks up Delegate=io when it restarts).
sudo bench/arm-b-root.sh install
#    ...log out, log in...
bench/bench.py check            # must say "arm B: ready"
bench/bench.py run --arm B

# 3. Summary: both arms, the A → B comparison, and the gate.
bench/bench.py summarize bench/results/*-armA bench/results/*-armB

# 4. Back to stock (log out and back in afterwards).
sudo bench/arm-b-root.sh remove
```

**Memory scenarios:** do the first memory-hog run in a throwaway VM, for
example `bench/bench.py run --arm A --runs 1 --scenarios memory`. `--mem-factor` scales the hog.

Useful flags: `--runs`, `--scenarios idle,cpu`, `--duration-s`,
`--dry-run` (print the commands only), `--results DIR`.

## Output

`bench/results/<UTC time>-arm<A|B>/` (gitignored) holds:

- `meta.json`: configuration, arm state, git revision, kernel, CPUs, RAM
- `env.md`: `rgd-probe env` at the start
- `<scenario>-<n>.jsonl`: the probe's records
- `<scenario>-<n>.meta.json`: hog commands, exit codes, kills
- `<scenario>-<n>.<hog>.log`, `<scenario>-<n>.fio.json`: hog output

`summarize` prints Markdown tables: median (min–max) per scenario of the
probe p99/p99.9 per loop, session `some` stall as % of the run per
resource, major faults and kills; the A → B medians; and the gate verdict
per ladder.

Disk space: fio keeps 8 GiB in `~/.cache/rgd-bench/fio`, and the probe
keeps 128 MiB in `~/.cache/rgd-probe`. Delete them when you're done.
