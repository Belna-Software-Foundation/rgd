# rgd bench harness

A/B measurement of how well the session stays responsive under load.
Arms A and B run no rgd code; their output feeds the gate, which retires
any ladder whose resource the static baseline already handles. Arm C
runs the installed rgd, acting, against the same scenarios.

## Scenarios

Every run measures with `rgd-probe` inside `session.slice`. The hogs start
first, in their own app scopes (`app-rgdbench-<hog>-….scope` in
`app.slice`). Each hog has a dead-man: its own `--timeout`/`--runtime`,
plus `RuntimeMaxSec=` on the scope. The harness stops each hog as soon as
the probe finishes.

| Scenario | Hog |
|---|---|
| `idle` | none (the reference for the gate's p99 limit) |
| `cpu` | `stress-ng --cpu $(nproc)` |
| `io` | `fio` buffered 4 KiB random writes, 4 jobs × 2 GiB |
| `memory` | `memhog.py`, 4 workers, 1.2 × MemTotal in total |
| `mixed` | all three at once (thorough profile only) |

`memhog.py` fills its memory with copies of one random block and keeps
rewriting all of it. stress-ng's vm patterns compress so well that zram
absorbs the overflow for almost no RAM, and the session never feels a
thing. Random pages cost a full page in zram too. `summarize` leaves out
memory runs made with the old stress-ng hog.

The gate retires a ladder when, in arm B, at least 4 of 5 runs of its
scenario keep the session's `some` stall for that resource under 2% and
the matching probe loop's p99 under its limit: 2× the idle p99, or a
floor if that's higher (wakeup 1 ms, fault 1 ms, io read 10 ms). The
floors exist because idle p99s of a few µs would otherwise fail runs on
noise nobody could notice.

Runs are interleaved (round 1 of every scenario, then round 2, and so on).
After each run, the kernel log and systemd-oomd's journal are checked for
kills.

## Profiles

| | quick (default) | thorough (`--thorough`) |
|---|---|---|
| Scenarios | idle, cpu, io, memory | all five |
| Measurement per run | 20 s | 60 s |
| Ramp before measuring | 5 s (memory: 10 s) | 5 s (memory: 10 s) |
| Cooldown | 5 s (after memory: 15 s) | 20 s |
| Probe I/O read rate | every 25 ms | every 100 ms |
| Time per arm (5 runs) | about 12–15 min | about 40 min |

Any flag (`--duration-s`, `--cooldown-s`, `--scenarios` …) overrides the
profile. The quick profile reads faster so the I/O p99 still rests on
~800 samples. If a scenario's spread (the min–max in the summary) is too
wide to call, rerun just that scenario with `--thorough --scenarios …`.

## Arms

- **A, stock.** Nothing rgd-related installed.
- **B, manual baseline.** Root parts: the three `MemoryLow=15%` drop-ins
  (the `user@.service` one also delegates `io`) plus `rgd-iocost.service`.
  User parts: `session.slice` `CPUWeight=1000 IOWeight=1000
  MemoryLow=15%` and `background.slice` `CPUWeight=20 IOWeight=20`.
  `bench.py` applies the user parts as runtime properties for the length
  of the run and removes them afterwards.

- **C, rgd.** Arm B's root parts, with the installed `rgd.service`
  running and acting (not `--dry-run`). rgd applies the baseline itself,
  so `bench.py` applies nothing. Each run saves rgd's journal for its
  span as `<scenario>-<n>.rgd.log`, and `meta.json` records the rgd
  version.

`bench/bench.py check` shows which arm the machine is ready for. rgd
must be stopped for arms A and B (`systemctl --user stop rgd`), or it
would act during them.
`bench.py run` refuses to start in the wrong state.

## Guide: both arms on your own machine

About 45 minutes in all, most of it unattended.

### Once: tools

```sh
sudo apt install stress-ng fio
cargo build --release
```

### Before each arm

1. Reboot, log in, and wait about 2 minutes for startup activity to
   settle. Both arms then start from the same state (empty swap, cold
   page cache).
2. Plug in to AC. Turn off sleep, screen lock and display-off until the
   run ends (System Settings → Power Management).
3. Close everything heavy: browser, IDE, chat apps. Run the bench from
   Konsole. Pause the file indexer: `balooctl6 suspend`.
4. Don't use the machine while it runs.

### Arm B (the baseline)

```sh
sudo bench/arm-b-root.sh install   # if not installed yet
# reboot, then the "before each arm" steps
bench/bench.py check               # must say "arm B: ready"
```

**First time only: memory safety.** No VM, so step the memory hog up and
keep an escape hatch ready. This hog is much harsher than stress-ng: zram
can't shrink its pages, so past RAM it thrashes for real.

```sh
sudo sysctl kernel.sysrq=1         # until next reboot: allows Alt+SysRq+F
for f in 0.7 0.9 1.0 1.2; do
  bench/bench.py run --arm B --runs 1 --scenarios memory --mem-factor $f \
    --results /tmp/rgd-memcheck || break
done
```

`bench.py run` exits non-zero when a run isn't clean (a kill, or a hog
that died before the probe started), so the loop stops at the first
size that didn't survive. The largest that survived is the last step
that ended without a `NOT CLEAN` line. Also judge each step by eye: if
the desktop took more than a few seconds to recover after the run, count
that step as failed even if it was clean. The full arm then uses the
largest factor that passed (`--mem-factor`). Bring the output back if any
step failed.

If the machine stops responding for more than a minute (the dead-man
stops the hog after 50 s), press **Alt+SysRq+F** (on laptops often
Fn+Alt+PrtSc+F). That makes the kernel OOM-kill one process, which is
the hog: its workers set `oom_score_adj` to 1000, first in line.

Then the real run:

```sh
bench/bench.py run --arm B
```

### Arm A (stock)

```sh
sudo bench/arm-b-root.sh remove
# reboot, then the "before each arm" steps
bench/bench.py check               # must say "arm A: ready"
bench/bench.py run --arm A         # or --runs 3: the gate only uses arm B
```

### Arm C (rgd)

Needs arm B's root parts (the rgd package installs the same drop-ins)
and rgd installed as a user service.

```sh
# reboot, then the "before each arm" steps
bench/bench.py check               # must say "arm C: ready"
bench/bench.py run --arm C --scenarios idle,memory
```

For B against C, run arm B the same way just before, with
`systemctl --user stop rgd` first and
`systemctl --user start rgd` after, so both arms see the same machine.

### Results

```sh
bench/bench.py summarize bench/results/*-armA bench/results/*-armB
bench/bench.py summarize bench/results/<B dir> bench/results/<C dir>
```

Bring back the output plus any `WARNING` lines from the runs. Keep
`bench/results/` to runs you want counted: `summarize` takes every
directory you give it.

Afterwards: `balooctl6 resume`, and delete `~/.cache/rgd-bench` (8 GiB of
fio files) and `~/.cache/rgd-probe` (128 MiB) if you want the space back.
Leave arm B installed if you want to live with the baseline for a while.

## Checking rgd's detection

`--with-rgd` runs `target/release/rgd` read-only in `session.slice` for
the length of the arm. Its JSON log goes to `rgd.jsonl` in the run
directory. `detect` then compares when rgd turned each resource hot with
the probe's own 1 s PSI windows. A resource passes when rgd is hot within
1 s of the first probe window at or over rgd's threshold.

```sh
cargo build --release
bench/bench.py run --arm B --with-rgd --ramp-s 0 --memory-ramp-s 0 \
  --results bench/detect
bench/bench.py detect bench/detect/*
```

The report also shows the first culprit rgd named for each hot resource
during the run, and whether it's the scenario's hog.

`--ramp-s 0` starts the probe right after the hogs, so it sees the
crossing. With a ramp, rgd usually turns hot before the probe starts
(verdict `hot before probe`). The `cpu` scenario normally shows no rows:
the session doesn't stall under a CPU hog. A `missed` or `late` row is a
detection bug, and so is any hot line in an `idle` run that the probe
doesn't back up (`no crossing seen`).

Keep these runs out of `bench/results/`: rgd's presence and the missing
ramp make them a different measurement.

## Core dumps

`bench/coredump.py` is a separate scenario, and needs no root. It starts
a transient service in `app.slice` that fills `--gib` of memory with
incompressible data and aborts, then measures the time until
systemd-coredump is done and the `some` stall of `session.slice` and of
the whole system over that time.

```sh
bench/coredump.py --gib 4 --cap none --runs 5   # what coredump.conf allows
bench/coredump.py --gib 4 --cap 1G --runs 5     # as the rgd drop-in caps it
```

`--cap` sets `LimitCORE=` on the crashing service. systemd-coredump
stores no more than the process's core limit, the same way it applies the
limits in `coredump.conf`, so this compares caps without installing
anything. The uncapped arm is the stall being measured: expect the
desktop to stutter while it runs. Each run prints a JSON line. The cores
are stored like any other and age out on their own; to remove them
sooner, delete `/var/lib/systemd/coredump/core.python3*` as root.

The stall is worst when memory is short and part of the process is in
swap, which a run on an idle machine doesn't reproduce. For that, start
the dump while `bench/memhog.py` holds most of the RAM.

## Output

`bench/results/<UTC time>-arm<A|B|C>/` (gitignored) holds:

- `meta.json`: configuration and profile, arm state, git revision,
  kernel, CPUs, RAM
- `env.md`: `rgd-probe env` at the start
- `<scenario>-<n>.jsonl`: the probe's records
- `<scenario>-<n>.meta.json`: hog commands, exit codes, kills
- `<scenario>-<n>.<hog>.log`, `<scenario>-<n>.fio.json`: hog output
- `<scenario>-<n>.rgd.log` (arm C): rgd's journal for the run

Hogs are stopped with SIGTERM when the probe finishes, so their exit codes
are usually non-zero, and fio's JSON is preceded by
`fio: terminating on signal 15` lines.

`summarize` prints Markdown tables: median (min–max) per scenario of the
probe p99/p99.9 per loop, session `some` stall as % of the run per
resource, major faults and kills; the A → B medians; and the gate verdict
per ladder. With arm C, it also shows the B → C medians (or A → C
without B). It warns when the runs mix profiles.
