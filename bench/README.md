# rgd bench harness

A/B measurement of how well the session stays responsive under load, with
no rgd code in either arm. The output feeds the gate: any ladder whose
resource the static baseline already handles is retired.

## Scenarios

Every run measures with `rgd-probe` inside `session.slice`. The hogs start
first, in their own app scopes (`app-rgdbench-<hog>-….scope` in
`app.slice`). Each hog has a dead-man: its own `--timeout`/`--runtime`,
plus `RuntimeMaxSec=` on the scope. The harness stops each hog as soon as
the probe finishes.

| Scenario | Hog |
|---|---|
| `idle` | none (the reference for the gate's "2× idle p99") |
| `cpu` | `stress-ng --cpu $(nproc)` |
| `io` | `fio` buffered 4 KiB random writes, 4 jobs × 2 GiB |
| `memory` | `stress-ng --vm 4 --vm-keep`, 1.2 × MemTotal in total |
| `mixed` | all three at once (thorough profile only) |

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

`bench/bench.py check` shows which arm the machine is ready for.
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
keep an escape hatch ready:

```sh
sudo sysctl kernel.sysrq=1         # until next reboot: allows Alt+SysRq+F
for f in 0.8 1.0 1.2; do
  bench/bench.py run --arm B --runs 1 --scenarios memory --mem-factor $f \
    --results /tmp/rgd-memcheck || break
done
```

After each step, look for `kills 0` in the progress line, and check that
the desktop recovers within a few seconds of the run ending. If the
machine stops responding for more than a minute (the dead-man stops the
hog after 50 s), press **Alt+SysRq+F** (on laptops often
Fn+Alt+PrtSc+F). That makes the kernel OOM-kill the biggest process,
which is the hog: stress-ng marks its workers as first in line. If a step
fails or kills anything, stop and bring the output back.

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

### Results

```sh
bench/bench.py summarize bench/results/*-armA bench/results/*-armB
```

Bring back the output plus any `WARNING` lines from the runs. Keep
`bench/results/` to runs you want counted: `summarize` takes every
directory you give it.

Afterwards: `balooctl6 resume`, and delete `~/.cache/rgd-bench` (8 GiB of
fio files) and `~/.cache/rgd-probe` (128 MiB) if you want the space back.
Leave arm B installed if you want to live with the baseline for a while.

## Output

`bench/results/<UTC time>-arm<A|B>/` (gitignored) holds:

- `meta.json`: configuration and profile, arm state, git revision,
  kernel, CPUs, RAM
- `env.md`: `rgd-probe env` at the start
- `<scenario>-<n>.jsonl`: the probe's records
- `<scenario>-<n>.meta.json`: hog commands, exit codes, kills
- `<scenario>-<n>.<hog>.log`, `<scenario>-<n>.fio.json`: hog output

Hogs are stopped with SIGTERM when the probe finishes, so their exit codes
are usually non-zero, and fio's JSON is preceded by
`fio: terminating on signal 15` lines.

`summarize` prints Markdown tables: median (min–max) per scenario of the
probe p99/p99.9 per loop, session `some` stall as % of the run per
resource, major faults and kills; the A → B medians; and the gate verdict
per ladder. It warns when the runs mix profiles.
