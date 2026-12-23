# Changelog

## 1.0.0-rc3 (2026-12-19)

Four days of rc2 kept the desktop responsive, and showed that rgd left
memory unused: it stopped a growing app where it caught it, often with
several GiB still free, and never let a held app back above 80% of RAM.

### Changed

- **A growing app gets a memory budget, not a stop.** `MemoryHigh` is
  set to the app's size plus half of the memory still free above the
  reserve (`memory.grant_share`), and topped up with half of what is
  left each time the budget is used up. An app can now fill RAM up to
  the reserve (10% by default). The budgets handed out never add up to
  more than what is free, so the kernel holds that line between rgd's
  samples, however fast the app grows. The focused app gets all of it.
- **A held app is no longer released as a test.** That let a fast
  grower take 1–2 GiB before rgd caught it again, and stopped it for
  11, 20, then 40 s on the way down.
- **Nobody is squeezed while memory is only draining.** The 80% and
  60% steps need memory to be really short: under the reserve, or the
  session stalling.

### Fixed

- **An app caught while starting is no longer pinned at its startup
  size.** A new VS Code window was held at 301 MiB for ten minutes. No
  limit is now set below 5% of RAM (`memory.min_limit`).

### Not yet measured

The memory bench has not been run against this version. `grant_share =
0` gives the rc2 behaviour of stopping an app where it is.

## 1.0.0-rc2 (2026-12-15)

A week of daily use on the main test machine showed memory being caught
every time, and the desktop still locking up for a minute or two at a
stretch. Every one of those lock-ups was a core dump: a browser tab hit
its own memory limit and crashed, and systemd-coredump wrote several GB
to disk. The core dump cap had been added to the repository after the
rc1 package was built, so it was never installed.

### Fixed

- **The package version now changes when its contents do**, and rgd logs
  its version at startup, so an old install can be told from a new one.
- **I/O attribution.** rgd could not see which app does the I/O: systemd
  only turns per-unit I/O accounting on in a slice while a unit there
  asks for it, so by default no app has an `io.stat`. A new drop-in sets
  `DefaultIOAccounting=yes` for the user manager. Where accounting is
  still missing, rgd reports the I/O against the slice it comes from
  (for example "somewhere under system.slice") and acts on nobody.
- **The focused app is no longer throttled for its own stall.** An app
  doing heavy I/O waits on its own I/O; rgd used to lower its I/O weight
  for that.
- **A share of next to nothing no longer qualifies** for I/O: a culprit
  has to do at least 1 MiB/s (`culprit.io_min_mib_s`).
- **A focused app can no longer grow until RAM runs out.** Its swap was
  not capped at all, so held at its RAM limit it kept growing into zram.
  It may now use what the system could spare when rgd stepped in (free
  memory above the 10% reserve), and is then stopped like any other app.
- **A released app really is released.** When rgd lifted a CPU weight,
  CPU quota or I/O limit from an app that had none before, systemd could
  leave the kernel's value in place, and the app stayed at idle priority
  or capped until it exited. rgd now writes the default back itself.
- **io.cost without latency targets counts as "weights don't work".**
  That is what `rgd-iocost.service` sets up on a fast SSD, and the bench
  measured it as worse than no io.cost. The unit is now marked
  experimental. If you enabled it, `sudo systemctl disable --now
  rgd-iocost.service` is the tested configuration.

### Added

- Startup warnings for each missing piece: core dumps not capped, no
  per-unit I/O accounting, io.cost without latency targets.
- `bench/coredump.py`: crashes a large process and measures how long the
  dump takes and how much the session stalls, with and without a cap.
  On the main test machine a 2 GiB process took 34 s to dump uncapped
  and 0.8 s capped (one run each).

### Upgrading

Install the package (or run `./install.sh --with-dropins`), then log out
and back in. Check `journalctl --user -u rgd -b` for `WARN` lines.

## 1.0.0-rc1 (2026-12-07)

The first release candidate. rgd is a per-user daemon that keeps the
Linux desktop responsive under load. It watches whether the session
(compositor, shell, audio, input) is stalling, finds the app using the
contested resource, and throttles that app in graduated, reversible
steps. It runs unprivileged as a systemd user service.

### What it does

- **Memory.** rgd acts before RAM runs out, not after. When free memory
  drops below 10% of RAM, or is falling fast enough to run out within
  5 seconds, the app filling it is held at its current size within about
  a second. Its RAM and its swap are both capped, so with zram it can't
  keep growing in uncharged memory. If the session still stalls, rgd
  tightens further, never below what the app can actually give back. Apps
  that are only paging their own memory back in are left alone. rgd
  never kills for memory, and it stays clear of systemd-oomd.
- **I/O.** The app saturating the disk gets a bandwidth cap relative to
  its own measured throughput, never below 1 MiB/s.
- **CPU.** Background apps get lower weights. Hard CPU quotas are off by
  default: on the main test machine the baseline alone kept the session
  responsive under a full CPU hog (see `ladder.cpu.enforce_quota`).
- **Baseline.** At startup rgd raises `session.slice`'s CPU and I/O
  weights and gives it a memory floor (15% of RAM), recording the
  original values first.
- **Focus-aware (KDE Plasma).** With KWin, the focused window's app is
  never hard-limited, frozen or killed.
- **Everything is reversible.** Changes are runtime-only and recorded
  before they're made. Stopping the service restores them, and so does
  `rgctl panic`, even without the daemon.

### Install

`./install.sh --with-dropins` builds rgd, installs it to `/usr/local` and
starts it. Packages: `cargo deb -p rgd` (Debian, Ubuntu) or
`contrib/PKGBUILD` (Arch). Add `--dry-run` to only log what rgd would do.

### Requirements

- Linux 6.1+ with PSI, and cgroup v2;
- systemd 252+, with a systemd-managed session: the compositor and shell
  run as user units in `session.slice`, as on Plasma 6.
  In any other layout rgd runs observe-only and says why.

### Known limitations

- Tested on one machine: Kubuntu, Plasma 6 on Wayland.
- The memory handling has been tuned on live max-memory runs, but not yet
  through the full five-run benchmark. That's what this release candidate
  is for.
- The CPU and I/O limits have integration tests but haven't been
  benchmarked with rgd acting.
- rgd cannot act on system services. A root service that fills memory or
  the disk is reported, not handled; the core dump cap exists because of
  the one that mattered in practice.
- With zram, rgd's deeper memory steps move the hog into compressed swap.
  For data that doesn't compress, that frees no RAM. zswap doesn't have
  this problem, because its memory is charged to the app.
- Focus detection needs KWin. Elsewhere rgd runs without it.
