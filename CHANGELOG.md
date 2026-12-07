# Changelog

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
- With zram, rgd's deeper memory steps move the hog into compressed swap.
  For data that doesn't compress, that frees no RAM. zswap doesn't have
  this problem, because its memory is charged to the app.
- Focus detection needs KWin. Elsewhere rgd runs without it.
