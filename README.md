# Responsiveness Guardian Daemon (rgd)

A per-user daemon that keeps the Linux desktop responsive under load. It watches
whether the session (compositor, shell, audio, input) is stalling, works out
which app is using the contested resource, and throttles that app in graduated,
reversible steps. It runs unprivileged as a systemd user service.

## Using it

rgd runs as a user service and is **dry-run by default**: it logs what it
would do as `[DRY-RUN] would: …` and changes nothing.

```sh
cargo build --release -p rgd -p rgctl
systemctl --user start rgd            # after installing (see below)
journalctl --user -u rgd -f           # watch it
rgctl status                          # what it changed / tracks
```

To let it act, put `RGD_ARGS=--enforce` in `~/.config/rgd/rgd.env` and
restart it. `rgctl panic` restores everything it changed, with or without
the daemon, and stopping the service restores everything too.

Install with the package (`cargo deb -p rgd`, or `contrib/PKGBUILD`),
which also ships the root drop-ins that give `session.slice` a memory
floor. Configuration: `~/.config/rgd/config.toml`; every key and its
default is in `contrib/config.example.toml`. See `man rgd` and
`man rgctl`.

---

License: GPL-3.0-or-later (see [COPYING](COPYING)).
