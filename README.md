# Responsiveness Guardian Daemon (rgd)

A per-user daemon that keeps the Linux desktop responsive under load. It watches
whether the session (compositor, shell, audio, input) is stalling, works out
which app is using the contested resource, and throttles that app in graduated,
reversible steps. It runs unprivileged as a systemd user service.

## Using it

rgd runs as a user service and acts by default. With `--dry-run` it only
logs what it would do, as `[DRY-RUN] would: …`.

```sh
./install.sh                  # build, install to /usr/local, start
journalctl --user -u rgd -f   # watch it
rgctl status                  # what it changed / tracks
```

To watch it without letting it act, run `./install.sh --dry-run` (or put
`RGD_ARGS=--dry-run` in `~/.config/rgd/rgd.env` and restart it).
`./install.sh --uninstall` stops and removes it; `./install.sh --help`
lists the options. `rgctl panic`
restores everything it changed, with or without the daemon, and stopping the
service restores everything too.

Install with the package (`cargo deb -p rgd`, or `contrib/PKGBUILD`),
which also ships the root drop-ins that give `session.slice` a memory
floor. Configuration: `~/.config/rgd/config.toml`; every key and its
default is in `contrib/config.example.toml`. See `man rgd` and
`man rgctl`.

---

License: GPL-3.0-or-later (see [COPYING](COPYING)).
