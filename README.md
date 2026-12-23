# Responsiveness Guardian Daemon (rgd)

A per-user daemon that keeps the Linux desktop responsive under load. It watches
whether the session (compositor, shell, audio, input) is stalling, works out
which app is using the contested resource, and throttles that app in graduated,
reversible steps. It runs unprivileged as a systemd user service.

## Install

```sh
./install.sh                  # build, install to /usr/local, start
journalctl --user -u rgd -f   # watch it
rgctl status                  # what it changed and tracks
```

Options (`./install.sh --help` lists them all):

- `--with-dropins` also installs the root drop-ins that let
  `session.slice` keep its memory floor and let rgd limit apps' I/O, and
  one that caps core dumps at 1G so dumping a large crashed app can't
  stall the desktop. Recommended: without the core dump cap, a crashing
  multi-GB app can still lock the desktop up for minutes.
- `--dry-run` starts rgd so it only logs what it would do. You can switch
  to this later by putting `RGD_ARGS=--dry-run` in
  `~/.config/rgd/rgd.env` and restarting the service.
- `--uninstall` stops and removes rgd.

Log out and back in afterwards. Some of what rgd needs only applies to a
fresh session, and rgd's log says at startup what is still missing
(`journalctl --user -u rgd -b | grep -E 'rgd .* starting|WARN'`).

To install as a package instead, build it with `cargo deb -p rgd` or
`contrib/PKGBUILD`. Packages always include the drop-ins. Use one or the
other: run `./install.sh --uninstall` before switching to the package, or
the script's unit in `~/.config/systemd/user` keeps running the old
binary.

## Configure

Settings go in `~/.config/rgd/config.toml`. Every key and its default is
in `contrib/config.example.toml`. See `man rgd` and `man rgctl`.

## Undo

Stopping the service restores everything rgd changed. `rgctl panic` does
the same, even when the daemon isn't running.

---

License: GPL-3.0-or-later (see [COPYING](COPYING)).
