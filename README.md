# rgd — Responsiveness Guardian Daemon

A per-user daemon that keeps the Linux desktop responsive under load. It watches
whether the session (compositor, shell, audio, input) is stalling, works out which
app is using the contested resource, and throttles that app in graduated,
reversible steps. It runs unprivileged as a systemd user service.

---

License: GPL-3.0-or-later (see [COPYING](COPYING)).
