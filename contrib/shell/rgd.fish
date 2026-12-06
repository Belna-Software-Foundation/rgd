# SPDX-License-Identifier: GPL-3.0-or-later
# Source from ~/.config/fish/config.fish (or drop in conf.d). An
# interactive shell that shares its cgroup with other processes (an IDE
# terminal, a tmux pane) moves into its own scope, so what you run from it
# is its own leaf for rgd and not the IDE's.
if status is-interactive; and command -q rgctl
  rgctl scope-shell --quiet --pid $fish_pid
end
