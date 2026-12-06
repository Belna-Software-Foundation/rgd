# SPDX-License-Identifier: GPL-3.0-or-later
# Source from ~/.zshrc. An interactive shell that shares its cgroup with
# other processes (an IDE terminal, a tmux pane) moves into its own scope,
# so what you run from it is its own leaf for rgd and not the IDE's.
if [[ -o interactive ]] && (( $+commands[rgctl] )); then
  rgctl scope-shell --quiet --pid "$$"
fi
