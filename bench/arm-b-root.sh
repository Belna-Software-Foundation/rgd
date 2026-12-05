#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Install or remove the root-owned parts of bench arm B (the static
# baseline): the three MemoryLow drop-ins (user@.service's also adds io
# delegation) and rgd-iocost.service. The user-manager half of arm B is
# applied by `bench.py run --arm B` itself.
#
# Usage: sudo bench/arm-b-root.sh install | remove | status
#
# The Delegate= change only takes effect when user@UID.service restarts,
# so log out and back in (or reboot) after install and after remove.

set -eu

# Repository root, from this script's location.
repo=$(cd "$(dirname "$0")/.." && pwd)

# Source and destination of the unit files.
src="$repo/contrib/systemd/system"
dst=/etc/systemd/system

# The drop-ins, relative to $src and $dst.
dropins="user.slice.d/50-rgd.conf user-.slice.d/50-rgd.conf \
user@.service.d/50-rgd.conf"

# Print where each part stands.
status() {
  for f in $dropins rgd-iocost.service; do
    if [ -e "$dst/$f" ]; then
      echo "installed: $dst/$f"
    else
      echo "absent:    $dst/$f"
    fi
  done

  echo "rgd-iocost.service: $(systemctl is-active rgd-iocost.service || true)"
}

# Copy the unit files, reload, and start io.cost.
install_parts() {
  for f in $dropins; do
    install -D -m 0644 "$src/$f" "$dst/$f"
  done

  install -m 0644 "$src/rgd-iocost.service" "$dst/rgd-iocost.service"
  systemctl daemon-reload
  systemctl enable rgd-iocost.service

  # Start separately and check the result: `enable --now` has been seen to
  # enable the unit without ever starting it.
  systemctl start rgd-iocost.service

  if ! grep -q ' enable=1' /sys/fs/cgroup/io.cost.qos; then
    echo "error: rgd-iocost.service ran but io.cost is not enabled" >&2
    exit 1
  fi

  echo "Installed. Log out and back in so user@.service picks up Delegate=io."
}

# Stop io.cost and remove every installed file. rmdir only removes a
# drop-in directory if nothing else lives in it.
remove_parts() {
  if [ -e "$dst/rgd-iocost.service" ]; then
    systemctl disable --now rgd-iocost.service
    rm -f "$dst/rgd-iocost.service"
  fi

  for f in $dropins; do
    rm -f "$dst/$f"
    rmdir --ignore-fail-on-non-empty "$dst/$(dirname "$f")" 2>/dev/null || true
  done

  systemctl daemon-reload
  echo "Removed. Log out and back in so user@.service drops Delegate=io."
}

case "${1:-}" in
  install)
    install_parts
    ;;
  remove)
    remove_parts
    ;;
  status)
    status
    ;;
  *)
    echo "usage: $0 install | remove | status" >&2
    exit 2
    ;;
esac
