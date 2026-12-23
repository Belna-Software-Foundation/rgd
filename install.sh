#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Build rgd and rgctl, install them, and start rgd as a systemd user
# service in the background. Run as your own user (not with sudo); it asks
# for sudo only to copy files into system directories.
#
#   ./install.sh                 install and start (rgd acts)
#   ./install.sh --dry-run       install and start, only logging what
#                                rgd would do
#   ./install.sh --with-dropins  also install the root drop-ins that give
#                                session.slice a memory floor and
#                                delegate I/O control (re-login), and cap
#                                the size of core dumps
#   ./install.sh --uninstall     stop rgd (which restores everything it
#                                changed) and remove it
#
# Options: --prefix DIR (default /usr/local).

set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
prefix="/usr/local"
dry_run=0
dropins=0
uninstall=0
unit_dir="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
conf_dir="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user.conf.d"
env_file="${XDG_CONFIG_HOME:-$HOME/.config}/rgd/rgd.env"

# Print a message to stderr and exit.
die() {
  echo "install.sh: $*" >&2

  exit 1
}

# Print a progress line.
step() {
  echo "==> $*"
}

# Print the usage block at the top of this file.
usage() {
  sed -n '4,19p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) dry_run=1 ;;
    --with-dropins) dropins=1 ;;
    --uninstall) uninstall=1 ;;
    --prefix)
      [[ $# -ge 2 ]] || die "--prefix needs a directory"

      prefix="$2"

      shift
      ;;
    -h | --help)
      usage

      exit 0
      ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac

  shift
done

[[ $EUID -ne 0 ]] || die "run as your own user, not root: rgd is a user service"

command -v systemctl >/dev/null || die "systemctl not found"

bin_dir="$prefix/bin"

if [[ $uninstall -eq 1 ]]; then
  step "stopping rgd (restores everything it changed)"
  systemctl --user disable --now rgd.service 2>/dev/null || true

  step "removing the unit and binaries"
  rm -f "$unit_dir/rgd.service" "$conf_dir/50-rgd.conf"
  systemctl --user daemon-reload
  sudo rm -f "$bin_dir/rgd" "$bin_dir/rgctl"

  echo "rgd removed. ~/.config/rgd and any root drop-ins were left in place."

  exit 0
fi

command -v cargo >/dev/null || die "cargo not found: install Rust (rustup)"

step "building rgd and rgctl (release)"
cargo build --release --manifest-path "$repo/Cargo.toml" -p rgd -p rgctl

step "installing binaries to $bin_dir"
sudo install -Dm755 "$repo/target/release/rgd" "$repo/target/release/rgctl" \
  -t "$bin_dir"

step "installing the user unit to $unit_dir"
mkdir -p "$unit_dir"
sed "s|/usr/bin/rgd|$bin_dir/rgd|" \
  "$repo/contrib/systemd/user/rgd.service" >"$unit_dir/rgd.service"

step "turning on per-app I/O accounting in $conf_dir"
install -Dm644 "$repo/contrib/systemd/user.conf.d/50-rgd.conf" -t "$conf_dir"
echo "    applies to apps started after you next log in"

if [[ $dropins -eq 1 ]]; then
  step "installing the root drop-ins to /etc/systemd"

  for d in user.slice.d user-.slice.d user@.service.d; do
    sudo install -Dm644 "$repo/contrib/systemd/system/$d/50-rgd.conf" \
      -t "/etc/systemd/system/$d"
  done

  sudo install -Dm644 "$repo/contrib/systemd/coredump.conf.d/50-rgd.conf" \
    -t /etc/systemd/coredump.conf.d
  sudo systemctl daemon-reload

  echo "    log out and back in for the user@.service drop-in to apply"
fi

mkdir -p "$(dirname "$env_file")"

if [[ $dry_run -eq 1 ]]; then
  step "dry-run: writing RGD_ARGS=--dry-run to $env_file"
  echo "RGD_ARGS=--dry-run" >"$env_file"
elif grep -qs -- "--dry-run" "$env_file"; then
  step "letting rgd act: clearing --dry-run from $env_file"
  echo "RGD_ARGS=" >"$env_file"
fi

step "starting rgd"
systemctl --user daemon-reload
systemctl --user enable rgd.service
systemctl --user restart rgd.service

sleep 2

if ! systemctl --user is-active --quiet rgd.service; then
  journalctl --user -u rgd.service -n 30 --no-pager >&2

  die "rgd did not stay up; the log is above"
fi

if grep -qs -- "--dry-run" "$env_file"; then
  mode="dry-run (nothing is changed; ./install.sh to let it act)"
else
  mode="acting (./install.sh --dry-run to only log)"
fi

cat <<EOF

rgd $("$bin_dir/rgd" --version | cut -d' ' -f2) is running: $mode

  journalctl --user -u rgd -f    watch it
  rgctl status                   what it changed / tracks
  rgctl panic                    restore everything, right now
  ./install.sh --uninstall       stop and remove it
EOF
