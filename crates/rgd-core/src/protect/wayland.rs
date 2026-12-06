// SPDX-License-Identifier: GPL-3.0-or-later
//! The Wayland socket's peer: whoever created the socket. On Plasma that's
//! `kwin_wayland_wrapper`, not `kwin_wayland`, so the unit it lives in is
//! what counts, not the PID.

use std::io;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};

use crate::cgroup::pid_cgroup;
use crate::cgroup::unit::Placement;

/// The Wayland socket: `$WAYLAND_DISPLAY` (`wayland-0` when the user
/// manager's environment lacks it), relative to `$XDG_RUNTIME_DIR` unless
/// absolute.
pub fn socket_path() -> Option<PathBuf> {
  let display = std::env::var_os("WAYLAND_DISPLAY")
    .map(PathBuf::from)
    .unwrap_or_else(|| PathBuf::from("wayland-0"));

  if display.is_absolute() {
    return Some(display);
  }

  let runtime = std::env::var_os("XDG_RUNTIME_DIR")?;

  Some(PathBuf::from(runtime).join(display))
}

/// The PID of the process at the other end of `socket` (`SO_PEERCRED`).
pub fn peer_pid(socket: &Path) -> io::Result<u32> {
  let s = UnixStream::connect(socket)?;
  let cred = getsockopt(&s, PeerCredentials).map_err(io::Error::from)?;

  Ok(cred.pid() as u32)
}

/// The compositor: the peer's cgroup and the unit it belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Compositor {
  /// The peer's PID when it was looked up.
  pub pid: u32,

  /// The peer's cgroup.
  pub cgroup: PathBuf,

  /// The unit's cgroup, if the peer is in one.
  pub unit: Option<PathBuf>,
}

/// Find the compositor through the Wayland socket.
pub fn find(root: &Path) -> io::Result<Compositor> {
  let socket = socket_path().ok_or_else(|| {
    io::Error::new(io::ErrorKind::NotFound, "XDG_RUNTIME_DIR is not set")
  })?;
  let pid = peer_pid(&socket)?;
  let cgroup = pid_cgroup(pid)?;
  let unit = Placement::of(root, &cgroup).unit;

  Ok(Compositor { pid, cgroup, unit })
}
