// SPDX-License-Identifier: GPL-3.0-or-later
//! cgroup v2 tree access.

pub mod tree;

pub use tree::{
  CGROUP_ROOT, own_cgroup, parse_proc_cgroup, pid_cgroup, user_manager_root,
};
