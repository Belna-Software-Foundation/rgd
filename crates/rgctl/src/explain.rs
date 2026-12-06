// SPDX-License-Identifier: GPL-3.0-or-later
//! `rgctl explain`: everything rgd knows about one unit or cgroup.

use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use rgd_core::cgroup::CGROUP_ROOT;
use rgd_core::cgroup::control::process_count;
use rgd_core::cgroup::unit::{AppIdentity, Placement};
use rgd_core::cgroup::usage::{DeviceFilter, read_usage};
use rgd_core::cgroup::xattr::{self, Crumbs};
use rgd_core::config::Config;
use rgd_core::enforce::Ledger;
use rgd_core::policy::Domain;
use rgd_core::psi::Resource;

use crate::{manager, read_or_dash};

/// Find the cgroup for `query`: a path relative to the user manager, or
/// the first cgroup under it whose name matches.
fn find(manager: &Path, query: &str) -> Option<PathBuf> {
  let direct = manager.join(query);

  if direct.is_dir() {
    return Some(direct);
  }

  let mut stack = vec![manager.to_owned()];

  while let Some(dir) = stack.pop() {
    if dir.file_name().is_some_and(|n| n == query) {
      return Some(dir);
    }

    if let Ok(entries) = std::fs::read_dir(&dir) {
      for e in entries.flatten() {
        if e.file_type().is_ok_and(|t| t.is_dir()) {
          stack.push(e.path());
        }
      }
    }
  }

  None
}

/// `rgctl explain <unit>`.
pub fn explain(query: &str) -> Result<()> {
  let manager = manager()?;
  let Some(path) = find(&manager, query) else {
    bail!("no cgroup named {query} under {}", manager.display());
  };
  let root = Path::new(CGROUP_ROOT);
  let cfg = Config::load_default().unwrap_or_default();
  let own = manager.join("session.slice").join("rgd.service");
  let domain = Domain::new(root, &manager, &cfg.enforce.slices, &own);
  let placement = Placement::of(root, &path);
  let unit = placement.unit_name().unwrap_or_else(|| "–".into());
  let id = AppIdentity::of_unit(&unit);
  let reach = domain.reach(&path);

  println!("cgroup:      {}", domain.short(&path));
  println!(
    "unit:        {unit}{}",
    if placement.is_unit() {
      ""
    } else {
      " (this cgroup is a child of it, not a unit)"
    }
  );
  println!(
    "app:         {} ({:?})",
    id.app_id.as_deref().unwrap_or("–"),
    id.kind
  );
  println!("processes:   {}", process_count(&path));
  println!("reach:       {}", reach.describe());

  match xattr::preference(&path) {
    Some(p) => println!("preference:  {} (xattr)", p.as_str()),
    None => match cfg.preference_for(&unit, id.app_id.as_deref()) {
      Some(p) => println!("preference:  {} (config rule)", p.as_str()),
      None => println!("preference:  none"),
    },
  }

  println!(
    "allow_kill:  {}",
    if xattr::allow_kill(&path) {
      "yes"
    } else {
      "no"
    }
  );

  for r in Resource::ALL {
    if let Some(t) = domain.target(&path, r) {
      println!("target {:4} {} via {}", r.label(), t.name, t.via.as_str());
    }
  }

  let u = read_usage(&path, &mut DeviceFilter::default())?;

  println!(
    "memory:      current {} MiB, anon+shmem {} MiB, high {}",
    u.memory.unwrap_or(0) >> 20,
    u.anon_shmem.unwrap_or(0) >> 20,
    read_or_dash(&path, "memory.high")
  );
  println!(
    "swap:        current {} MiB, max {}",
    u.swap.unwrap_or(0) >> 20,
    read_or_dash(&path, "memory.swap.max")
  );
  println!(
    "cpu:         weight {}, idle {}, max {}",
    read_or_dash(&path, "cpu.weight"),
    read_or_dash(&path, "cpu.idle"),
    read_or_dash(&path, "cpu.max")
  );
  println!(
    "io:          weight {}, max {}",
    read_or_dash(&path, "io.weight").replace('\n', "; "),
    read_or_dash(&path, "io.max").replace('\n', "; ")
  );

  match Crumbs::read(&path)? {
    Some(c) => {
      println!(
        "rgd state:   levels cpu {} mem {} io {}{}",
        c.level[0],
        c.level[1],
        c.level[2],
        if c.frozen { ", frozen" } else { "" }
      );
      println!("  props:     {}", c.props.join(", "));
      println!("  cgroupfs:  {}", c.cgfs.join(", "));
      println!("  originals: {}", xattr::encode_orig(&c.orig));
    }
    None => println!("rgd state:   none"),
  }

  if let Some(e) = Ledger::default_location()?.get(&unit)? {
    let props: Vec<String> = e
      .props
      .iter()
      .map(|(k, v)| format!("{k}={}", v.to_text()))
      .collect();

    println!(
      "ledger:      since {}, originals {}",
      e.since,
      props.join(", ")
    );
  }

  Ok(())
}
