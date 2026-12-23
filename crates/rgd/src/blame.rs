// SPDX-License-Identifier: GPL-3.0-or-later
//! Culprit attribution on the usage tick: walk the whole tree, read every
//! leaf's usage, rank and qualify consumers for each hot resource, and log
//! who qualifies and whether rgd could act on them.
//!
//! A culprit out of reach is logged as such, and nobody else is blamed in
//! its place; only the ones in reach go on to the policy engine.
//!
//! I/O is only counted per cgroup where the io controller is on, and
//! systemd only switches it on in a slice while a unit there asks for it.
//! A leaf without `io.stat` is covered by the nearest ancestor that has
//! one. When that is a service or scope, it is an ordinary consumer. When
//! it is a slice, rgd knows how much I/O comes from under it but not from
//! whom: it is reported, and never acted on.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use rgd_core::cgroup::Usage;
use rgd_core::cgroup::control::process_count;
use rgd_core::cgroup::unit::AppIdentity;
use rgd_core::cgroup::usage::{mem_total, swap_used};
use rgd_core::cgroup::{
  CGROUP_ROOT, DeviceFilter, Placement, accounting_ancestor, leaves,
  read_usage, user_manager_root,
};
use rgd_core::config::Config;
use rgd_core::policy::{
  Attributor, Consumer, Criteria, Domain, Qualified, Reach, qualify,
};
use rgd_core::psi::Resource;
use tracing::{debug, info};

/// One second, ns.
const SEC: u64 = 1_000_000_000;

/// How a culprit qualified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Basis {
  /// Its share of the system-wide CPU or I/O delta.
  Share,

  /// Its memory growth over the window.
  Growth,

  /// The memory fallback: the largest resident `anon + shmem`.
  Resident,
}

impl Basis {
  /// Keyword for JSON logs.
  fn as_str(self) -> &'static str {
    match self {
      Basis::Share => "share",
      Basis::Growth => "growth",
      Basis::Resident => "resident",
    }
  }
}

/// `bytes` with a binary unit: `410MiB`, `6.2GiB`.
fn fmt_bytes(bytes: f64) -> String {
  let mib = bytes / (1u64 << 20) as f64;

  if mib.abs() >= 1024.0 {
    format!("{:.1}GiB", mib / 1024.0)
  } else {
    format!("{mib:.0}MiB")
  }
}

/// Human description of a consumer's amount for resource `r`.
fn describe(r: Resource, c: &Consumer, basis: Basis, window_s: u64) -> String {
  let pct = c.share.map(|s| format!("{:.0}%", s * 100.0));

  match (r, basis) {
    (Resource::Memory, Basis::Resident) => format!(
      "holds {} ({} of system anon+shmem+swap)",
      fmt_bytes(c.amount),
      pct.unwrap_or_else(|| "?".into())
    ),
    (Resource::Memory, _) => {
      format!("+{}/{window_s}s", fmt_bytes(c.amount))
    }
    (Resource::Cpu, _) => format!(
      "{} of system CPU ({:.1} CPUs)",
      pct.unwrap_or_else(|| "?".into()),
      c.amount / (window_s as f64 * 1e6)
    ),
    (Resource::Io, _) => format!(
      "{} of system I/O ({}/s)",
      pct.unwrap_or_else(|| "?".into()),
      fmt_bytes(c.amount / window_s as f64)
    ),
  }
}

/// Attribution state.
#[derive(Debug)]
pub struct Blame {
  /// What rgd may act on.
  domain: Domain,

  /// Usage histories.
  attributor: Attributor,

  /// Which block devices count for I/O.
  devices: DeviceFilter,

  /// Qualification criteria.
  criteria: Criteria,

  /// The culprit window, s.
  window_s: u64,

  /// Memory fallback delay, ns.
  fallback_after_ns: u64,

  /// Current culprits per resource, in [`Resource::ALL`] order.
  culprits: [HashSet<PathBuf>; 3],

  /// While memory is hot: since when nobody has qualified by growth.
  no_growth_since: Option<u64>,

  /// Leaves that would qualify but are paging back in, per resource.
  refaulting: [HashSet<PathBuf>; 3],

  /// Slices whose I/O is counted as a whole, because the cgroups under
  /// them have no `io.stat`: consumers rgd can name but not act on.
  opaque: HashSet<PathBuf>,

  /// Display names from `.desktop` files, by app id.
  names: HashMap<String, Option<String>>,
}

/// The `Name=` of the `.desktop` file for `app_id` in the XDG data dirs.
fn desktop_name(app_id: &str) -> Option<String> {
  let home = std::env::var_os("XDG_DATA_HOME")
    .map(PathBuf::from)
    .or_else(|| {
      std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share"))
    });
  let dirs = std::env::var("XDG_DATA_DIRS")
    .unwrap_or_else(|_| "/usr/local/share:/usr/share".into());
  let mut all: Vec<PathBuf> = home.into_iter().collect();

  all.extend(dirs.split(':').map(PathBuf::from));
  all.push(PathBuf::from("/var/lib/flatpak/exports/share"));
  all.push(PathBuf::from("/var/lib/snapd/desktop"));

  for d in all {
    let file = d.join("applications").join(format!("{app_id}.desktop"));
    let Ok(text) = std::fs::read_to_string(&file) else {
      continue;
    };
    let name = text
      .lines()
      .skip_while(|l| l.trim() != "[Desktop Entry]")
      .find_map(|l| l.strip_prefix("Name="))
      .map(str::to_owned);

    if name.is_some() {
      return name;
    }
  }

  None
}

impl Blame {
  /// Set up attribution for rgd running in `own`.
  pub fn new(cfg: &Config, own: &Path) -> Result<Self> {
    let root = Path::new(CGROUP_ROOT);
    let manager =
      user_manager_root(own).context("rgd is not inside a user manager")?;
    let ram = mem_total().context("reading MemTotal")?;
    let c = &cfg.culprit;
    let min_growth = c.memory_min_growth(ram);

    info!(
      "culprits: top {} with ≥ {:.0}% of the system-wide CPU or I/O, or \
       memory growth ≥ {} per {} s; enforcement slices: {}",
      c.top_k,
      c.min_share * 100.0,
      fmt_bytes(min_growth as f64),
      c.window_s,
      cfg.enforce.slices.join(", "),
    );

    Ok(Blame {
      domain: Domain::new(root, &manager, &cfg.enforce.slices, own),
      attributor: Attributor::new(c.window_s * SEC),
      devices: DeviceFilter::default(),
      criteria: Criteria {
        top_k: c.top_k,
        min_share: c.min_share,
        min_growth: min_growth as f64,
        min_io: ((c.io_min_mib_s << 20) * c.window_s) as f64,
      },
      window_s: c.window_s,
      fallback_after_ns: c.memory_fallback_after_s * SEC,
      culprits: Default::default(),
      no_growth_since: None,
      refaulting: Default::default(),
      opaque: HashSet::new(),
      names: HashMap::new(),
    })
  }

  /// Walk the tree and record every leaf's usage at `now`.
  pub fn sample(&mut self, now: u64) {
    let root = self.domain.root().to_owned();
    let system = match read_usage(&root, &mut self.devices) {
      Ok(u) => Usage {
        swap: swap_used(),
        ..u
      },
      Err(e) => {
        debug!("reading root usage: {e}");

        return;
      }
    };
    let devices = &mut self.devices;
    let mut samples: Vec<(PathBuf, Usage)> = leaves(&root)
      .into_iter()
      .filter_map(|p| read_usage(&p, devices).ok().map(|u| (p, u)))
      .collect();
    let mut known = HashMap::new();
    let covering: HashSet<PathBuf> = samples
      .iter()
      .filter(|(_, u)| u.io_bytes.is_none())
      .filter_map(|(p, _)| accounting_ancestor(p, &root, "io.stat", &mut known))
      .collect();

    self.opaque.clear();

    for dir in covering {
      let Ok(u) = read_usage(&dir, devices) else {
        continue;
      };
      let unit = Placement::of(&root, &dir);
      let slice = !unit.is_unit()
        || unit.unit_name().is_none_or(|n| n.ends_with(".slice"));

      if slice {
        self.opaque.insert(dir.clone());
      }

      samples.push((
        dir,
        Usage {
          io_bytes: u.io_bytes,
          majfault: u.majfault,
          ..Usage::default()
        },
      ));
    }

    self.attributor.update(now, system, samples);
  }

  /// `r` turned calm: drop its culprits without logging each.
  pub fn calm(&mut self, r: Resource) {
    self.culprits[r.index()].clear();
    self.refaulting[r.index()].clear();

    if r == Resource::Memory {
      self.no_growth_since = None;
    }
  }

  /// The culprits for hot resource `r` right now, with how they
  /// qualified.
  ///
  /// Memory: `sticky` holds the targets already on the memory ladder. One
  /// of them among the largest resident consumers, holding at least the
  /// minimum share, stays a culprit without growing: a hog held at its
  /// limit stops growing, and must not drop off the ladder for it.
  fn qualified(
    &mut self,
    now: u64,
    r: Resource,
    sticky: &HashSet<PathBuf>,
  ) -> Vec<(Qualified, Basis)> {
    let ranked = self.attributor.rank(r);

    if ranked.is_empty() {
      return Vec::new();
    }

    let q = qualify(r, &ranked, &self.criteria);

    self.note_refaulting(now, r, &ranked);

    if r != Resource::Memory {
      return q.into_iter().map(|q| (q, Basis::Share)).collect();
    }

    let mut out: Vec<(Qualified, Basis)> =
      q.into_iter().map(|q| (q, Basis::Growth)).collect();

    if !out.is_empty() {
      self.no_growth_since = None;
    }

    for (i, c) in self
      .attributor
      .top_resident(self.criteria.top_k)
      .into_iter()
      .enumerate()
    {
      let held = self
        .domain
        .target(&c.path, Resource::Memory)
        .is_some_and(|t| sticky.contains(&t.path));
      let big = c.share.is_some_and(|s| s >= self.criteria.min_share);
      let listed = out.iter().any(|(q, _)| q.consumer.path == c.path);

      if held && big && !listed {
        out.push((
          Qualified {
            rank: i + 1,
            consumer: c,
          },
          Basis::Resident,
        ));
      }
    }

    if !out.is_empty() {
      return out;
    }

    let since = *self.no_growth_since.get_or_insert(now);
    let fallback = self.attributor.largest_resident();

    match fallback {
      Some(c)
        if now - since >= self.fallback_after_ns
          && c.share.is_some_and(|s| s >= self.criteria.min_share) =>
      {
        vec![(
          Qualified {
            rank: 1,
            consumer: c,
          },
          Basis::Resident,
        )]
      }
      _ => Vec::new(),
    }
  }

  /// Log, once each, the leaves among the top consumers of `r` that would
  /// qualify but are mostly paging back in.
  fn note_refaulting(&mut self, now: u64, r: Resource, ranked: &[Consumer]) {
    if r == Resource::Cpu {
      return;
    }

    let c = self.criteria;
    let now_set: Vec<Consumer> = ranked
      .iter()
      .take(c.top_k)
      .filter(|x| x.refaulting())
      .filter(|x| match r {
        Resource::Memory => x.amount >= c.min_growth,
        _ => x.share.is_some_and(|s| s >= c.min_share) && x.amount >= c.min_io,
      })
      .cloned()
      .collect();
    let paths: HashSet<PathBuf> =
      now_set.iter().map(|x| x.path.clone()).collect();

    for x in &now_set {
      if self.refaulting[r.index()].contains(&x.path) {
        continue;
      }

      let cgroup = self.domain.short(&x.path);
      let app = self.app_label(&x.path);

      info!(
        event = "refaulting",
        resource = r.as_str(),
        cgroup,
        amount = x.amount,
        refault = x.refault,
        mono_ns = now,
        "[{}] {cgroup} {app} is paging back in (~{} of {} per {} s): a \
         victim, not a culprit",
        r.label(),
        fmt_bytes(x.refault),
        fmt_bytes(x.amount),
        self.window_s,
      );
    }

    self.refaulting[r.index()] = paths;
  }

  /// The domain.
  pub fn domain(&self) -> &Domain {
    &self.domain
  }

  /// `(app, N procs)` for a cgroup, for log lines.
  pub fn app_label(&mut self, path: &Path) -> String {
    let procs = process_count(path);
    let unit = Placement::of(self.domain.root(), path).unit_name();
    let id = unit.as_deref().map(AppIdentity::of_unit);
    let app = id.as_ref().and_then(|i| {
      let short = i.short_name();
      let display = i.app_id.as_ref().and_then(|a| {
        self
          .names
          .entry(a.clone())
          .or_insert_with(|| desktop_name(a))
          .clone()
      });

      display.or(short)
    });

    match app {
      Some(a) => format!("({a}, {procs} procs)"),
      None => format!("({procs} procs)"),
    }
  }

  /// Work out the culprits for hot resource `r` (with the session stalling
  /// `session_ms` per second) and log the changes. Returns the culprits in
  /// reach. `sticky`: targets already on the memory ladder.
  pub fn report(
    &mut self,
    now: u64,
    r: Resource,
    session_ms: u64,
    sticky: &HashSet<PathBuf>,
  ) -> Vec<PathBuf> {
    let found = self.qualified(now, r, sticky);
    let paths: HashSet<PathBuf> =
      found.iter().map(|(q, _)| q.consumer.path.clone()).collect();

    for (q, basis) in &found {
      if !self.culprits[r.index()].contains(&q.consumer.path) {
        self.log_culprit(now, r, q, *basis, session_ms);
      }
    }

    let reach: Vec<PathBuf> = found
      .iter()
      .map(|(q, _)| q.consumer.path.clone())
      .filter(|p| !self.opaque.contains(p))
      .filter(|p| self.domain.reach(p) == Reach::Enforceable)
      .collect();

    for gone in self.culprits[r.index()].difference(&paths) {
      let cgroup = self.domain.short(gone);

      info!(
        event = "culprit_cleared",
        resource = r.as_str(),
        cgroup,
        mono_ns = now,
        "[{}] no longer a culprit: {cgroup}",
        r.label(),
      );
    }

    self.culprits[r.index()] = paths;

    reach
  }

  /// Log a new culprit for `r`.
  fn log_culprit(
    &mut self,
    now: u64,
    r: Resource,
    q: &Qualified,
    basis: Basis,
    session_ms: u64,
  ) {
    let c = &q.consumer;
    let cgroup = self.domain.short(&c.path);
    let app = self.app_label(&c.path);
    let head = format!("[{} hot: session stall={session_ms}ms/s]", r.label());
    let reach = self.domain.reach(&c.path);
    let what = describe(r, c, basis, self.window_s);
    let rank = q.rank;

    if self.opaque.contains(&c.path) {
      let whose = if reach == Reach::Enforceable {
        "it is one of rgd's enforcement slices, but without per-unit I/O \
         accounting rgd cannot tell which app (install the rgd user.conf.d \
         drop-in and log in again)"
          .to_owned()
      } else {
        format!("out of reach ({})", reach.describe())
      };

      info!(
        event = "culprit",
        resource = r.as_str(),
        rank,
        cgroup,
        reach = "unaccounted",
        share = c.share,
        amount = c.amount,
        basis = basis.as_str(),
        mono_ns = now,
        "{head} culprit #{rank} is somewhere under {cgroup}: {what}; \
         {whose}; nobody escalated in its place",
      );

      return;
    }

    if reach != Reach::Enforceable {
      info!(
        event = "culprit",
        resource = r.as_str(),
        rank,
        cgroup,
        reach = reach.as_str(),
        share = c.share,
        amount = c.amount,
        basis = basis.as_str(),
        mono_ns = now,
        "{head} culprit #{rank} {cgroup} {app} is out of reach ({}): \
         {what}; nobody escalated in its place",
        reach.describe(),
      );

      return;
    }

    let target = self.domain.target(&c.path, r);
    let (name, via) = target
      .as_ref()
      .map(|t| (t.name.as_str(), t.via.as_str()))
      .unwrap_or(("?", "none"));

    info!(
      event = "culprit",
      resource = r.as_str(),
      rank,
      cgroup,
      reach = reach.as_str(),
      target = name,
      via,
      share = c.share,
      amount = c.amount,
      basis = basis.as_str(),
      mono_ns = now,
      "{head} culprit #{rank} {cgroup} {app} {what} → target {name} \
       ({via})",
    );
  }

  /// Log the top three consumers of every resource (`--top`).
  pub fn log_top(&self, now: u64) {
    for r in Resource::ALL {
      let ranked = self.attributor.rank(r);
      let list: Vec<String> = ranked
        .iter()
        .take(3)
        .enumerate()
        .map(|(i, c)| {
          let reach = self.domain.reach(&c.path);
          let opaque = self.opaque.contains(&c.path);
          let target = match self.domain.target(&c.path, r) {
            Some(t) if reach == Reach::Enforceable && !opaque => {
              format!(" → {} ({})", t.name, t.via.as_str())
            }
            _ => String::new(),
          };

          format!(
            "{}) {} [{}] {}{target}",
            i + 1,
            self.domain.short(&c.path),
            if opaque {
              "unaccounted"
            } else {
              reach.as_str()
            },
            describe(r, c, Basis::Share, self.window_s),
          )
        })
        .collect();

      if list.is_empty() {
        continue;
      }

      info!(
        event = "top",
        resource = r.as_str(),
        mono_ns = now,
        "top {}: {}",
        r.label(),
        list.join("; "),
      );
    }
  }
}

/// Formatting tests.
#[cfg(test)]
mod tests {
  use super::*;

  /// Bytes switch to GiB from 1024 MiB.
  #[test]
  fn bytes() {
    assert_eq!(fmt_bytes(410.0 * (1u64 << 20) as f64), "410MiB");
    assert_eq!(fmt_bytes(6.2 * (1u64 << 30) as f64), "6.2GiB");
  }

  /// CPU shows its share and how many CPUs' worth that is.
  #[test]
  fn cpu_description() {
    let c = Consumer {
      path: PathBuf::from("/x"),
      amount: 24e6,
      share: Some(0.87),
      refault: 0.0,
    };

    assert_eq!(
      describe(Resource::Cpu, &c, Basis::Share, 2),
      "87% of system CPU (12.0 CPUs)"
    );
  }
}
