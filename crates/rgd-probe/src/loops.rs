// SPDX-License-Identifier: GPL-3.0-or-later
//! The three probe loops: wakeup, fault and io.
//!
//! Each runs on its own thread until `stop` is set and reports through a
//! [`Recorder`].

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::num::NonZeroUsize;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::Path;
use std::ptr::NonNull;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, Result, bail};
use nix::sys::mman::{MapFlags, ProtFlags, mmap, mmap_anonymous, munmap};

use crate::clock::{MS, Schedule, mono_ns, sleep_until};
use crate::out::Recorder;

/// O_DIRECT transfer size and alignment.
const BLOCK: usize = 4096;

/// xorshift64\*: cheap, deterministic, good enough for picking pages.
#[derive(Debug)]
pub struct Rng(
  /// Generator state; never zero.
  u64,
);

impl Rng {
  /// A generator seeded with `seed` (forced odd, so never zero).
  pub fn new(seed: u64) -> Self {
    Rng(seed | 1)
  }

  /// Next 64 random bits.
  pub fn next_u64(&mut self) -> u64 {
    let mut x = self.0;

    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    self.0 = x;

    x.wrapping_mul(0x2545_F491_4F6C_DD1D)
  }

  /// A value in `0..n`.
  pub fn below(&mut self, n: u64) -> u64 {
    self.next_u64() % n
  }

  /// Fill `buf` with random bytes.
  pub fn fill(&mut self, buf: &mut [u8]) {
    for chunk in buf.chunks_mut(8) {
      let b = self.next_u64().to_le_bytes();

      chunk.copy_from_slice(&b[..chunk.len()]);
    }
  }
}

/// The system page size (4096 if sysconf fails).
pub fn page_size() -> usize {
  // SAFETY: sysconf has no preconditions.
  let p = unsafe { nix::libc::sysconf(nix::libc::_SC_PAGESIZE) };

  if p > 0 { p as usize } else { 4096 }
}

/// Create `path` with `len` bytes of pseudorandom data and fsync it. Real
/// data, not a sparse file: reading a hole does no I/O.
pub fn create_data_file(path: &Path, len: usize, rng: &mut Rng) -> Result<()> {
  let mut f = File::create(path)
    .with_context(|| format!("creating {}", path.display()))?;
  let mut chunk = vec![0u8; 1 << 20];
  let mut left = len;

  while left > 0 {
    let n = left.min(chunk.len());

    rng.fill(&mut chunk[..n]);
    f.write_all(&chunk[..n])?;
    left -= n;
  }

  f.sync_all()?;

  Ok(())
}

/// `clock_nanosleep(TIMER_ABSTIME)` on a 1 ms absolute schedule
/// with 1 ns timer slack.
///
/// Latency is measured against the *scheduled* deadline. Every deadline
/// that passed during a late wakeup is recorded as `now − deadline`, so a
/// long stall counts for every tick it swallowed (no coordinated omission).
pub fn wakeup(stop: Arc<AtomicBool>, mut rec: Recorder) {
  if let Err(e) = nix::sys::prctl::set_timerslack(1) {
    eprintln!("rgd-probe: wakeup: PR_SET_TIMERSLACK failed: {e}");
  }

  let mut sched = Schedule::new(mono_ns(), MS);

  while !stop.load(Ordering::Relaxed) {
    sleep_until(sched.deadline());

    let now = mono_ns();

    while sched.deadline() <= now {
      rec.record(now - sched.deadline());
      sched.advance();
    }

    rec.tick(now);
  }

  rec.finish(mono_ns());
}

/// An mmap'd region, unmapped on drop.
struct Mapping {
  /// Start of the mapping.
  ptr: NonNull<c_void>,

  /// Length of the mapping, bytes.
  len: usize,
}

impl Mapping {
  /// A private, read-write anonymous mapping of `len` bytes.
  fn anon(len: usize) -> Result<Self> {
    let nz = NonZeroUsize::new(len).context("zero-length mapping")?;
    let prot = ProtFlags::PROT_READ | ProtFlags::PROT_WRITE;

    // SAFETY: a fresh anonymous mapping aliases nothing.
    let ptr = unsafe { mmap_anonymous(None, nz, prot, MapFlags::MAP_PRIVATE) }?;

    Ok(Mapping { ptr, len })
  }

  /// A shared, read-only mapping of the first `len` bytes of `f`.
  fn file(f: &File, len: usize) -> Result<Self> {
    let nz = NonZeroUsize::new(len).context("zero-length mapping")?;
    let (prot, flags) = (ProtFlags::PROT_READ, MapFlags::MAP_SHARED);

    // SAFETY: read-only shared mapping of a file only this probe writes,
    // and it isn't written while mapped.
    let ptr = unsafe { mmap(None, nz, prot, flags, f, 0) }?;

    Ok(Mapping { ptr, len })
  }

  /// Pointer to the byte at `off`. Panics if `off` is out of bounds.
  fn byte(&self, off: usize) -> *mut u8 {
    assert!(off < self.len);

    // SAFETY: `off` is in bounds of the mapping (asserted above).
    unsafe { self.ptr.as_ptr().cast::<u8>().add(off) }
  }
}

impl Drop for Mapping {
  /// Unmap the region.
  fn drop(&mut self) {
    // SAFETY: ptr/len came from a successful mmap and no references into
    // the mapping outlive `self`.
    let _ = unsafe { munmap(self.ptr, self.len) };
  }
}

/// The fault loop's working set.
pub struct FaultSetup {
  /// Anonymous half.
  anon: Mapping,

  /// File-mapped half.
  file: Mapping,

  /// Pages in the anonymous half (same as the file half).
  anon_pages: u64,

  /// Pages in both halves.
  total_pages: u64,

  /// Page size, bytes.
  page: usize,
}

impl std::fmt::Debug for FaultSetup {
  /// Prints the page counts only.
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("FaultSetup")
      .field("anon_pages", &self.anon_pages)
      .field("total_pages", &self.total_pages)
      .finish_non_exhaustive()
  }
}

// SAFETY: the mappings are owned by FaultSetup and only touched, through
// raw volatile accesses, by the single thread that owns it after the move.
unsafe impl Send for FaultSetup {}

/// Build the fault loop's working set: half anonymous, half file-mapped,
/// every page touched once so it starts resident. Runs on the caller's
/// thread so a setup error aborts the run before anything is measured.
pub fn fault_setup(
  dir: &Path,
  working_set: usize,
  rng: &mut Rng,
) -> Result<FaultSetup> {
  let page = page_size();
  let half = (working_set / 2 / page).max(1) * page;
  let anon = Mapping::anon(half)?;

  for off in (0..half).step_by(page) {
    // SAFETY: in bounds; the mapping is private to this process.
    unsafe { anon.byte(off).write_volatile(1) };
  }

  let path = dir.join("fault.dat");

  create_data_file(&path, half, rng)?;

  let f = File::open(&path)?;
  let file = Mapping::file(&f, half)?;

  for off in (0..half).step_by(page) {
    // SAFETY: in bounds of a PROT_READ mapping; read only.
    unsafe { file.byte(off).read_volatile() };
  }

  let pages = (half / page) as u64;

  Ok(FaultSetup {
    anon,
    file,
    anon_pages: pages,
    total_pages: pages * 2,
    page,
  })
}

/// Every 10 ms, touch 16 random pages of the working set and
/// record the slowest touch. Anonymous pages are written so they stay
/// dirty; file pages are read. Sees reclaim, refault and swap-in stalls.
pub fn fault(
  stop: Arc<AtomicBool>,
  mut rec: Recorder,
  ws: FaultSetup,
  mut rng: Rng,
) {
  let mut sched = Schedule::new(mono_ns(), 10 * MS);

  while !stop.load(Ordering::Relaxed) {
    sleep_until(sched.deadline());

    let mut slowest = 0;

    for _ in 0..16 {
      let p = rng.below(ws.total_pages);
      let t0 = mono_ns();

      if p < ws.anon_pages {
        let b = ws.anon.byte(p as usize * ws.page);

        // SAFETY: in bounds of a private read-write mapping.
        unsafe { b.write_volatile(b.read_volatile().wrapping_add(1)) };
      } else {
        let b = ws.file.byte((p - ws.anon_pages) as usize * ws.page);

        // SAFETY: in bounds of a read-only mapping; read only.
        unsafe { b.read_volatile() };
      }

      slowest = slowest.max(mono_ns() - t0);
    }

    let now = mono_ns();

    rec.record(slowest);
    rec.missed(sched.skip_missed(now));
    rec.tick(now);
  }

  rec.finish(mono_ns());
}

/// The io loop's file, open with O_DIRECT.
#[derive(Debug)]
pub struct IoSetup {
  /// The data file.
  file: File,

  /// Its length in [`BLOCK`]s.
  blocks: u64,

  /// Time between reads, ms.
  interval_ms: u64,
}

/// Create the io loop's file and reopen it with O_DIRECT, to read every
/// `interval_ms`. Fails early if the filesystem doesn't support O_DIRECT
/// reads.
pub fn io_setup(
  dir: &Path,
  len: usize,
  interval_ms: u64,
  rng: &mut Rng,
) -> Result<IoSetup> {
  let len = (len / BLOCK).max(1) * BLOCK;
  let path = dir.join("io.dat");

  create_data_file(&path, len, rng)?;

  let file = OpenOptions::new()
    .read(true)
    .write(true)
    .custom_flags(nix::libc::O_DIRECT)
    .open(&path)
    .with_context(|| format!("opening {} with O_DIRECT", path.display()))?;
  let mut buf = AlignedBlock::new();

  file
    .read_exact_at(buf.as_mut(), 0)
    .with_context(|| format!("O_DIRECT read from {}", path.display()))?;

  Ok(IoSetup {
    file,
    blocks: (len / BLOCK) as u64,
    interval_ms,
  })
}

/// A [`BLOCK`]-sized buffer aligned for O_DIRECT, carved out of a larger
/// `Vec` so no unsafe allocation is needed.
struct AlignedBlock {
  /// Backing storage, two blocks long.
  buf: Vec<u8>,

  /// Offset of the first aligned byte in `buf`.
  off: usize,
}

impl AlignedBlock {
  /// A zeroed, aligned block.
  fn new() -> Self {
    let buf = vec![0u8; 2 * BLOCK];
    let off = buf.as_ptr().align_offset(BLOCK);

    AlignedBlock { buf, off }
  }

  /// The aligned block.
  fn as_mut(&mut self) -> &mut [u8] {
    &mut self.buf[self.off..self.off + BLOCK]
  }
}

/// A random 4 KiB O_DIRECT read every `interval_ms` (default
/// 100 ms); about once a second, a 4 KiB O_DIRECT write plus `fdatasync`.
/// Each records the operation's own time.
pub fn io(
  stop: Arc<AtomicBool>,
  mut read_rec: Recorder,
  mut write_rec: Recorder,
  s: IoSetup,
  mut rng: Rng,
) -> Result<()> {
  let mut buf = AlignedBlock::new();
  let mut sched = Schedule::new(mono_ns(), s.interval_ms * MS);
  let writes_every = (1000 / s.interval_ms).max(1);
  let mut i: u64 = 0;

  while !stop.load(Ordering::Relaxed) {
    sleep_until(sched.deadline());

    let off = rng.below(s.blocks) * BLOCK as u64;
    let t0 = mono_ns();

    s.file.read_exact_at(buf.as_mut(), off)?;
    read_rec.record(mono_ns() - t0);

    if i.is_multiple_of(writes_every) {
      rng.fill(buf.as_mut());

      let off = rng.below(s.blocks) * BLOCK as u64;
      let t0 = mono_ns();

      s.file.write_all_at(buf.as_mut(), off)?;
      s.file.sync_data()?;

      let now = mono_ns();

      write_rec.record(now - t0);
      write_rec.tick(now);
    }

    i += 1;

    let now = mono_ns();
    let missed = sched.skip_missed(now);

    read_rec.missed(missed);
    read_rec.tick(now);
  }

  let now = mono_ns();

  read_rec.finish(now);
  write_rec.finish(now);

  Ok(())
}

/// Check the data directory. Errors if it isn't a directory; returns a
/// warning if it's on tmpfs, where the measurements would mean little.
pub fn check_dir(dir: &Path) -> Result<Vec<String>> {
  let mut warnings = Vec::new();

  if !dir.is_dir() {
    bail!("{} is not a directory", dir.display());
  }

  let st = nix::sys::statfs::statfs(dir)
    .with_context(|| format!("statfs {}", dir.display()))?;

  if st.filesystem_type() == nix::sys::statfs::TMPFS_MAGIC {
    warnings.push(format!(
      "{} is on tmpfs: the file-mapped half of the fault set becomes \
       shmem and the io loop never touches a disk",
      dir.display()
    ));
  }

  Ok(warnings)
}

/// Loop helper tests.
#[cfg(test)]
mod tests {
  use super::*;

  /// Same seed, same sequence; values spread evenly over 16 buckets.
  #[test]
  fn rng_is_deterministic_and_spread() {
    let mut a = Rng::new(42);
    let mut b = Rng::new(42);
    let xs: Vec<u64> = (0..1000).map(|_| a.below(16)).collect();
    let ys: Vec<u64> = (0..1000).map(|_| b.below(16)).collect();

    assert_eq!(xs, ys);

    for bucket in 0..16 {
      let c = xs.iter().filter(|&&x| x == bucket).count();

      assert!((30..=100).contains(&c), "bucket {bucket}: {c}");
    }
  }

  /// The block is exactly one block long and block-aligned.
  #[test]
  fn aligned_block() {
    let mut b = AlignedBlock::new();
    let s = b.as_mut();

    assert_eq!(s.len(), BLOCK);
    assert_eq!(s.as_ptr() as usize % BLOCK, 0);
  }
}
