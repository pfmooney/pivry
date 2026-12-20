// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Locked, dump-excluded pages from which every [`SecretBuffer`](crate::SecretBuffer)
//! is allocated.
//!
//! A lenient arena ([`Arena::new`]) uses chunks whose protection fails, warns
//! once, and reports it through [`Arena::protection`]; a strict arena
//! ([`Arena::strict`]) refuses them. This protects the allocation, not copies
//! made by the caller, registers, swap before locking, or a compromised process.

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
compile_error!("guarded buffers support only Linux and macOS");

use crate::{SizeError, wipe};
use std::{
    io,
    ptr::NonNull,
    sync::{Arc, Mutex, MutexGuard},
};

/// Bytes mapped per chunk unless a larger run is needed.
const CHUNK: usize = 64 * 1024;
/// Small size classes, each carved from whole pages.
const CLASSES: [usize; 4] = [64, 256, 1024, 4096];

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn minherit(addr: *mut libc::c_void, len: libc::size_t, inherit: libc::c_int) -> libc::c_int;
}
#[cfg(target_os = "macos")]
const VM_INHERIT_NONE: libc::c_int = 2;

/// The result of a protection operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectionStatus {
    Enabled,
    /// The OS does not provide this protection through this crate.
    Unsupported,
    /// The operation failed, with the OS error number when available.
    Failed(Option<i32>),
}

impl ProtectionStatus {
    fn of(result: libc::c_int) -> Self {
        if result == 0 {
            Self::Enabled
        } else {
            Self::Failed(io::Error::last_os_error().raw_os_error())
        }
    }

    /// The weaker of two statuses; the first failure is kept.
    fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::Failed(_), _) | (Self::Unsupported, Self::Enabled) => self,
            _ => other,
        }
    }
}

/// Protection applied to the arena's pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Protection {
    pub locked: ProtectionStatus,
    pub excluded_from_core_dump: ProtectionStatus,
    /// Wiped (Linux `MADV_WIPEONFORK`) or absent (`MADV_DONTFORK`) in children.
    pub excluded_from_fork: ProtectionStatus,
}

/// A strict arena could not apply all supported page protections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtectionError(pub Protection);
impl std::fmt::Display for ProtectionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "secure memory protection failed: {:?}", self.0)
    }
}
impl std::error::Error for ProtectionError {}

/// A new mapping would exceed the arena's configured byte budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetError {
    pub requested: usize,
    pub limit: usize,
}
impl std::fmt::Display for BudgetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "arena mapping of {} bytes exceeds {}-byte budget",
            self.requested, self.limit
        )
    }
}
impl std::error::Error for BudgetError {}

impl Protection {
    /// Whether any protection the platform supports failed.
    pub fn is_degraded(&self) -> bool {
        [
            self.locked,
            self.excluded_from_core_dump,
            self.excluded_from_fork,
        ]
        .iter()
        .any(|status| matches!(status, ProtectionStatus::Failed(_)))
    }

    fn and(self, other: Self) -> Self {
        Self {
            locked: self.locked.and(other.locked),
            excluded_from_core_dump: self
                .excluded_from_core_dump
                .and(other.excluded_from_core_dump),
            excluded_from_fork: self.excluded_from_fork.and(other.excluded_from_fork),
        }
    }
}

/// Secure memory owned by the application: a cheap, thread-safe handle to
/// locked and dump-excluded chunks. Small requests share size-class slots;
/// larger ones take best-fit page runs. Freed memory is wiped. A chunk with no
/// live allocation is unmapped unless it is among `max(1, ⌊log2 peak⌋)` spare
/// free chunks; the rest are wiped and unmapped when the last handle
/// (including every buffer) drops.
#[derive(Clone)]
pub struct Arena(Arc<Inner>);

struct Inner {
    page: usize,
    state: Mutex<State>,
}

struct State {
    strict: bool,
    budget: Option<usize>,
    mapped: usize,
    /// Sorted by base address.
    chunks: Vec<Chunk>,
    /// Most chunks ever mapped at once.
    peak: usize,
    /// Free page runs, sorted by address and coalesced within each chunk.
    runs: Vec<Run>,
    /// Free slot addresses per size class.
    slots: [Vec<usize>; CLASSES.len()],
    /// Size-class pages with live slots, sorted by address. Each page owns the
    /// free addresses for its class in `slots` until it is returned to `runs`.
    class_pages: Vec<ClassPage>,
    protection: Protection,
    /// Bytes verified zero and then unmapped.
    #[cfg(test)]
    unmapped: Arc<std::sync::atomic::AtomicUsize>,
}

struct Chunk {
    base: usize,
    len: usize,
    locked: bool,
    /// Live regions; a class page with no live slot counts as free.
    live: usize,
}

struct ClassPage {
    start: usize,
    class: usize,
    /// Checked-out slots in this page. The other slots are in `slots[class]`.
    /// Pages are returned to `runs` as soon as this reaches zero.
    live: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Run {
    /// Base of the owning chunk.
    chunk: usize,
    start: usize,
    len: usize,
}

impl Run {
    fn joins(&self, next: &Self) -> bool {
        self.chunk == next.chunk && self.start + self.len == next.start
    }
}

/// An allocated, zeroed region of arena memory, returned by value to
/// [`Arena::free`].
pub(crate) struct Region {
    pub(crate) ptr: NonNull<u8>,
    pub(crate) len: usize,
    class: Option<usize>,
}

#[cfg(test)]
thread_local! {
    /// Reports every protection of chunks mapped on this thread as failed.
    static FAIL_PROTECTION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

impl Arena {
    /// A lenient arena: maps the first chunk, failing only if mapping fails.
    /// Protection failures are logged once and reported by [`Self::protection`].
    pub fn new() -> io::Result<Self> {
        Self::build(false, None)
    }

    /// A strict arena: any chunk that cannot be fully protected is unmapped
    /// and its allocation, including this first one, fails.
    pub fn strict() -> io::Result<Self> {
        Self::build(true, None)
    }

    /// A lenient arena with a maximum number of simultaneously mapped bytes.
    /// The budget must fit the initial chunk; freed chunks are unmapped when
    /// needed to make room for another allocation.
    pub fn with_budget(bytes: usize) -> io::Result<Self> {
        Self::build(false, Some(bytes))
    }

    /// A strict arena with the same mapped-byte budget.
    pub fn strict_with_budget(bytes: usize) -> io::Result<Self> {
        Self::build(true, Some(bytes))
    }

    fn build(strict: bool, budget: Option<usize>) -> io::Result<Self> {
        // SAFETY: sysconf takes a valid constant and has no memory arguments.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if page <= 0 {
            return Err(io::Error::last_os_error());
        }
        let page = page as usize;
        let mut state = State::new(strict, budget);
        state.map(CHUNK.max(page))?;
        Ok(Self(Arc::new(Inner {
            page,
            state: Mutex::new(state),
        })))
    }

    /// Combined protection of every chunk mapped so far.
    pub fn protection(&self) -> Protection {
        self.state().protection
    }

    fn state(&self) -> MutexGuard<'_, State> {
        // Lists are updated before any call that can panic (`debug_assert!`
        // on unmapping), so a poisoned lock still guards consistent state.
        self.0.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn alloc(&self, size: usize) -> io::Result<Region> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidInput, SizeError);
        if size == 0 {
            return Err(invalid());
        }
        let page = self.0.page;
        let mut state = self.state();
        let (addr, len, class) = match CLASSES.iter().position(|&class| size <= class) {
            Some(class) => {
                let len = CLASSES[class];
                let addr = if state.slots[class].is_empty() {
                    let start = state.take_run(page, page)?;
                    // Hand out the first slot now, so a tracked class page
                    // always has at least one live slot.
                    state.slots[class].extend((1..page / len).rev().map(|i| start + i * len));
                    let at = state.class_pages.partition_point(|p| p.start < start);
                    state.class_pages.insert(
                        at,
                        ClassPage {
                            start,
                            class,
                            live: 1,
                        },
                    );
                    start
                } else {
                    let addr = state.slots[class].pop().expect("nonempty free slots");
                    let at = state.class_page_index(addr, class, page);
                    state.class_pages[at].live += 1;
                    addr
                };
                (addr, len, Some(class))
            }
            None => {
                let len = size
                    .checked_next_multiple_of(page)
                    .filter(|len| *len <= isize::MAX as usize)
                    .ok_or_else(invalid)?;
                (state.take_run(len, page)?, len, None)
            }
        };
        let index = state.chunk_index(addr);
        state.chunks[index].live += 1;
        Ok(Region {
            ptr: NonNull::new(addr as *mut u8).expect("chunks are never at address zero"),
            len,
            class,
        })
    }

    /// Wipes and returns a region allocated by this arena.
    pub(crate) fn free(&self, region: Region) {
        let Region { ptr, len, class } = region;
        // SAFETY: `region` was the sole owner of this live, initialized arena
        // memory and is consumed here.
        wipe(unsafe { std::slice::from_raw_parts_mut(ptr.as_ptr(), len) });
        let addr = ptr.as_ptr() as usize;
        let mut state = self.state();
        let index = state.chunk_index(addr);
        match class {
            Some(class) => {
                let at = state.class_page_index(addr, class, self.0.page);
                let class_page = &mut state.class_pages[at];
                class_page.live -= 1;
                if class_page.live == 0 {
                    let start = state.class_pages.remove(at).start;
                    // These addresses would otherwise point into a page that
                    // can be reused by another class or unmapped entirely.
                    state.slots[class].retain(|slot| *slot < start || *slot >= start + self.0.page);
                    let chunk = state.chunks[index].base;
                    state.give_run(Run {
                        chunk,
                        start,
                        len: self.0.page,
                    });
                } else {
                    state.slots[class].push(addr);
                }
            }
            None => {
                let chunk = state.chunks[index].base;
                state.give_run(Run {
                    chunk,
                    start: addr,
                    len,
                })
            }
        }
        state.chunks[index].live -= 1;
        if state.chunks[index].live == 0 {
            state.retire(index);
        }
    }

    #[cfg(test)]
    pub(crate) fn chunk_count(&self) -> usize {
        self.state().chunks.len()
    }

    /// Copies arena memory, live or freed, for inspection by tests.
    #[cfg(test)]
    pub(crate) fn peek(&self, addr: usize, len: usize) -> Vec<u8> {
        let state = self.state();
        assert!(
            state
                .chunks
                .iter()
                .any(|c| addr >= c.base && addr + len <= c.base + c.len)
        );
        // SAFETY: the range lies within a chunk that stays mapped while this
        // handle is alive; arena memory is always initialized.
        unsafe { std::slice::from_raw_parts(addr as *const u8, len) }.to_vec()
    }
}

impl std::fmt::Debug for Arena {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Arena")
            .field("protection", &self.protection())
            .finish_non_exhaustive()
    }
}

impl State {
    fn new(strict: bool, budget: Option<usize>) -> Self {
        Self {
            strict,
            budget,
            mapped: 0,
            chunks: Vec::new(),
            peak: 0,
            runs: Vec::new(),
            slots: Default::default(),
            class_pages: Vec::new(),
            protection: Protection {
                locked: ProtectionStatus::Enabled,
                excluded_from_core_dump: ProtectionStatus::Enabled,
                excluded_from_fork: ProtectionStatus::Enabled,
            },
            #[cfg(test)]
            unmapped: Default::default(),
        }
    }

    /// Maps a chunk of `len` bytes as one free run, subject to the policy.
    fn map(&mut self, len: usize) -> io::Result<()> {
        if let Some(limit) = self.budget {
            if len > limit {
                return Err(io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    BudgetError {
                        requested: len,
                        limit,
                    },
                ));
            }
            while self.mapped.checked_add(len).is_none_or(|n| n > limit) {
                let Some(index) = self.chunks.iter().position(|c| c.live == 0) else {
                    return Err(io::Error::new(
                        io::ErrorKind::OutOfMemory,
                        BudgetError {
                            requested: len,
                            limit,
                        },
                    ));
                };
                self.retire_chunk(index);
            }
        }
        let (chunk, protection) = map_chunk(len)?;
        if protection.is_degraded() {
            if self.strict {
                self.unmap(chunk);
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    ProtectionError(protection),
                ));
            }
            if !self.protection.is_degraded() {
                tracing::warn!(?protection, "secure memory protection degraded");
            }
        }
        self.protection = self.protection.and(protection);
        let base = chunk.base;
        let at = self.chunks.partition_point(|c| c.base < base);
        self.chunks.insert(at, chunk);
        self.mapped += len;
        self.peak = self.peak.max(self.chunks.len());
        self.give_run(Run {
            chunk: base,
            start: base,
            len,
        });
        Ok(())
    }

    fn chunk_index(&self, addr: usize) -> usize {
        self.chunks.partition_point(|c| c.base <= addr) - 1
    }

    /// Find the page that owns a class slot. Pages are sorted by start address,
    /// and each slot must fall within exactly one tracked page of its class.
    fn class_page_index(&self, addr: usize, class: usize, page_len: usize) -> usize {
        let index = self
            .class_pages
            .partition_point(|p| p.start <= addr)
            .checked_sub(1)
            .expect("class slot has a tracked page");
        let page = &self.class_pages[index];
        assert!(
            addr - page.start < page_len,
            "class slot lies within its page"
        );
        assert_eq!(page.class, class, "class slot belongs to its size class");
        index
    }

    /// Best-fit page run of `len` bytes, mapping a new chunk when none fits.
    fn take_run(&mut self, len: usize, page: usize) -> io::Result<usize> {
        let index = match self.best_fit(len) {
            Some(index) => index,
            None => {
                self.map(len.max(CHUNK).next_multiple_of(page))?;
                self.best_fit(len).expect("a new chunk fits the run")
            }
        };
        let run = &mut self.runs[index];
        let start = run.start;
        run.start += len;
        run.len -= len;
        if run.len == 0 {
            self.runs.remove(index);
        }
        Ok(start)
    }

    fn best_fit(&self, len: usize) -> Option<usize> {
        self.runs
            .iter()
            .enumerate()
            .filter(|(_, run)| run.len >= len)
            .min_by_key(|(_, run)| run.len)
            .map(|(index, _)| index)
    }

    fn give_run(&mut self, mut run: Run) {
        let index = self.runs.partition_point(|r| r.start < run.start);
        if let Some(next) = self.runs.get(index)
            && run.joins(next)
        {
            run.len += next.len;
            self.runs.remove(index);
        }
        if let Some(prev) = index.checked_sub(1).map(|i| &mut self.runs[i])
            && prev.joins(&run)
        {
            prev.len += run.len;
            return;
        }
        self.runs.insert(index, run);
    }

    /// Unmaps the newly free chunk at `index` unless it is a spare to keep.
    fn retire(&mut self, index: usize) {
        let spares = (self.peak.ilog2() as usize).max(1);
        if self.chunks.iter().filter(|c| c.live == 0).count() <= spares {
            return;
        }
        self.retire_chunk(index);
    }

    fn retire_chunk(&mut self, index: usize) {
        let chunk = self.chunks.remove(index);
        let range = chunk.base..chunk.base + chunk.len;
        self.runs.retain(|run| run.chunk != chunk.base);
        for slots in &mut self.slots {
            slots.retain(|slot| !range.contains(slot));
        }
        self.class_pages.retain(|page| !range.contains(&page.start));
        self.mapped -= chunk.len;
        self.unmap(chunk);
    }

    /// Wipes, unlocks and unmaps a chunk with no live region.
    fn unmap(&self, chunk: Chunk) {
        // SAFETY: the chunk is a live, initialized mapping owned by this arena
        // and no region in it is live, so nothing else references it.
        let bytes = unsafe { std::slice::from_raw_parts_mut(chunk.base as *mut u8, chunk.len) };
        wipe(bytes);
        #[cfg(test)]
        let wiped = bytes.iter().all(|&b| b == 0);
        // SAFETY: as above; `bytes` is not used past this point.
        let (unlocked, unmapped) = unsafe {
            (
                if chunk.locked {
                    libc::munlock(chunk.base as *const _, chunk.len)
                } else {
                    0
                },
                libc::munmap(chunk.base as *mut _, chunk.len),
            )
        };
        debug_assert_eq!(unlocked, 0, "munlock: {}", io::Error::last_os_error());
        debug_assert_eq!(unmapped, 0, "munmap: {}", io::Error::last_os_error());
        #[cfg(test)]
        if wiped && unmapped == 0 {
            self.unmapped
                .fetch_add(chunk.len, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

impl Drop for State {
    fn drop(&mut self) {
        for chunk in std::mem::take(&mut self.chunks) {
            self.unmap(chunk);
        }
    }
}

fn map_chunk(len: usize) -> io::Result<(Chunk, Protection)> {
    // SAFETY: requests a fresh anonymous read-write mapping; no existing
    // memory is affected.
    let base = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANON,
            -1,
            0,
        )
    };
    if base == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: base and len describe the mapping just created.
    let locked = ProtectionStatus::of(unsafe { libc::mlock(base, len) });
    #[cfg(target_os = "linux")]
    // SAFETY: base and len describe the mapping just created.
    let (excluded_from_core_dump, excluded_from_fork) = unsafe {
        (
            ProtectionStatus::of(libc::madvise(base, len, libc::MADV_DONTDUMP)),
            // MADV_WIPEONFORK needs Linux 4.14; older kernels drop the
            // mapping from children instead.
            ProtectionStatus::of(match libc::madvise(base, len, libc::MADV_WIPEONFORK) {
                0 => 0,
                _ => libc::madvise(base, len, libc::MADV_DONTFORK),
            }),
        )
    };
    // macOS has no per-region dump exclusion. Exclude this mapping from forked
    // children through minherit(2); the SDK defines VM_INHERIT_NONE as 2.
    #[cfg(target_os = "macos")]
    let (excluded_from_core_dump, excluded_from_fork) = (
        ProtectionStatus::Unsupported,
        // SAFETY: base and len describe the mapping just created.
        ProtectionStatus::of(unsafe { minherit(base, len, VM_INHERIT_NONE) }),
    );
    let chunk = Chunk {
        base: base as usize,
        len,
        locked: locked == ProtectionStatus::Enabled,
        live: 0,
    };
    let protection = Protection {
        locked,
        excluded_from_core_dump,
        excluded_from_fork,
    };
    #[cfg(test)]
    let protection = if FAIL_PROTECTION.get() {
        Protection {
            locked: ProtectionStatus::Failed(None),
            ..protection
        }
    } else {
        protection
    };
    Ok((chunk, protection))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SecretBuffer;
    use std::sync::atomic::Ordering;

    /// Every run and slot lies in one live chunk; same-chunk runs never touch.
    /// For each class page, free plus live slots account for the whole page.
    fn assert_lists_consistent(arena: &Arena) {
        let state = arena.state();
        let owner = |addr: usize, len: usize| {
            state
                .chunks
                .iter()
                .find(|c| addr >= c.base && addr + len <= c.base + c.len)
                .map(|c| c.base)
        };
        for run in &state.runs {
            assert_eq!(owner(run.start, run.len), Some(run.chunk));
        }
        assert!(state.runs.windows(2).all(|pair| !pair[0].joins(&pair[1])));
        for (class, slots) in state.slots.iter().enumerate() {
            assert!(slots.iter().all(|&s| owner(s, CLASSES[class]).is_some()));
        }
        assert!(
            state
                .class_pages
                .windows(2)
                .all(|pair| pair[0].start < pair[1].start)
        );
        for page in &state.class_pages {
            assert!(page.live > 0);
            let free = state.slots[page.class]
                .iter()
                .filter(|&&slot| slot >= page.start && slot - page.start < arena.0.page)
                .count();
            assert_eq!(page.live + free, arena.0.page / CLASSES[page.class]);
        }
    }

    #[test]
    fn free_wipes_slots_and_runs() {
        let arena = Arena::new().unwrap();
        let mut bytes = [0xa5u8; 77];
        wipe(&mut bytes[3..]);
        assert_eq!(bytes[..3], [0xa5; 3]);
        assert!(bytes[3..].iter().all(|&b| b == 0));
        for size in [100, 9000] {
            let region = arena.alloc(size).unwrap();
            // SAFETY: the region is live, writable and exclusively ours.
            unsafe { std::ptr::write_bytes(region.ptr.as_ptr(), 0xa5, region.len) };
            let (addr, len) = (region.ptr.as_ptr() as usize, region.len);
            arena.free(region);
            assert!(arena.peek(addr, len).iter().all(|&b| b == 0));
        }
    }

    #[test]
    fn free_wipes_region() {
        let arena = Arena::new().unwrap();
        for size in [32, 20_000] {
            let mut secret = SecretBuffer::copy_from(&arena, &vec![0xa5; size]).unwrap();
            secret.spare_mut().fill(0x5a);
            let addr = secret.expose().as_ptr() as usize;
            let len = secret.region_len();
            drop(secret);
            assert!(arena.peek(addr, len).iter().all(|&b| b == 0));
        }
    }

    #[test]
    fn runs_merge_only_within_a_chunk() {
        let mut state = State::new(false, None);
        state.give_run(Run {
            chunk: 0x10000,
            start: 0x1f000,
            len: 0x1000,
        });
        state.give_run(Run {
            chunk: 0x20000,
            start: 0x20000,
            len: 0x1000,
        });
        state.give_run(Run {
            chunk: 0x10000,
            start: 0x1e000,
            len: 0x1000,
        });
        assert_eq!(
            state.runs,
            [
                Run {
                    chunk: 0x10000,
                    start: 0x1e000,
                    len: 0x2000
                },
                Run {
                    chunk: 0x20000,
                    start: 0x20000,
                    len: 0x1000
                },
            ]
        );

        let arena = Arena::new().unwrap();
        let held: Vec<_> = (0..4).map(|_| arena.alloc(CHUNK).unwrap()).collect();
        assert_eq!(arena.chunk_count(), 4);
        let mut held = held.into_iter();
        held.by_ref().take(2).for_each(|r| arena.free(r));
        assert_eq!(arena.chunk_count(), 4, "peak 4 keeps 2 spares");
        let wide = arena.alloc(2 * CHUNK).unwrap();
        assert_eq!(arena.chunk_count(), 5, "free chunks never form one run");
        assert_lists_consistent(&arena);
        arena.free(wide);
        held.for_each(|r| arena.free(r));
        assert_lists_consistent(&arena);
    }

    #[test]
    fn class_pages_free_with_their_chunk() {
        let arena = Arena::new().unwrap();
        let small = arena.alloc(10).unwrap();
        let ptr = small.ptr;
        arena.free(small);
        let reused = arena.alloc(1).unwrap();
        assert_eq!(reused.ptr, ptr);
        arena.free(reused);
        assert!(arena.alloc(0).is_err());
        assert!(arena.alloc(usize::MAX).is_err());
        let whole = arena.alloc(CHUNK).unwrap();
        let small = arena.alloc(10).unwrap();
        assert_eq!(arena.chunk_count(), 2);
        arena.free(whole);
        arena.free(small);
        assert_eq!(arena.chunk_count(), 1);
        assert!(arena.state().slots.iter().all(Vec::is_empty));
        assert_lists_consistent(&arena);
        arena.free(arena.alloc(10).unwrap());
        assert_eq!(arena.chunk_count(), 1);

        let arena = Arena::new().unwrap();
        let unmapped = arena.state().unmapped.clone();
        let big: Vec<_> = (0..8).map(|_| arena.alloc(2 * CHUNK).unwrap()).collect();
        assert_eq!(arena.chunk_count(), 9);
        big.into_iter().for_each(|region| arena.free(region));
        assert_eq!(arena.chunk_count(), 3, "spare chunks remain bounded");
        assert_eq!(unmapped.load(Ordering::Relaxed), 6 * 2 * CHUNK);
        assert_lists_consistent(&arena);
    }

    #[test]
    fn strict_arena_refuses_unprotected_chunks() {
        FAIL_PROTECTION.set(true);
        let error = Arena::strict().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(
            error
                .get_ref()
                .unwrap()
                .downcast_ref::<ProtectionError>()
                .is_some()
        );
        let lenient = Arena::new().unwrap();
        assert!(lenient.protection().is_degraded());
        lenient.free(lenient.alloc(2 * CHUNK).unwrap());
        FAIL_PROTECTION.set(false);
        // Set the strict flag on a lenient arena so a host without mlock can
        // still exercise failure of a later chunk without a silent skip.
        let arena = Arena::new().unwrap();
        let initial_protection = arena.protection();
        arena.state().strict = true;
        let unmapped = arena.state().unmapped.clone();
        FAIL_PROTECTION.set(true);
        assert!(arena.alloc(2 * CHUNK).is_err());
        FAIL_PROTECTION.set(false);
        assert_eq!(arena.chunk_count(), 1);
        assert_eq!(unmapped.load(Ordering::Relaxed), 2 * CHUNK);
        assert_eq!(arena.protection(), initial_protection);
    }

    #[test]
    fn free_class_page_becomes_a_run_and_budget_is_enforced() {
        let arena = Arena::with_budget(CHUNK).unwrap();
        let small = arena.alloc(10).unwrap();
        assert!(arena.alloc(CHUNK).is_err(), "live slot occupies one page");
        arena.free(small);
        assert!(arena.state().class_pages.is_empty());
        let whole = arena.alloc(CHUNK).unwrap();
        assert_eq!(arena.chunk_count(), 1);
        arena.free(whole);

        let held = arena.alloc(10).unwrap();
        let error = arena.alloc(CHUNK).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::OutOfMemory);
        assert!(
            error
                .get_ref()
                .unwrap()
                .downcast_ref::<BudgetError>()
                .is_some()
        );
        arena.free(held);
        assert!(Arena::with_budget(CHUNK - 1).is_err());
    }

    #[test]
    fn concurrent_alloc_and_free() {
        let arena = Arena::new().unwrap();
        let threads: Vec<_> = (0..8u8)
            .map(|t| {
                let arena = arena.clone();
                std::thread::spawn(move || {
                    for i in 0..200usize {
                        let size = [8, 200, 900, 3000, 9000, 200_000][i % 6];
                        let fill = vec![t; size];
                        let secret = SecretBuffer::copy_from(&arena, &fill).unwrap();
                        assert_eq!(secret.expose(), fill);
                    }
                })
            })
            .collect();
        threads.into_iter().for_each(|t| t.join().unwrap());
        assert_lists_consistent(&arena);
    }

    #[test]
    fn last_handle_unmaps_chunks() {
        let arena = Arena::new().unwrap();
        let unmapped = arena.state().unmapped.clone();
        let secret = SecretBuffer::new(&arena, 200_000).unwrap();
        let mapped: usize = arena.state().chunks.iter().map(|c| c.len).sum();
        let free = arena.state().runs[0];
        // SAFETY: a free run of a live chunk; dirtying it checks the final wipe.
        unsafe { std::ptr::write_bytes(free.start as *mut u8, 0xa5, free.len) };
        let weak = Arc::downgrade(&arena.0);
        drop(arena);
        assert!(weak.upgrade().is_some());
        assert_eq!(unmapped.load(Ordering::Relaxed), 0);
        drop(secret);
        assert!(weak.upgrade().is_none());
        assert_eq!(unmapped.load(Ordering::Relaxed), mapped);
    }
}
