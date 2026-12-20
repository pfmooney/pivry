// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A caller-bounded secret stored in [`Arena`] memory.

use crate::{
    SizeError,
    arena::{Arena, Protection, Region},
    wipe,
};
use std::ops::Range;
use std::{fmt, io, mem::ManuallyDrop};

/// A non-cloneable secret buffer in locked, dump-excluded arena memory.
///
/// Borrowed exposure must not outlive the buffer. Avoid copying the returned
/// bytes into other allocations. Clearing also wipes unused buffer capacity.
///
/// `mem::forget` leaks the region unwiped. The leaked arena handle also keeps
/// the arena alive, so the bytes stay in locked memory until process exit;
/// otherwise the last handle's drop wipes every chunk before unmapping it.
pub struct SecretBuffer {
    arena: Arena,
    region: ManuallyDrop<Region>,
    capacity: usize,
    len: usize,
}

// SAFETY: the region is owned by this buffer and the arena handle keeps its
// chunk mapped. Writes require `&mut self`; `&self` methods only read the
// bytes and have no interior mutability, so the buffer may move between
// threads and be shared by reference.
unsafe impl Send for SecretBuffer {}
// SAFETY: see `Send`.
unsafe impl Sync for SecretBuffer {}

impl SecretBuffer {
    /// Allocates a buffer from `arena`. A zero-capacity buffer still owns a
    /// guarded region so it can grow without exposing an unguarded empty value.
    /// Callers must bound untrusted lengths before requesting an allocation.
    pub fn new(arena: &Arena, capacity: usize) -> io::Result<Self> {
        Ok(Self {
            region: ManuallyDrop::new(arena.alloc(capacity.max(1))?),
            arena: arena.clone(),
            capacity,
            len: 0,
        })
    }

    /// Copies unguarded bytes into a new buffer sized to fit them. This is the
    /// explicit path for tests, factory defaults, and argv-supplied values; the
    /// source copy remains unprotected and is the caller's responsibility.
    pub fn copy_from(arena: &Arena, bytes: &[u8]) -> io::Result<Self> {
        let mut secret = Self::new(arena, bytes.len())?;
        secret
            .replace(bytes)
            .expect("buffer capacity holds the source bytes");
        Ok(secret)
    }

    fn data(&self) -> *mut u8 {
        self.region.ptr.as_ptr()
    }

    /// The whole region, including unused capacity and slack.
    fn region_mut(&mut self) -> &mut [u8] {
        // SAFETY: the region is initialized, writable, and borrowed exclusively
        // through `self`.
        unsafe { std::slice::from_raw_parts_mut(self.data(), self.region.len) }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    /// The arena this buffer was allocated from.
    pub fn arena(&self) -> &Arena {
        &self.arena
    }
    /// Protection of the arena this buffer was allocated from.
    pub fn protection(&self) -> Protection {
        self.arena.protection()
    }

    /// Grow into a new arena region while preserving committed bytes. The old
    /// region is wiped before this returns. Existing borrows cannot span this
    /// call, and allocation failure leaves this buffer unchanged.
    pub fn grow_to(&mut self, min_capacity: usize) -> io::Result<()> {
        if min_capacity <= self.capacity {
            return Ok(());
        }
        let mut next = Self::new(&self.arena, min_capacity)?;
        next.replace(self.expose())
            .expect("new region holds the committed bytes");
        std::mem::swap(self, &mut next);
        Ok(())
    }

    /// Borrows the current secret. The caller is responsible for avoiding copies.
    pub fn expose(&self) -> &[u8] {
        // SAFETY: the region is initialized and len never exceeds capacity.
        unsafe { std::slice::from_raw_parts(self.data(), self.len) }
    }

    /// Compares committed secrets; time depends only on the lengths.
    pub fn ct_eq(&self, other: &Self) -> bool {
        let (a, b) = (self.expose(), other.expose());
        let diff = std::iter::zip(a, b).fold(0, |acc, (x, y)| acc | (x ^ y));
        std::hint::black_box(diff) == 0 && a.len() == b.len()
    }

    /// Initialized, writable capacity after the committed secret.
    pub fn spare_mut(&mut self) -> &mut [u8] {
        let (len, capacity) = (self.len, self.capacity);
        &mut self.region_mut()[len..capacity]
    }

    /// Commit bytes written into `spare_mut`.
    pub fn commit(&mut self, written: usize) -> Result<(), SizeError> {
        if written > self.capacity - self.len {
            return Err(SizeError);
        }
        self.len += written;
        Ok(())
    }

    /// Keep a subrange as the whole secret, wiping all bytes outside it.
    pub fn retain_range(&mut self, range: Range<usize>) -> Result<(), SizeError> {
        if range.start > range.end || range.end > self.len {
            return Err(SizeError);
        }
        let length = range.end - range.start;
        let region = self.region_mut();
        region.copy_within(range, 0);
        wipe(&mut region[length..]);
        self.len = length;
        Ok(())
    }

    /// Replaces the secret, clearing the old value first. An oversized input
    /// leaves the existing secret unchanged.
    pub fn replace(&mut self, secret: &[u8]) -> Result<(), SizeError> {
        if secret.len() > self.capacity {
            return Err(SizeError);
        }
        self.clear();
        self.region_mut()[..secret.len()].copy_from_slice(secret);
        self.len = secret.len();
        Ok(())
    }

    /// Wipes the entire region, including unused capacity and slack.
    pub fn clear(&mut self) {
        wipe(self.region_mut());
        self.len = 0;
    }

    #[cfg(test)]
    pub(crate) fn region_len(&self) -> usize {
        self.region.len
    }
}

impl fmt::Debug for SecretBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretBuffer")
            .field("capacity", &self.capacity)
            .field("len", &self.len)
            .field("protection", &self.protection())
            .finish_non_exhaustive()
    }
}

impl Drop for SecretBuffer {
    fn drop(&mut self) {
        // SAFETY: `drop` runs once and the region is not touched afterwards.
        self.arena
            .free(unsafe { ManuallyDrop::take(&mut self.region) });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn region(secret: &SecretBuffer) -> &[u8] {
        // SAFETY: inspecting the live, initialized region in this module.
        unsafe { std::slice::from_raw_parts(secret.data(), secret.region.len) }
    }

    #[test]
    fn lifecycle_and_wipe() {
        let arena = Arena::new().unwrap();
        let mut secret = SecretBuffer::new(&arena, 16).unwrap();
        assert!(secret.is_empty());
        secret.replace(b"12345678").unwrap();
        assert_eq!(secret.expose(), b"12345678");
        secret.replace(b"42").unwrap();
        assert_eq!(secret.expose(), b"42");
        assert!(region(&secret)[2..].iter().all(|&b| b == 0));
        secret.clear();
        assert!(secret.is_empty());
        assert!(region(&secret).iter().all(|&b| b == 0));
        secret.replace(b"again").unwrap();
    }

    #[test]
    fn ct_eq_compares_value_and_length() {
        let arena = Arena::new().unwrap();
        let secret = |bytes| SecretBuffer::copy_from(&arena, bytes).unwrap();
        assert!(secret(b"1234").ct_eq(&secret(b"1234")));
        assert!(!secret(b"1234").ct_eq(&secret(b"1235")));
        assert!(!secret(b"1234").ct_eq(&secret(b"12345")));
    }

    #[test]
    fn limits_and_failed_write_preserves_value() {
        let arena = Arena::new().unwrap();
        let mut empty = SecretBuffer::new(&arena, 0).unwrap();
        assert_eq!(empty.capacity(), 0);
        assert!(empty.spare_mut().is_empty());
        assert_eq!(empty.commit(1), Err(SizeError));
        empty.grow_to(8).unwrap();
        empty.replace(b"grown").unwrap();
        assert_eq!(empty.expose(), b"grown");
        assert!(SecretBuffer::new(&arena, usize::MAX).is_err());
        assert!(SecretBuffer::copy_from(&arena, b"").unwrap().is_empty());
        let mut secret = SecretBuffer::copy_from(&arena, b"123").unwrap();
        assert_eq!(secret.replace(b"1234"), Err(SizeError));
        assert_eq!(secret.expose(), b"123");
        assert!(!format!("{secret:?}").contains("123"));
        secret.replace(b"").unwrap();
        assert!(secret.is_empty());
    }

    #[test]
    fn commits_and_retains_subrange() {
        let arena = Arena::new().unwrap();
        let mut secret = SecretBuffer::new(&arena, 16).unwrap();
        secret.spare_mut()[..8].copy_from_slice(b"xxsecret");
        secret.commit(8).unwrap();
        assert_eq!(secret.retain_range(2..8), Ok(()));
        assert_eq!(secret.expose(), b"secret");
        assert_eq!(secret.commit(11), Err(SizeError));
        assert!(region(&secret)[6..].iter().all(|&byte| byte == 0));
    }

    #[test]
    fn multi_page_frame_is_bounded_and_wiped() {
        const FRAME: usize = 256 * 1024;
        let arena = Arena::new().unwrap();
        let mut secret = SecretBuffer::new(&arena, FRAME).unwrap();
        assert!(secret.region.len >= FRAME);
        secret.spare_mut()[..FRAME].fill(0xa5);
        secret.commit(FRAME).unwrap();
        assert_eq!(secret.len(), FRAME);
        assert_eq!(secret.commit(1), Err(SizeError));
        secret.clear();
        assert!(secret.is_empty());
        assert!(region(&secret).iter().all(|&byte| byte == 0));
    }

    #[test]
    fn grow_preserves_committed_bytes_and_handles_failure() {
        let arena = Arena::new().unwrap();
        let mut secret = SecretBuffer::copy_from(&arena, b"test").unwrap();
        let old = (secret.data() as usize, secret.region.len);
        secret.grow_to(5000).unwrap();
        assert_eq!(secret.expose(), b"test");
        assert_eq!(secret.capacity(), 5000);
        assert!(arena.peek(old.0, old.1).iter().all(|&b| b == 0));
        assert!(secret.grow_to(usize::MAX).is_err());
        assert_eq!(secret.expose(), b"test");
    }
}
