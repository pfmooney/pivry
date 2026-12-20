// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Byte buffers with explicit choices for ordinary and guarded storage.

mod arena;
mod guarded;
mod stdout;
pub use CapacityError as SizeError;
pub use arena::{Arena, BudgetError, Protection, ProtectionError, ProtectionStatus};
pub use guarded::SecretBuffer;
pub use stdout::SecureStdout;

use std::ops::Range;

const _: fn() = || {
    fn assert<T: Send + Sync>() {}
    assert::<Arena>();
    assert::<SecretBuffer>();
    assert::<HeapBuffer>();
    assert::<ProtectedSlice<'static>>();
};

/// The crate's only wipe. `fill` lowers to `memset`; the empty `asm!` then
/// receives the pointer without `nomem`, so the compiler must assume it reads
/// the zeroed bytes and cannot elide the stores, even right before a free.
/// Unlike `black_box`, inline-asm semantics guarantee this.
pub(crate) fn wipe(bytes: &mut [u8]) {
    bytes.fill(0);
    // SAFETY: the template is empty; it only observes the pointer.
    unsafe {
        std::arch::asm!(
            "/* {0} */",
            in(reg) bytes.as_mut_ptr(),
            options(nostack, preserves_flags)
        )
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapacityError;
impl std::fmt::Display for CapacityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("buffer capacity exceeded")
    }
}
impl std::error::Error for CapacityError {}

/// Storage-independent access to committed bytes. This trait makes no
/// guarantee that its bytes are protected.
pub trait ByteView {
    fn bytes(&self) -> &[u8];
}
impl ByteView for [u8] {
    fn bytes(&self) -> &[u8] {
        self
    }
}
impl<const N: usize> ByteView for [u8; N] {
    fn bytes(&self) -> &[u8] {
        self
    }
}
impl ByteView for Vec<u8> {
    fn bytes(&self) -> &[u8] {
        self
    }
}
impl<T: ByteView + ?Sized> ByteView for &T {
    fn bytes(&self) -> &[u8] {
        (*self).bytes()
    }
}

/// An initialized destination with a separate committed length. Implementations
/// may grow or reject a request; callers must handle both outcomes.
pub trait ReceiveBuffer {
    /// Committed bytes. On a guarded buffer, callers must treat this borrowed
    /// view as secret and avoid copying it into unprotected storage.
    fn committed_bytes(&self) -> &[u8];
    fn ensure_spare(&mut self, additional: usize) -> Result<(), CapacityError>;
    fn spare_mut(&mut self) -> &mut [u8];
    fn commit(&mut self, written: usize) -> Result<(), CapacityError>;
    fn clear(&mut self);

    fn append(&mut self, bytes: &[u8]) -> Result<(), CapacityError> {
        self.ensure_spare(bytes.len())?;
        self.spare_mut()[..bytes.len()].copy_from_slice(bytes);
        self.commit(bytes.len())
    }
}

mod protected {
    pub trait Sealed {}
}

/// Borrowed bytes whose owner is guarded storage. This trait is sealed: an
/// ordinary slice, `Vec`, or heap payload cannot be passed to a protected
/// parser by claiming it is guarded.
///
/// ```compile_fail
/// use buffers::ProtectedView;
/// fn parse_sensitive(_: &impl ProtectedView) {}
/// parse_sensitive(&vec![1u8, 2, 3]);
/// ```
pub trait ProtectedView: protected::Sealed {
    fn protected_bytes(&self) -> &[u8];
}

/// A checked subrange borrowed from a live protected owner. It cannot be
/// constructed from an arbitrary byte slice.
#[derive(Clone, Copy)]
pub struct ProtectedSlice<'a> {
    bytes: &'a [u8],
}
impl<'a> ProtectedSlice<'a> {
    pub fn full<S: ProtectedView + ?Sized>(source: &'a S) -> Self {
        Self {
            bytes: source.protected_bytes(),
        }
    }
    pub fn subrange<S: ProtectedView + ?Sized>(source: &'a S, range: Range<usize>) -> Option<Self> {
        Some(Self {
            bytes: source.protected_bytes().get(range)?,
        })
    }
}
impl std::fmt::Debug for ProtectedSlice<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProtectedSlice")
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}
impl protected::Sealed for ProtectedSlice<'_> {}
impl ProtectedView for ProtectedSlice<'_> {
    fn protected_bytes(&self) -> &[u8] {
        self.bytes
    }
}

/// Encode directly into guarded storage. Implementors must avoid unprotected
/// intermediate secret-bearing values.
pub trait ProtectedEncode {
    type Error;
    fn encode_protected<W: ProtectedWriter + ?Sized>(
        &self,
        destination: &mut W,
    ) -> Result<(), Self::Error>;
}

#[derive(Debug, PartialEq, Eq)]
pub enum ProtectedWriteError<E> {
    Capacity,
    Writer(E),
}
impl<E: std::fmt::Display> std::fmt::Display for ProtectedWriteError<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Capacity => f.write_str("buffer capacity exceeded"),
            Self::Writer(error) => write!(f, "protected write failed: {error}"),
        }
    }
}
impl<E: std::error::Error + 'static> std::error::Error for ProtectedWriteError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Capacity => None,
            Self::Writer(error) => Some(error),
        }
    }
}

struct WipeOnDrop<'a> {
    bytes: &'a mut [u8],
    armed: bool,
}
impl Drop for WipeOnDrop<'_> {
    fn drop(&mut self) {
        if self.armed {
            wipe(self.bytes);
        }
    }
}

/// Writable guarded storage for direct construction of sensitive bytes.
/// Implementations are sealed to exclude ordinary heap and stack buffers.
///
/// ```compile_fail
/// use buffers::{HeapBuffer, ProtectedWriter};
/// fn build_sensitive(_: &mut impl ProtectedWriter) {}
/// build_sensitive(&mut HeapBuffer::with_capacity(16));
/// ```
pub trait ProtectedWriter: ProtectedView + ReceiveBuffer {
    /// Reserve `len` bytes and construct them in place. Failed or panicking
    /// builders wipe the reserved region; committed bytes remain unchanged.
    fn write_in_place<E>(
        &mut self,
        len: usize,
        write: impl FnOnce(&mut [u8]) -> Result<(), E>,
    ) -> Result<(), ProtectedWriteError<E>> {
        let spare = self.spare_mut();
        if len > spare.len() {
            return Err(ProtectedWriteError::Capacity);
        }
        let mut guard = WipeOnDrop {
            bytes: &mut spare[..len],
            armed: true,
        };
        write(guard.bytes).map_err(ProtectedWriteError::Writer)?;
        guard.armed = false;
        drop(guard);
        self.commit(len).map_err(|_| ProtectedWriteError::Capacity)
    }
}

/// Heap-backed receive storage. Its entire allocation is initialized and
/// wiped on clear/drop, though it is not locked or guarded by the OS.
pub struct HeapBuffer {
    storage: Vec<u8>,
    used: usize,
}
/// Amortizes small appends; doubling bounds total copying to linear work.
const HEAP_INITIAL_CAPACITY: usize = 64;
const HEAP_GROWTH_FACTOR: usize = 2;
impl HeapBuffer {
    pub fn new() -> Self {
        Self::with_capacity(0)
    }
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            storage: vec![0; capacity],
            used: 0,
        }
    }
    pub fn len(&self) -> usize {
        self.used
    }
    pub fn is_empty(&self) -> bool {
        self.used == 0
    }
    /// Transfer ownership to an ordinary Vec; the caller then owns any wiping.
    pub fn into_vec(mut self) -> Vec<u8> {
        wipe(&mut self.storage[self.used..]);
        self.storage.truncate(self.used);
        std::mem::take(&mut self.storage)
    }
}
impl Default for HeapBuffer {
    fn default() -> Self {
        Self::new()
    }
}
impl Drop for HeapBuffer {
    fn drop(&mut self) {
        self.wipe();
    }
}
impl HeapBuffer {
    fn wipe(&mut self) {
        wipe(&mut self.storage);
        self.used = 0;
    }
}
impl ByteView for HeapBuffer {
    fn bytes(&self) -> &[u8] {
        &self.storage[..self.used]
    }
}
impl ReceiveBuffer for HeapBuffer {
    fn committed_bytes(&self) -> &[u8] {
        self.bytes()
    }
    fn ensure_spare(&mut self, additional: usize) -> Result<(), CapacityError> {
        let wanted = self.used.checked_add(additional).ok_or(CapacityError)?;
        if wanted > isize::MAX as usize {
            return Err(CapacityError);
        }
        if wanted > self.storage.len() {
            let used = self.used;
            let grown = self
                .storage
                .len()
                .checked_mul(HEAP_GROWTH_FACTOR)
                .filter(|&len| len <= isize::MAX as usize)
                .unwrap_or(wanted);
            let capacity = wanted.max(grown).max(HEAP_INITIAL_CAPACITY);
            let mut next = vec![0; capacity];
            next[..used].copy_from_slice(self.bytes());
            self.wipe();
            self.storage = next;
            self.used = used;
        }
        Ok(())
    }
    fn spare_mut(&mut self) -> &mut [u8] {
        &mut self.storage[self.used..]
    }
    fn commit(&mut self, written: usize) -> Result<(), CapacityError> {
        if written > self.storage.len() - self.used {
            return Err(CapacityError);
        }
        self.used += written;
        Ok(())
    }
    fn clear(&mut self) {
        self.wipe();
    }
}

impl protected::Sealed for SecretBuffer {}
impl ProtectedView for SecretBuffer {
    fn protected_bytes(&self) -> &[u8] {
        self.expose()
    }
}
impl ProtectedWriter for SecretBuffer {}
impl ReceiveBuffer for SecretBuffer {
    fn committed_bytes(&self) -> &[u8] {
        self.expose()
    }
    fn ensure_spare(&mut self, additional: usize) -> Result<(), CapacityError> {
        if additional > self.capacity() - self.len() {
            Err(CapacityError)
        } else {
            Ok(())
        }
    }
    fn spare_mut(&mut self) -> &mut [u8] {
        self.spare_mut()
    }
    fn commit(&mut self, written: usize) -> Result<(), CapacityError> {
        self.commit(written).map_err(|_| CapacityError)
    }
    fn clear(&mut self) {
        self.clear()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct BorrowedField<'a>(&'a [u8]);
    impl ProtectedEncode for BorrowedField<'_> {
        type Error = CapacityError;
        fn encode_protected<W: ProtectedWriter + ?Sized>(
            &self,
            destination: &mut W,
        ) -> Result<(), Self::Error> {
            destination
                .write_in_place(self.0.len(), |spare| {
                    spare.copy_from_slice(self.0);
                    Ok::<(), ()>(())
                })
                .map_err(|_| CapacityError)
        }
    }

    #[test]
    fn secure_payload_rejects_overflow_and_borrowed_is_read_only() {
        let mut data = SecretBuffer::new(&Arena::new().unwrap(), 8).unwrap();
        data.append(b"secret").unwrap();
        assert_eq!(data.protected_bytes(), b"secret");
        assert_eq!(data.ensure_spare(3), Err(CapacityError));
        let borrowed = &b"input"[..];
        assert_eq!(borrowed.bytes(), b"input");
    }
    #[test]
    fn clearing_heap_storage_wipes_uncommitted_bytes() {
        // Committed length must exclude spare bytes before clear wipes both.
        {
            let mut data = HeapBuffer::with_capacity(8);
            data.spare_mut()[..4].copy_from_slice(b"test");
            data.commit(4).unwrap();
            assert_eq!(data.bytes(), b"test");
            data.append(b"ing").unwrap();
            assert_eq!(data.into_vec(), b"testing");
        }
        let mut data = HeapBuffer::with_capacity(8);
        data.spare_mut().copy_from_slice(b"password");
        data.commit(4).unwrap();
        data.clear();
        assert!(data.storage.iter().all(|&byte| byte == 0));
        assert!(data.bytes().is_empty());
    }

    #[test]
    fn heap_buffer_grows_geometrically_and_default_is_empty() {
        let mut data = HeapBuffer::default();
        assert!(data.is_empty());
        assert_eq!(data.ensure_spare(usize::MAX), Err(CapacityError));
        assert_eq!(data.storage.len(), 0);
        let mut previous_capacity = data.storage.len();
        for _ in 0..150 {
            data.append(b"x").unwrap();
            if data.storage.len() != previous_capacity {
                assert!(data.storage.len() >= previous_capacity.saturating_mul(2));
                previous_capacity = data.storage.len();
            }
        }
        assert_eq!(data.bytes(), &[b'x'; 150]);
        assert_eq!(data.ensure_spare(usize::MAX), Err(CapacityError));
        assert_eq!(data.bytes(), &[b'x'; 150]);
    }

    #[test]
    fn protected_codecs_borrow_and_construct_in_guarded_storage() {
        let arena = Arena::new().unwrap();
        let source = SecretBuffer::copy_from(&arena, b"xPINy").unwrap();
        let slice = ProtectedSlice::subrange(&source, 1..4).unwrap();
        let field = BorrowedField(slice.protected_bytes());
        assert_eq!(field.0, b"PIN");
        let mut destination = SecretBuffer::new(&arena, 16).unwrap();
        field.encode_protected(&mut destination).unwrap();
        assert_eq!(destination.protected_bytes(), b"PIN");
        assert!(ProtectedSlice::subrange(&source, 0..99).is_none());
        let failed = destination.write_in_place(4, |spare| {
            spare.copy_from_slice(b"oops");
            Err("failed")
        });
        assert_eq!(failed, Err(ProtectedWriteError::Writer("failed")));
        assert_eq!(destination.protected_bytes(), b"PIN");
        assert_eq!(&destination.spare_mut()[..4], &[0; 4]);
    }
}
