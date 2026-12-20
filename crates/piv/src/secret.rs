// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! PIN, PUK and management-key values held only in guarded storage.

use crate::ManagementAlgorithm;
use buffers::{Arena, ProtectedSlice, ProtectedView, SecretBuffer};
use std::{fmt, io};

const PIN_LEN: usize = 8;
const PAD: u8 = 0xff;

/// A secret value could not be built.
#[derive(Debug)]
pub enum SecretError {
    /// A PIN or PUK is not 1 to 8 bytes or contains FF.
    InvalidPin,
    /// A management key's length does not match its algorithm.
    InvalidManagementKey,
    /// Guarded storage could not be allocated.
    Memory(io::Error),
}
impl fmt::Display for SecretError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPin => f.write_str("PIN must contain 1 to 8 bytes without FF"),
            Self::InvalidManagementKey => {
                f.write_str("management key length does not match its algorithm")
            }
            Self::Memory(e) => write!(f, "secure memory: {e}"),
        }
    }
}
impl std::error::Error for SecretError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Memory(e) => Some(e),
            _ => None,
        }
    }
}

fn guarded_copy(arena: &Arena, bytes: &[u8], capacity: usize) -> Result<SecretBuffer, SecretError> {
    let mut buffer = SecretBuffer::new(arena, capacity).map_err(SecretError::Memory)?;
    buffer
        .replace(bytes)
        .expect("capacity checked by the caller");
    Ok(buffer)
}

/// A PIV PIN: 1 to 8 bytes without FF, padded with FF to 8 bytes in place.
pub struct PinCode(SecretBuffer);

impl PinCode {
    /// Takes the buffer without copying when it can hold 8 bytes; otherwise
    /// moves it to a larger region of its arena.
    pub fn from_buffer(mut buffer: SecretBuffer) -> Result<Self, SecretError> {
        check_pin(buffer.expose())?;
        buffer.grow_to(PIN_LEN).map_err(SecretError::Memory)?;
        let pad = PIN_LEN - buffer.len();
        buffer.spare_mut()[..pad].fill(PAD);
        buffer.commit(pad).expect("capacity holds the padded PIN");
        Ok(Self(buffer))
    }

    /// Copies a PIN from guarded storage into a new buffer from `arena`.
    pub fn from_protected(
        arena: &Arena,
        source: &(impl ProtectedView + ?Sized),
    ) -> Result<Self, SecretError> {
        let bytes = source.protected_bytes();
        check_pin(bytes)?;
        Self::from_buffer(guarded_copy(arena, bytes, PIN_LEN)?)
    }

    /// Unpadded length.
    #[allow(clippy::len_without_is_empty)] // a PIN is never empty
    pub fn len(&self) -> usize {
        self.0
            .expose()
            .iter()
            .position(|&byte| byte == PAD)
            .unwrap_or(PIN_LEN)
    }

    /// Whether every character is a decimal digit.
    pub fn is_numeric(&self) -> bool {
        self.0.expose()[..self.len()].iter().all(u8::is_ascii_digit)
    }

    /// Guarded view of the PIN without its padding, to send to an agent.
    pub fn protected(&self) -> ProtectedSlice<'_> {
        ProtectedSlice::subrange(&self.0, 0..self.len()).expect("PIN within its buffer")
    }

    pub(crate) fn padded(&self) -> &[u8; PIN_LEN] {
        self.0.expose().try_into().expect("PIN is padded")
    }
}

fn check_pin(bytes: &[u8]) -> Result<(), SecretError> {
    if (1..=PIN_LEN).contains(&bytes.len()) && !bytes.contains(&PAD) {
        Ok(())
    } else {
        Err(SecretError::InvalidPin)
    }
}

impl fmt::Debug for PinCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PinCode(..)")
    }
}

/// A PIV PUK. A distinct type, so PIN and PUK arguments cannot be swapped.
pub struct Puk(PinCode);

impl Puk {
    /// Takes a guarded PUK value and pads it to eight bytes.
    pub fn from_buffer(buffer: SecretBuffer) -> Result<Self, SecretError> {
        PinCode::from_buffer(buffer).map(Self)
    }

    /// Copies a PUK from guarded storage into a new buffer from `arena`.
    pub fn from_protected(
        arena: &Arena,
        source: &(impl ProtectedView + ?Sized),
    ) -> Result<Self, SecretError> {
        PinCode::from_protected(arena, source).map(Self)
    }

    /// Unpadded length.
    #[allow(clippy::len_without_is_empty)] // a PUK is never empty
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether every character is a decimal digit.
    pub fn is_numeric(&self) -> bool {
        self.0.is_numeric()
    }

    /// Guarded view of the PUK without its padding.
    pub fn protected(&self) -> ProtectedSlice<'_> {
        self.0.protected()
    }

    pub(crate) fn padded(&self) -> &[u8; PIN_LEN] {
        self.0.padded()
    }
}

impl fmt::Debug for Puk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Puk(..)")
    }
}

/// A PIV 9B management key whose length matches its algorithm.
pub struct ManagementKey {
    alg: ManagementAlgorithm,
    key: SecretBuffer,
}

impl ManagementKey {
    pub fn from_buffer(alg: ManagementAlgorithm, key: SecretBuffer) -> Result<Self, SecretError> {
        if key.len() != alg.key_len() {
            return Err(SecretError::InvalidManagementKey);
        }
        Ok(Self { alg, key })
    }

    /// Copies a key from guarded storage into a new buffer from `arena`.
    pub fn from_protected(
        arena: &Arena,
        alg: ManagementAlgorithm,
        source: &(impl ProtectedView + ?Sized),
    ) -> Result<Self, SecretError> {
        let bytes = source.protected_bytes();
        if bytes.len() != alg.key_len() {
            return Err(SecretError::InvalidManagementKey);
        }
        Self::from_buffer(alg, guarded_copy(arena, bytes, bytes.len())?)
    }

    pub fn algorithm(&self) -> ManagementAlgorithm {
        self.alg
    }

    /// Guarded view of the key, for storing or reporting a newly set key.
    pub fn protected(&self) -> ProtectedSlice<'_> {
        ProtectedSlice::full(&self.key)
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        self.key.expose()
    }
}

impl fmt::Debug for ManagementKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManagementKey")
            .field("algorithm", &self.alg)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pin(bytes: &[u8]) -> Result<PinCode, SecretError> {
        PinCode::from_buffer(SecretBuffer::copy_from(&Arena::new().unwrap(), bytes).unwrap())
    }

    #[test]
    fn pin_is_validated_and_padded() {
        let short = pin(b"1234").unwrap();
        assert_eq!(short.len(), 4);
        assert_eq!(short.padded(), b"1234\xff\xff\xff\xff");
        assert_eq!(pin(b"12345678").unwrap().len(), 8);
        for bad in [&b""[..], b"123456789", b"12\xff4"] {
            assert!(matches!(pin(bad), Err(SecretError::InvalidPin)));
        }
        assert_eq!(format!("{short:?}"), "PinCode(..)");
        let puk =
            Puk::from_buffer(SecretBuffer::copy_from(&Arena::new().unwrap(), b"1234").unwrap())
                .unwrap();
        assert_eq!(format!("{puk:?}"), "Puk(..)");
    }

    #[test]
    fn pin_reuses_large_buffer_and_copies_protected() {
        let arena = Arena::new().unwrap();
        let mut buffer = SecretBuffer::new(&arena, 9).unwrap();
        buffer.replace(b"42").unwrap();
        let pin = PinCode::from_buffer(buffer).unwrap();
        assert_eq!(pin.0.capacity(), 9);
        let source = SecretBuffer::copy_from(&arena, b"xy").unwrap();
        assert_eq!(
            PinCode::from_protected(&arena, &source).unwrap().padded()[..3],
            *b"xy\xff"
        );
    }

    #[test]
    fn management_key_length_matches_algorithm() {
        let arena = Arena::new().unwrap();
        let key = |len| SecretBuffer::copy_from(&arena, &vec![7; len]).unwrap();
        assert!(ManagementKey::from_buffer(ManagementAlgorithm::Aes128, key(16)).is_ok());
        assert!(matches!(
            ManagementKey::from_buffer(ManagementAlgorithm::Aes256, key(24)),
            Err(SecretError::InvalidManagementKey)
        ));
        let copied =
            ManagementKey::from_protected(&arena, ManagementAlgorithm::TripleDes, &key(24))
                .unwrap();
        assert_eq!(copied.algorithm(), ManagementAlgorithm::TripleDes);
        assert_eq!(copied.bytes(), [7; 24]);
        assert!(!format!("{copied:?}").contains('7'));
    }
}
