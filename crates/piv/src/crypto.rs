// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! PIV key algorithms, signing, ECDH, and key generation.

use super::{
    Admin, Error, Session, Slot, Status, Transport, YubiKey, YubiKeyAdmin, YubiKeyVersion,
};
use crate::apdu::{exchange, send_payload, send_payload_into};
use crate::protocol::{YUBIKEY_VERSION_APDU, ins, tag};
use crate::yubikey;
use crate::{authenticate_reply, put_tlv_len, secure_append, secure_tlv_len, tlv, tlv_len_size};
use buffers::{ByteView, ProtectedSlice, ProtectedView, SecretBuffer};
use std::fmt;

/// PIV signing algorithm. EC inputs are precomputed digests; Ed25519 takes
/// the original message because the card performs Ed25519 hashing internally.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignAlgorithm {
    EcP256,
    EcP384,
    Ed25519,
}
impl SignAlgorithm {
    pub const fn key_algorithm(self) -> KeyAlgorithm {
        match self {
            Self::EcP256 => KeyAlgorithm::EcP256,
            Self::EcP384 => KeyAlgorithm::EcP384,
            Self::Ed25519 => KeyAlgorithm::Ed25519,
        }
    }

    fn digest_len(self) -> Option<usize> {
        match self {
            Self::EcP256 => Some(KeyAlgorithm::P256_COORDINATE_BYTES),
            Self::EcP384 => Some(KeyAlgorithm::P384_COORDINATE_BYTES),
            Self::Ed25519 => None, // Ed25519 signs the original message.
        }
    }
}

/// PivApplet algorithm IDs that hash the original message on the card.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardHashAlgorithm {
    EcP256Sha1,
    EcP256Sha256,
    EcP384Sha1,
    EcP384Sha256,
    EcP384Sha384,
}
impl CardHashAlgorithm {
    pub(crate) const ALL: [Self; 5] = [
        Self::EcP256Sha1,
        Self::EcP256Sha256,
        Self::EcP384Sha1,
        Self::EcP384Sha256,
        Self::EcP384Sha384,
    ];

    pub(crate) const fn code(self) -> u8 {
        match self {
            Self::EcP256Sha1 => 0xf0,
            Self::EcP256Sha256 => 0xf1,
            Self::EcP384Sha1 => 0xf2,
            Self::EcP384Sha256 => 0xf3,
            Self::EcP384Sha384 => 0xf4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcdhAlgorithm {
    EcP256,
    EcP384,
    X25519,
}
impl EcdhAlgorithm {
    pub const fn key_algorithm(self) -> KeyAlgorithm {
        match self {
            Self::EcP256 => KeyAlgorithm::EcP256,
            Self::EcP384 => KeyAlgorithm::EcP384,
            Self::X25519 => KeyAlgorithm::X25519,
        }
    }

    fn shared_secret_len(self) -> usize {
        match self {
            Self::EcP256 => KeyAlgorithm::P256_COORDINATE_BYTES,
            Self::EcP384 => KeyAlgorithm::P384_COORDINATE_BYTES,
            Self::X25519 => KeyAlgorithm::CURVE25519_KEY_BYTES,
        }
    }
}

/// Algorithms supported by PIV GENERATE ASYMMETRIC KEY PAIR.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlgorithm {
    Rsa1024,
    Rsa2048,
    Rsa3072,
    Rsa4096,
    EcP256,
    EcP384,
    Ed25519,
    X25519,
}

/// Protected private key components for Yubico's IMPORT ASYMMETRIC command.
/// RSA values are unsigned big-endian CRT integers; the caller retains their
/// guarded owners and wipes them on drop.
pub enum ImportedPrivateKey<'a> {
    Rsa {
        size: RsaSize,
        p: ProtectedSlice<'a>,
        q: ProtectedSlice<'a>,
        dp: ProtectedSlice<'a>,
        dq: ProtectedSlice<'a>,
        qinv: ProtectedSlice<'a>,
    },
    EcP256(ProtectedSlice<'a>),
    EcP384(ProtectedSlice<'a>),
    Ed25519(ProtectedSlice<'a>),
    X25519(ProtectedSlice<'a>),
}
impl KeyAlgorithm {
    pub(crate) const ALL: [Self; 8] = [
        Self::Rsa1024,
        Self::Rsa2048,
        Self::Rsa3072,
        Self::Rsa4096,
        Self::EcP256,
        Self::EcP384,
        Self::Ed25519,
        Self::X25519,
    ];
    const P256_COORDINATE_BYTES: usize = 32;
    const P384_COORDINATE_BYTES: usize = 48;
    const CURVE25519_KEY_BYTES: usize = 32;

    /// PIV algorithm identifier used in key generation and crypto commands.
    pub const fn id(self) -> u8 {
        match self {
            Self::Rsa1024 => 0x06,
            Self::Rsa2048 => 0x07,
            Self::Rsa3072 => 0x05,
            Self::Rsa4096 => 0x16,
            Self::EcP256 => 0x11,
            Self::EcP384 => 0x14,
            Self::Ed25519 => 0xe0,
            Self::X25519 => 0xe1,
        }
    }

    /// Length of the public key returned by the card: uncompressed SEC1 for
    /// NIST curves, or a raw key for Ed25519 and X25519.
    pub const fn public_key_len(self) -> Option<usize> {
        match self {
            Self::EcP256 => Some(1 + 2 * Self::P256_COORDINATE_BYTES),
            Self::EcP384 => Some(1 + 2 * Self::P384_COORDINATE_BYTES),
            Self::Ed25519 | Self::X25519 => Some(Self::CURVE25519_KEY_BYTES),
            _ => None,
        }
    }

    /// Length of the private key component accepted by Yubico key import.
    pub const fn private_key_len(self) -> Option<usize> {
        match self {
            Self::EcP256 => Some(Self::P256_COORDINATE_BYTES),
            Self::EcP384 => Some(Self::P384_COORDINATE_BYTES),
            Self::Ed25519 | Self::X25519 => Some(Self::CURVE25519_KEY_BYTES),
            _ => None,
        }
    }

    /// RSA modulus length in bytes.
    pub const fn rsa_modulus_len(self) -> Option<usize> {
        match self {
            Self::Rsa1024 => Some(1024 / 8),
            Self::Rsa2048 => Some(2048 / 8),
            Self::Rsa3072 => Some(3072 / 8),
            Self::Rsa4096 => Some(4096 / 8),
            _ => None,
        }
    }
}

/// Parsed public key returned by a PIV key-generation command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GeneratedPublicKey {
    Rsa { modulus: Vec<u8>, exponent: Vec<u8> },
    EcPoint(Vec<u8>),
    Ed25519([u8; 32]),
    X25519([u8; 32]),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManagementAlgorithm {
    TripleDes,
    Aes128,
    Aes192,
    Aes256,
}
impl ManagementAlgorithm {
    /// Key length in bytes.
    pub fn key_len(self) -> usize {
        self.parameters().1
    }
    pub(crate) fn parameters(self) -> (u8, usize) {
        match self {
            Self::TripleDes => (0x03, 24),
            Self::Aes128 => (0x08, 16),
            Self::Aes192 => (0x0a, 24),
            Self::Aes256 => (0x0c, 32),
        }
    }
}

impl TryFrom<u8> for ManagementAlgorithm {
    type Error = UnsupportedManagementAlgorithm;

    fn try_from(id: u8) -> Result<Self, Self::Error> {
        match id {
            0x03 => Ok(Self::TripleDes),
            0x08 => Ok(Self::Aes128),
            0x0a => Ok(Self::Aes192),
            0x0c => Ok(Self::Aes256),
            _ => Err(UnsupportedManagementAlgorithm(id)),
        }
    }
}

/// An unrecognized PIV management-key algorithm identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnsupportedManagementAlgorithm(pub u8);

impl fmt::Display for UnsupportedManagementAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unsupported management key algorithm {:02x}", self.0)
    }
}

impl std::error::Error for UnsupportedManagementAlgorithm {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsaSize {
    Bits1024,
    Bits2048,
    Bits3072,
    Bits4096,
}
impl RsaSize {
    /// Resolve a supported RSA key size from the modulus length in bytes.
    pub const fn from_modulus_bytes(bytes: usize) -> Option<Self> {
        match bytes {
            128 => Some(Self::Bits1024),
            256 => Some(Self::Bits2048),
            384 => Some(Self::Bits3072),
            512 => Some(Self::Bits4096),
            _ => None,
        }
    }

    pub const fn algorithm(self) -> KeyAlgorithm {
        match self {
            Self::Bits1024 => KeyAlgorithm::Rsa1024,
            Self::Bits2048 => KeyAlgorithm::Rsa2048,
            Self::Bits3072 => KeyAlgorithm::Rsa3072,
            Self::Bits4096 => KeyAlgorithm::Rsa4096,
        }
    }
    pub(crate) fn parameters(self) -> (u8, usize) {
        let algorithm = self.algorithm();
        (
            algorithm.id(),
            algorithm.rsa_modulus_len().expect("RSA algorithm"),
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsaDigest {
    Sha1,
    Sha256,
    Sha512,
}

impl<T: Transport> Admin<'_, T> {
    /// Generate a key pair in a PIV slot and return the card's public key.
    pub fn generate_key(
        &mut self,
        slot: Slot,
        algorithm: KeyAlgorithm,
    ) -> Result<GeneratedPublicKey, Error<T::Error>> {
        let _span = tracing::info_span!("piv_generate_key", slot = slot.0).entered();
        self.generate_key_with_policy(slot, algorithm, None, None)
    }

    /// Yubico extensions, administrative ones included.
    pub fn yubikey(&mut self) -> Result<YubiKeyAdmin<'_, T>, Error<T::Error>> {
        self.session.yubikey().map(YubiKeyAdmin)
    }
}

impl<T: Transport> Session<T> {
    /// Signs a digest for EC keys or an original message for Ed25519.
    /// The result is DER ECDSA or a raw 64-byte Ed25519 signature.
    pub fn sign(
        &mut self,
        slot: Slot,
        algorithm: SignAlgorithm,
        input: &[u8],
    ) -> Result<Vec<u8>, Error<T::Error>> {
        let _span = tracing::debug_span!("piv_sign", slot = slot.0).entered();
        let key_algorithm = algorithm.key_algorithm();
        let alg = key_algorithm.id();
        let size = algorithm.digest_len();
        if size.is_some_and(|size| input.len() != size) {
            return Err(Error::Unsupported("digest length"));
        }
        if input.len() > 65_525 {
            return Err(Error::Unsupported("signing input length"));
        }
        let signature = self.sign_raw(slot, alg, input)?;
        if algorithm == SignAlgorithm::Ed25519 && signature.len() != 64 {
            return Err(Error::InvalidData("cryptographic response"));
        }
        Ok(signature)
    }

    /// Sign an original message with a proprietary PivApplet hash-on-card
    /// algorithm advertised in the SELECT response.
    pub fn sign_card_hash(
        &mut self,
        slot: Slot,
        algorithm: CardHashAlgorithm,
        message: &[u8],
    ) -> Result<Vec<u8>, Error<T::Error>> {
        let code = algorithm.code();
        if !self
            .select_properties()?
            .is_some_and(|properties| properties.algorithms.contains(&u32::from(code)))
        {
            return Err(Error::Unsupported("card-hash algorithm"));
        }
        self.sign_raw(slot, code, message)
    }

    /// RSA PKCS#1 v1.5 signing from a precomputed SHA-2 digest. The PIV card
    /// performs the raw RSA private operation on the encoded message.
    pub fn sign_rsa_digest(
        &mut self,
        slot: Slot,
        size: RsaSize,
        digest_type: RsaDigest,
        digest: &[u8],
    ) -> Result<Vec<u8>, Error<T::Error>> {
        const SHA1_INFO: &[u8] = &[
            0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04,
            0x14,
        ];
        const SHA256_INFO: &[u8] = &[
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x01, 0x05, 0x00, 0x04, 0x20,
        ];
        const SHA512_INFO: &[u8] = &[
            0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x03, 0x05, 0x00, 0x04, 0x40,
        ];
        let (prefix, digest_len) = match digest_type {
            RsaDigest::Sha1 => (SHA1_INFO, 20),
            RsaDigest::Sha256 => (SHA256_INFO, 32),
            RsaDigest::Sha512 => (SHA512_INFO, 64),
        };
        if digest.len() != digest_len {
            return Err(Error::Unsupported("digest length"));
        }
        let (algorithm, modulus_bytes) = size.parameters();
        let info_len = prefix.len() + digest.len();
        if modulus_bytes < info_len + 11 {
            return Err(Error::Unsupported("RSA padding length"));
        }
        let padding_len = modulus_bytes - info_len - 3;
        let mut encoded =
            SecretBuffer::new(&self.arena, modulus_bytes).map_err(Error::SecureMemory)?;
        let bytes = &mut encoded.spare_mut()[..modulus_bytes];
        bytes[..2].copy_from_slice(&[0, 1]);
        bytes[2..2 + padding_len].fill(0xff);
        bytes[2 + padding_len] = 0;
        bytes[3 + padding_len..3 + padding_len + prefix.len()].copy_from_slice(prefix);
        bytes[3 + padding_len + prefix.len()..].copy_from_slice(digest);
        encoded
            .commit(modulus_bytes)
            .map_err(|_| Error::BufferTooSmall)?;
        let result = self.sign_raw(slot, algorithm, encoded.expose());
        let signature = result?;
        if signature.len() != modulus_bytes {
            return Err(Error::InvalidData("cryptographic response"));
        }
        Ok(signature)
    }

    fn sign_raw(&mut self, slot: Slot, alg: u8, input: &[u8]) -> Result<Vec<u8>, Error<T::Error>> {
        if input.len() > 65_525 {
            return Err(Error::Unsupported("signing input"));
        }
        let inner_len = 3 + tlv_len_size(input.len()) + input.len();
        let payload_len = 1 + tlv_len_size(inner_len) + inner_len;
        let mut payload =
            SecretBuffer::new(&self.arena, payload_len).map_err(Error::SecureMemory)?;
        secure_append(&mut payload, &[tag::authenticate::TEMPLATE])?;
        secure_tlv_len(&mut payload, inner_len)?;
        secure_append(
            &mut payload,
            &[tag::authenticate::RESPONSE, 0, tag::authenticate::CHALLENGE],
        )?;
        secure_tlv_len(&mut payload, input.len())?;
        secure_append(&mut payload, input)?;
        let (data, status) = send_payload(
            &mut self.transport,
            &self.arena,
            ins::GENERAL_AUTHENTICATE,
            alg,
            slot.0,
            payload.expose(),
            self.extended_cmd_max,
        )?;
        if !status.has_data() {
            return Err(Error::Status(status));
        }
        let signature = authenticate_reply(data.bytes(), tag::authenticate::RESPONSE)
            .filter(|signature| !signature.is_empty())
            .ok_or(Error::InvalidData("cryptographic response"))?;
        Ok(signature.to_vec())
    }

    /// Compute key agreement using the card's private key. P-curve peers use an
    /// uncompressed SEC1 point; X25519 peers use a raw 32-byte public key. The
    /// returned shared secret is held in guarded memory and wiped on drop.
    pub fn ecdh(
        &mut self,
        slot: Slot,
        algorithm: EcdhAlgorithm,
        peer_point: &[u8],
    ) -> Result<SecretBuffer, Error<T::Error>> {
        let _span = tracing::debug_span!("piv_ecdh", slot = slot.0).entered();
        let key_algorithm = algorithm.key_algorithm();
        let alg = key_algorithm.id();
        let point_len = key_algorithm
            .public_key_len()
            .expect("ECDH public key length");
        let secret_len = algorithm.shared_secret_len();
        let sec1 = algorithm != EcdhAlgorithm::X25519;
        if peer_point.len() != point_len || (sec1 && peer_point.first() != Some(&0x04)) {
            return Err(Error::Unsupported("peer public key"));
        }
        let mut inner = vec![
            tag::authenticate::RESPONSE,
            0,
            tag::authenticate::EXPONENTIATION,
        ];
        put_tlv_len(&mut inner, peer_point.len());
        inner.extend_from_slice(peer_point);
        let mut payload = vec![tag::authenticate::TEMPLATE];
        put_tlv_len(&mut payload, inner.len());
        payload.extend(inner);
        let mut data = SecretBuffer::new(&self.arena, 256).map_err(Error::SecureMemory)?;
        let status = send_payload_into(
            &mut self.transport,
            &self.arena,
            ins::GENERAL_AUTHENTICATE,
            alg,
            slot.0,
            &payload,
            self.extended_cmd_max,
            true,
            &mut data,
        )?;
        if !status.has_data() {
            return Err(Error::Status(status));
        }
        let secret = authenticate_reply(data.protected_bytes(), tag::authenticate::RESPONSE)
            .filter(|secret| secret.len() == secret_len)
            .ok_or(Error::InvalidData("cryptographic response"))?;
        if algorithm == EcdhAlgorithm::X25519 && secret.iter().all(|byte| *byte == 0) {
            return Err(Error::InvalidData("cryptographic response"));
        }
        let start = secret.as_ptr() as usize - data.protected_bytes().as_ptr() as usize;
        let mut data = data;
        data.retain_range(start..start + secret_len)
            .map_err(|_| Error::InvalidData("cryptographic response"))?;
        Ok(data)
    }

    pub(crate) fn generate_key_with_policy(
        &mut self,
        slot: Slot,
        algorithm: KeyAlgorithm,
        pin_policy: Option<yubikey::PinPolicy>,
        touch_policy: Option<yubikey::TouchPolicy>,
    ) -> Result<GeneratedPublicKey, Error<T::Error>> {
        let mut inner = vec![tag::generate::ALGORITHM, 1, algorithm.id()];
        if let Some(pin) = pin_policy.filter(|p| *p != yubikey::PinPolicy::Default) {
            inner.extend([tag::PIN_POLICY, 1, pin.id()]);
        }
        if let Some(touch) = touch_policy.filter(|p| *p != yubikey::TouchPolicy::Default) {
            inner.extend([tag::TOUCH_POLICY, 1, touch.id()]);
        }
        let mut payload = vec![tag::generate::TEMPLATE];
        put_tlv_len(&mut payload, inner.len());
        payload.extend(inner);
        let (data, status) = send_payload(
            &mut self.transport,
            &self.arena,
            ins::GENERATE_KEY,
            0,
            slot.0,
            &payload,
            self.extended_cmd_max,
        )?;
        if !status.has_data() {
            return Err(Error::Status(status));
        }
        let (tag, body, rest) =
            tlv(data.bytes()).ok_or(Error::InvalidData("cryptographic response"))?;
        if tag != tag::generate::PUBLIC_KEY || !rest.is_empty() {
            return Err(Error::InvalidData("cryptographic response"));
        }
        let mut remaining = body;
        let mut modulus = None;
        let mut exponent = None;
        let mut point = None;
        while !remaining.is_empty() {
            let (tag, value, rest) =
                tlv(remaining).ok_or(Error::InvalidData("cryptographic response"))?;
            match tag {
                tag::generate::MODULUS if modulus.is_none() => modulus = Some(value.to_vec()),
                tag::generate::EXPONENT if exponent.is_none() => exponent = Some(value.to_vec()),
                tag::generate::POINT if point.is_none() => point = Some(value.to_vec()),
                _ => return Err(Error::InvalidData("cryptographic response")),
            }
            remaining = rest;
        }
        match algorithm {
            KeyAlgorithm::Rsa1024
            | KeyAlgorithm::Rsa2048
            | KeyAlgorithm::Rsa3072
            | KeyAlgorithm::Rsa4096 => {
                let modulus = modulus.ok_or(Error::InvalidData("cryptographic response"))?;
                let exponent = exponent.ok_or(Error::InvalidData("cryptographic response"))?;
                let expected = algorithm.rsa_modulus_len().expect("RSA modulus length");
                if modulus.len() != expected || exponent.is_empty() || point.is_some() {
                    return Err(Error::InvalidData("cryptographic response"));
                }
                Ok(GeneratedPublicKey::Rsa { modulus, exponent })
            }
            KeyAlgorithm::EcP256 | KeyAlgorithm::EcP384 => {
                let point = point.ok_or(Error::InvalidData("cryptographic response"))?;
                let expected = algorithm.public_key_len().expect("EC public key length");
                if point.len() != expected
                    || point[0] != 0x04
                    || modulus.is_some()
                    || exponent.is_some()
                {
                    return Err(Error::InvalidData("cryptographic response"));
                }
                Ok(GeneratedPublicKey::EcPoint(point))
            }
            KeyAlgorithm::Ed25519 => {
                if modulus.is_some() || exponent.is_some() {
                    return Err(Error::InvalidData("cryptographic response"));
                }
                Ok(GeneratedPublicKey::Ed25519(
                    point
                        .ok_or(Error::InvalidData("cryptographic response"))?
                        .try_into()
                        .map_err(|_| Error::InvalidData("cryptographic response"))?,
                ))
            }
            KeyAlgorithm::X25519 => {
                if modulus.is_some() || exponent.is_some() {
                    return Err(Error::InvalidData("cryptographic response"));
                }
                Ok(GeneratedPublicKey::X25519(
                    point
                        .ok_or(Error::InvalidData("cryptographic response"))?
                        .try_into()
                        .map_err(|_| Error::InvalidData("cryptographic response"))?,
                ))
            }
        }
    }

    /// Probe the Yubico PIV GET VERSION extension. A failed probe leaves the
    /// selected PIV session usable for standard commands.
    pub fn yubikey(&mut self) -> Result<YubiKey<'_, T>, Error<T::Error>> {
        let (data, status) = exchange(&mut self.transport, &self.arena, YUBIKEY_VERSION_APDU)?;
        if status != Status::SUCCESS {
            return Err(Error::Status(status));
        }
        let version: [u8; 3] = data
            .bytes()
            .get(..3)
            .ok_or(Error::InvalidData("cryptographic response"))?
            .try_into()
            .map_err(|_| Error::InvalidData("cryptographic response"))?;
        Ok(YubiKey {
            session: self,
            version: YubiKeyVersion(version[0], version[1], version[2]),
        })
    }
}
