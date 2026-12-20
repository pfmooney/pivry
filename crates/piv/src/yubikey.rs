// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! YubiKey PIV factory credentials.
//!
//! These are vendor defaults, not credentials for an initialized card. Firmware
//! and provisioning may change them; callers should inspect card metadata and
//! accept explicit credentials rather than assuming these values will work.

use crate::{ManagementAlgorithm, ManagementKey, PinCode, Puk, SecretError};
use buffers::{Arena, SecretBuffer};

/// Factory PIV application PIN.
pub fn factory_pin(arena: &Arena) -> Result<PinCode, SecretError> {
    PinCode::from_buffer(SecretBuffer::copy_from(arena, b"123456").map_err(SecretError::Memory)?)
}

/// Factory PIV PUK.
pub fn factory_puk(arena: &Arena) -> Result<Puk, SecretError> {
    Puk::from_buffer(SecretBuffer::copy_from(arena, b"12345678").map_err(SecretError::Memory)?)
}

/// Factory PIV management key. YubiKeys ship it as 3DES, or as AES-192 from
/// firmware 5.7, with the same bytes; other algorithms are rejected.
pub fn factory_management_key(
    arena: &Arena,
    algorithm: ManagementAlgorithm,
) -> Result<ManagementKey, SecretError> {
    const KEY: [u8; 24] = [
        1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8,
    ];
    ManagementKey::from_buffer(
        algorithm,
        SecretBuffer::copy_from(arena, &KEY).map_err(SecretError::Memory)?,
    )
}

use crate::apdu::expect_empty_success;
use crate::{
    Error, GeneratedPublicKey, ImportedPrivateKey, KeyAlgorithm, ObjectFormatError, Session, Slot,
    Status, Transport, exchange, exchange_with_capacity, secure_append, secure_tlv_len,
    send_payload, tlv,
};
use buffers::{ByteView, ProtectedSlice, ProtectedView};
use std::num::NonZeroU8;
use std::ops::{Deref, DerefMut};

/// Yubico PIN policy for a generated key.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, strum::EnumString)]
#[strum(serialize_all = "lowercase")]
pub enum PinPolicy {
    Default = 0,
    Never = 1,
    Once = 2,
    Always = 3,
    /// An id with no named variant; only `from_id` builds one.
    ///
    /// ```compile_fail
    /// let _ = piv::yubikey::PinPolicy::Unknown(1);
    /// ```
    #[strum(disabled)]
    #[non_exhaustive]
    Unknown(u8),
}

impl PinPolicy {
    pub const fn from_id(id: u8) -> Self {
        match id {
            0 => Self::Default,
            1 => Self::Never,
            2 => Self::Once,
            3 => Self::Always,
            other => Self::Unknown(other),
        }
    }

    pub const fn id(self) -> u8 {
        match self {
            Self::Default => 0,
            Self::Never => 1,
            Self::Once => 2,
            Self::Always => 3,
            Self::Unknown(id) => id,
        }
    }
}

/// Yubico touch policy for a generated key.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, strum::EnumString)]
#[strum(serialize_all = "lowercase")]
pub enum TouchPolicy {
    Default = 0,
    Never = 1,
    Always = 2,
    Cached = 3,
    /// An id with no named variant; only `from_id` builds one.
    #[strum(disabled)]
    #[non_exhaustive]
    Unknown(u8),
}

impl TouchPolicy {
    pub const fn from_id(id: u8) -> Self {
        match id {
            0 => Self::Default,
            1 => Self::Never,
            2 => Self::Always,
            3 => Self::Cached,
            other => Self::Unknown(other),
        }
    }

    pub const fn id(self) -> u8 {
        match self {
            Self::Default => 0,
            Self::Never => 1,
            Self::Always => 2,
            Self::Cached => 3,
            Self::Unknown(id) => id,
        }
    }
}

/// Touch requirement for a YubiKey management key. SET MANAGEMENT KEY has
/// no default: its P2 is FF for never (the factory state) or FE for always.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManagementTouchPolicy {
    Never,
    Always,
}

/// Addressable YubiKey metadata subjects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetadataTarget {
    Key(Slot),
    Pin,
    Puk,
    ManagementKey,
}

impl MetadataTarget {
    fn id(self) -> u8 {
        match self {
            Self::Key(slot) => slot.0,
            Self::Pin => 0x80,
            Self::Puk => 0x81,
            Self::ManagementKey => 0x9b,
        }
    }
}

/// Algorithm reported by YubiKey GET METADATA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetadataAlgorithm {
    Credential,
    Management(ManagementAlgorithm),
    Asymmetric(KeyAlgorithm),
    Unknown(u8),
}

impl MetadataAlgorithm {
    pub const fn from_id(id: u8) -> Self {
        match id {
            0xff => Self::Credential,
            0x03 => Self::Management(ManagementAlgorithm::TripleDes),
            0x08 => Self::Management(ManagementAlgorithm::Aes128),
            0x0a => Self::Management(ManagementAlgorithm::Aes192),
            0x0c => Self::Management(ManagementAlgorithm::Aes256),
            0x06 => Self::Asymmetric(KeyAlgorithm::Rsa1024),
            0x07 => Self::Asymmetric(KeyAlgorithm::Rsa2048),
            0x05 => Self::Asymmetric(KeyAlgorithm::Rsa3072),
            0x16 => Self::Asymmetric(KeyAlgorithm::Rsa4096),
            0x11 => Self::Asymmetric(KeyAlgorithm::EcP256),
            0x14 => Self::Asymmetric(KeyAlgorithm::EcP384),
            0xe0 => Self::Asymmetric(KeyAlgorithm::Ed25519),
            0xe1 => Self::Asymmetric(KeyAlgorithm::X25519),
            other => Self::Unknown(other),
        }
    }
}

/// How an asymmetric key entered its slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyOrigin {
    Generated,
    Imported,
    Unknown(u8),
}

impl KeyOrigin {
    pub const fn from_id(id: u8) -> Self {
        match id {
            1 => Self::Generated,
            2 => Self::Imported,
            other => Self::Unknown(other),
        }
    }
}

/// PIN or PUK retry counts reported by YubiKey GET METADATA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryCounts {
    pub configured: u8,
    pub remaining: u8,
}

/// Yubico firmware version returned by GET VERSION.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct YubiKeyVersion(pub u8, pub u8, pub u8);

/// Key metadata returned by Yubico GET METADATA. Policy values retain their
/// firmware bytes, including values not yet recognized by this crate.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct YubiKeyMetadata {
    pub algorithm: Option<MetadataAlgorithm>,
    pub pin_policy: Option<PinPolicy>,
    pub touch_policy: Option<TouchPolicy>,
    pub origin: Option<KeyOrigin>,
    pub public_key: Option<Vec<u8>>,
    pub default_value: Option<bool>,
    pub retries: Option<RetryCounts>,
}
impl YubiKeyMetadata {
    pub fn requires_pin(&self) -> Option<bool> {
        self.pin_policy.and_then(|p| match p {
            PinPolicy::Never => Some(false),
            PinPolicy::Once | PinPolicy::Always => Some(true),
            _ => None,
        })
    }
    pub fn requires_touch(&self) -> Option<bool> {
        self.touch_policy.and_then(|p| match p {
            TouchPolicy::Never => Some(false),
            TouchPolicy::Always | TouchPolicy::Cached => Some(true),
            _ => None,
        })
    }

    /// Read the Yubico policy extension from a DER attestation certificate.
    /// This only extracts claimed policy bytes; it does not verify the chain
    /// or prove that the key was generated on device.
    pub fn from_attestation_certificate(der: &[u8]) -> Result<Self, ObjectFormatError> {
        use x509_cert::{Certificate, der::Decode};
        let certificate = Certificate::from_der(der).map_err(|_| ObjectFormatError::InvalidData)?;
        let extensions = certificate
            .tbs_certificate
            .extensions
            .as_deref()
            .ok_or(ObjectFormatError::InvalidData)?;
        let mut policy = None;
        for extension in extensions {
            if extension.extn_id.to_string() == "1.3.6.1.4.1.41482.3.8" {
                if policy.is_some() || extension.extn_value.as_bytes().len() != 2 {
                    return Err(ObjectFormatError::InvalidData);
                }
                let bytes = extension.extn_value.as_bytes();
                if !(1..=3).contains(&bytes[0]) || !(1..=3).contains(&bytes[1]) {
                    return Err(ObjectFormatError::InvalidData);
                }
                policy = Some((bytes[0], bytes[1]));
            }
        }
        let (pin_policy, touch_policy) = policy.ok_or(ObjectFormatError::InvalidData)?;
        Ok(Self {
            pin_policy: Some(PinPolicy::from_id(pin_policy)),
            touch_policy: Some(TouchPolicy::from_id(touch_policy)),
            ..Self::default()
        })
    }
}

/// Yubico extensions, available only after GET VERSION succeeds. Firmware
/// gates are checked before sending newer extension commands.
pub struct YubiKey<'s, T: Transport> {
    pub(super) session: &'s mut Session<T>,
    pub(super) version: YubiKeyVersion,
}
impl<T: Transport> YubiKey<'_, T> {
    pub fn version(&self) -> YubiKeyVersion {
        self.version
    }
    fn require(&self, version: YubiKeyVersion) -> Result<(), Error<T::Error>> {
        if self.version() >= version {
            Ok(())
        } else {
            Err(Error::Unsupported("YubiKey firmware version"))
        }
    }
    /// GET SERIAL is available on YubiKey PIV firmware 5.0 and later.
    pub fn serial(&mut self) -> Result<u32, Error<T::Error>> {
        self.require(YubiKeyVersion(5, 0, 0))?;
        let (data, status) = exchange(
            &mut self.session.transport,
            &self.session.arena,
            &[0, crate::protocol::ins::YUBIKEY_SERIAL, 0, 0, 0],
        )?;
        if status != Status::SUCCESS {
            return Err(Error::Status(status));
        }
        let bytes: [u8; 4] = data
            .bytes()
            .get(..4)
            .ok_or(Error::InvalidData("YubiKey extension response"))?
            .try_into()
            .map_err(|_| Error::InvalidData("YubiKey extension response"))?;
        Ok(u32::from_be_bytes(bytes))
    }
    /// GET METADATA is available on firmware 5.3 and later. For key slots on
    /// firmware 4.3–5.2, read PIN/touch policy from an attestation certificate.
    /// The fallback does not establish certificate trust or key origin.
    pub fn metadata(&mut self, target: MetadataTarget) -> Result<YubiKeyMetadata, Error<T::Error>> {
        let id = target.id();
        if self.version() < YubiKeyVersion(5, 3, 0) {
            self.require(YubiKeyVersion(4, 3, 0))?;
            let MetadataTarget::Key(slot) = target else {
                return Err(Error::Unsupported(
                    "credential metadata before firmware 5.3",
                ));
            };
            let certificate = self.attest(slot)?;
            return YubiKeyMetadata::from_attestation_certificate(&certificate)
                .map_err(|_| Error::InvalidData("YubiKey extension response"));
        }
        self.require(YubiKeyVersion(5, 3, 0))?;
        let (data, status) = exchange(
            &mut self.session.transport,
            &self.session.arena,
            &[0, crate::protocol::ins::YUBIKEY_METADATA, 0, id, 0],
        )?;
        if !status.has_data() {
            return Err(Error::Status(status));
        }
        let mut meta = YubiKeyMetadata::default();
        let mut remaining = data.bytes();
        while !remaining.is_empty() {
            let (tag, value, rest) =
                tlv(remaining).ok_or(Error::InvalidData("YubiKey extension response"))?;
            match tag {
                0x01 if value.len() == 1 && meta.algorithm.is_none() => {
                    meta.algorithm = Some(MetadataAlgorithm::from_id(value[0]))
                }
                0x02 if value.len() == 2 && meta.pin_policy.is_none() => {
                    meta.pin_policy = Some(PinPolicy::from_id(value[0]));
                    meta.touch_policy = Some(TouchPolicy::from_id(value[1]));
                }
                0x03 if value.len() == 1 && meta.origin.is_none() => {
                    meta.origin = Some(KeyOrigin::from_id(value[0]))
                }
                0x04 if !value.is_empty() && meta.public_key.is_none() => {
                    meta.public_key = Some(value.to_vec())
                }
                0x05 if value.len() == 1 && meta.default_value.is_none() && value[0] <= 1 => {
                    meta.default_value = Some(value[0] == 1);
                }
                0x06 if value.len() == 2 && meta.retries.is_none() => {
                    meta.retries = Some(RetryCounts {
                        configured: value[0],
                        remaining: value[1],
                    })
                }
                0x01..=0x06 => return Err(Error::InvalidData("YubiKey extension response")),
                _ => (),
            }
            remaining = rest;
        }
        Ok(meta)
    }
    /// Return the DER attestation certificate for a key slot.
    pub fn attest(&mut self, slot: Slot) -> Result<Vec<u8>, Error<T::Error>> {
        // Attestation returns a certificate directly, not through GET DATA.
        // Keep room for a card that returns it in one transmit without 61xx.
        let (data, status) = exchange_with_capacity(
            &mut self.session.transport,
            &self.session.arena,
            &[0, crate::protocol::ins::YUBIKEY_ATTEST, slot.0, 0, 0],
            65_538,
        )?;
        if !status.has_data() {
            return Err(Error::Status(status));
        }
        if data.is_empty() {
            return Err(Error::InvalidData("YubiKey extension response"));
        }
        Ok(data.into_vec())
    }
    /// Reset the Yubico PIV application. Firmware permits this only after both
    /// PIN and PUK have been blocked; successful reset erases stored keys.
    /// The transaction ends with a card reset.
    pub fn reset_application(&mut self) -> Result<(), Error<T::Error>> {
        self.session.transport.require_reset();
        let reply = exchange(
            &mut self.session.transport,
            &self.session.arena,
            &[0, crate::protocol::ins::YUBIKEY_RESET, 0, 0, 0],
        )?;
        expect_empty_success(reply, "YubiKey extension response")
    }
}

/// Yubico administrative extensions, from [`crate::Admin::yubikey`].
pub struct YubiKeyAdmin<'s, T: Transport>(pub(super) YubiKey<'s, T>);

impl<'s, T: Transport> Deref for YubiKeyAdmin<'s, T> {
    type Target = YubiKey<'s, T>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T: Transport> DerefMut for YubiKeyAdmin<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<T: Transport> YubiKeyAdmin<'_, T> {
    /// Move a private key to another slot (firmware 5.7+). This alters card state.
    pub fn move_key(&mut self, source: Slot, destination: Slot) -> Result<(), Error<T::Error>> {
        self.require(YubiKeyVersion(5, 7, 0))?;
        self.manage_key(destination.0, source.0)
    }
    /// Delete a private key from a slot (firmware 5.7+). This alters card state.
    pub fn delete_key(&mut self, slot: Slot) -> Result<(), Error<T::Error>> {
        self.require(YubiKeyVersion(5, 7, 0))?;
        self.manage_key(0xff, slot.0)
    }
    fn manage_key(&mut self, p1: u8, p2: u8) -> Result<(), Error<T::Error>> {
        let reply = exchange(
            &mut self.0.session.transport,
            &self.0.session.arena,
            &[0, crate::protocol::ins::YUBIKEY_MOVE_DELETE, p1, p2, 0],
        )?;
        expect_empty_success(reply, "YubiKey extension response")
    }
    /// Set PIN and PUK retry counts. Requires prior admin authentication and
    /// resets PIN state on the device. The transaction ends with a card reset.
    pub fn set_pin_retries(
        &mut self,
        pin: NonZeroU8,
        puk: NonZeroU8,
    ) -> Result<(), Error<T::Error>> {
        self.0.session.transport.require_reset();
        let reply = exchange(
            &mut self.0.session.transport,
            &self.0.session.arena,
            &[
                0,
                crate::protocol::ins::YUBIKEY_SET_RETRIES,
                pin.get(),
                puk.get(),
                0,
            ],
        )?;
        expect_empty_success(reply, "YubiKey extension response")
    }
    /// Change the YubiKey management key after administrator authentication.
    /// Temporary APDU buffers are cleared after transmission.
    pub fn set_management_key(
        &mut self,
        key: &ManagementKey,
        touch: ManagementTouchPolicy,
    ) -> Result<(), Error<T::Error>> {
        let code = key.algorithm().parameters().0;
        let key = key.bytes();
        let p2 = match touch {
            ManagementTouchPolicy::Never => 0xff,
            ManagementTouchPolicy::Always => 0xfe,
        };
        let session = &mut *self.0.session;
        let mut payload =
            SecretBuffer::new(&session.arena, 3 + key.len()).map_err(Error::SecureMemory)?;
        secure_append(&mut payload, &[code, 0x9b, key.len() as u8])?;
        secure_append(&mut payload, key)?;
        let reply = send_payload(
            &mut session.transport,
            &session.arena,
            crate::protocol::ins::YUBIKEY_SET_MANAGEMENT_KEY,
            0xff,
            p2,
            payload.expose(),
            session.extended_cmd_max,
        )?;
        expect_empty_success(reply, "YubiKey extension response")
    }
    /// Import an RSA CRT, NIST EC, Ed25519, or X25519 private key using the
    /// card's default PIN and touch policies.
    pub fn import_key(
        &mut self,
        slot: Slot,
        key: ImportedPrivateKey<'_>,
    ) -> Result<(), Error<T::Error>> {
        self.import_key_with_policy(slot, key, PinPolicy::Default, TouchPolicy::Default)
    }

    /// Import a private key with Yubico PIN and touch policy TLVs.
    pub fn import_key_with_policy(
        &mut self,
        slot: Slot,
        key: ImportedPrivateKey<'_>,
        pin_policy: PinPolicy,
        touch_policy: TouchPolicy,
    ) -> Result<(), Error<T::Error>> {
        if slot == Slot::ATTESTATION {
            return Err(Error::Unsupported("slot"));
        }
        if touch_policy == TouchPolicy::Cached {
            self.require(YubiKeyVersion(4, 3, 0))?;
        }
        if matches!(
            key,
            ImportedPrivateKey::Ed25519(_) | ImportedPrivateKey::X25519(_)
        ) {
            self.require(YubiKeyVersion(5, 7, 0))?;
        }
        // The largest RSA CRT import is five half-modulus components plus TLVs.
        let mut payload =
            SecretBuffer::new(&self.session.arena, 4096).map_err(Error::SecureMemory)?;
        let mut scalar = |algorithm, tag, s| append_scalar(&mut payload, algorithm, tag, s);
        let algorithm = match key {
            ImportedPrivateKey::Rsa {
                size,
                p,
                q,
                dp,
                dq,
                qinv,
            } => {
                let (code, bytes) = size.parameters();
                let half = bytes / 2;
                for (tag, part) in [(1, p), (2, q), (3, dp), (4, dq), (5, qinv)] {
                    let part = part.protected_bytes();
                    if part.is_empty() || part.len() > half {
                        return Err(Error::InvalidData("private key input"));
                    }
                    secure_append(&mut payload, &[tag])?;
                    secure_tlv_len(&mut payload, part.len())?;
                    secure_append(&mut payload, part)?;
                }
                code
            }
            ImportedPrivateKey::EcP256(s) => scalar(KeyAlgorithm::EcP256, 6, s)?,
            ImportedPrivateKey::EcP384(s) => scalar(KeyAlgorithm::EcP384, 6, s)?,
            ImportedPrivateKey::Ed25519(s) => scalar(KeyAlgorithm::Ed25519, 7, s)?,
            ImportedPrivateKey::X25519(s) => scalar(KeyAlgorithm::X25519, 8, s)?,
        };
        if pin_policy != PinPolicy::Default {
            secure_append(
                &mut payload,
                &[crate::protocol::tag::PIN_POLICY, 1, pin_policy.id()],
            )?;
        }
        if touch_policy != TouchPolicy::Default {
            secure_append(
                &mut payload,
                &[crate::protocol::tag::TOUCH_POLICY, 1, touch_policy.id()],
            )?;
        }
        let session = &mut *self.0.session;
        let reply = send_payload(
            &mut session.transport,
            &session.arena,
            crate::protocol::ins::YUBIKEY_IMPORT_KEY,
            algorithm,
            slot.0,
            payload.expose(),
            session.extended_cmd_max,
        )?;
        expect_empty_success(reply, "YubiKey extension response")
    }
    /// Generate with Yubico PIN and touch policies. Cached touch requires 4.3+.
    pub fn generate_key(
        &mut self,
        slot: Slot,
        algorithm: KeyAlgorithm,
        pin_policy: PinPolicy,
        touch_policy: TouchPolicy,
    ) -> Result<GeneratedPublicKey, Error<T::Error>> {
        if touch_policy == TouchPolicy::Cached {
            self.require(YubiKeyVersion(4, 3, 0))?;
        }
        self.session
            .generate_key_with_policy(slot, algorithm, Some(pin_policy), Some(touch_policy))
    }
}

/// Appends an EC or Curve25519 private scalar under its import tag.
fn append_scalar<E>(
    payload: &mut SecretBuffer,
    algorithm: KeyAlgorithm,
    tag: u8,
    scalar: ProtectedSlice<'_>,
) -> Result<u8, Error<E>> {
    let scalar = scalar.protected_bytes();
    if Some(scalar.len()) != algorithm.private_key_len() {
        return Err(Error::InvalidData("private key input"));
    }
    secure_append(payload, &[tag, scalar.len() as u8])?;
    secure_append(payload, scalar)?;
    Ok(algorithm.id())
}
