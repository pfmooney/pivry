// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A software PIV card: SELECT, GET/PUT DATA, VERIFY, CHANGE REFERENCE,
//! GENERAL AUTHENTICATE (signing, P-256 ECDH, management key) and GENERATE,
//! plus YubiKey version, serial, metadata, attestation, IMPORT and SET
//! MANAGEMENT KEY. Short APDUs with command chaining; reads have no access control.

use super::tlv;
use crate::{ManagementAlgorithm, ManagementKey, Slot, Status, Transport, admin, yubikey};
use buffers::{Arena, SecretBuffer};
use ed25519_dalek::Signer;
use p256::{
    ecdsa::{DerSignature, SigningKey, signature::hazmat::PrehashSigner},
    elliptic_curve::sec1::ToEncodedPoint,
};
use rsa::{
    BigUint, RsaPrivateKey,
    pkcs1::DecodeRsaPrivateKey,
    traits::{PrivateKeyParts, PublicKeyParts},
};
use std::{collections::HashMap, convert::Infallible, time::Duration};
use x509_cert::{
    Certificate, TbsCertificate, Version,
    der::{
        Encode,
        asn1::{BitString, GeneralizedTime},
        oid::ObjectIdentifier,
    },
    name::Name,
    serial_number::SerialNumber,
    spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned},
    time::{Time, Validity},
};

const RETRIES: u8 = 3;
const SERIAL: u32 = 12_345_678;

/// A software private key in a [`SimCard`] slot.
pub enum SimKey {
    P256(p256::SecretKey),
    P384(p384::SecretKey),
    Ed25519(ed25519_dalek::SigningKey),
    Rsa(Box<RsaPrivateKey>),
}

impl SimKey {
    /// A P-256 key from a nonzero seed below 0x80.
    pub fn p256(seed: u8) -> Self {
        Self::P256(p256::SecretKey::from_bytes(&[seed; 32].into()).expect("valid scalar"))
    }

    /// A P-384 key from a nonzero seed below 0x80.
    pub fn p384(seed: u8) -> Self {
        Self::P384(p384::SecretKey::from_bytes(&[seed; 48].into()).expect("valid scalar"))
    }

    pub fn ed25519(seed: u8) -> Self {
        Self::Ed25519(ed25519_dalek::SigningKey::from_bytes(&[seed; 32]))
    }

    /// The RSA-2048 fixture key; every RSA key is this one.
    pub fn rsa2048() -> Self {
        let key = RsaPrivateKey::from_pkcs1_pem(include_str!("rsa2048.pem")).expect("fixture key");
        Self::Rsa(Box::new(key))
    }

    /// Public key data objects, as GENERATE returns them.
    fn public(&self) -> Vec<u8> {
        match self {
            Self::P256(key) => tlv(0x86, key.public_key().to_encoded_point(false).as_bytes()),
            Self::P384(key) => tlv(0x86, key.public_key().to_encoded_point(false).as_bytes()),
            Self::Ed25519(key) => tlv(0x86, key.verifying_key().as_bytes()),
            Self::Rsa(key) => [
                tlv(0x81, &key.n().to_bytes_be()),
                tlv(0x82, &key.e().to_bytes_be()),
            ]
            .concat(),
        }
    }

    fn sign(&self, algorithm: u8, input: &[u8]) -> Option<Vec<u8>> {
        match (self, algorithm) {
            (Self::P256(key), 0x11) => {
                let signature: DerSignature = SigningKey::from(key).sign_prehash(input).ok()?;
                Some(signature.as_bytes().to_vec())
            }
            (Self::P384(key), 0x14) => {
                let signature: p384::ecdsa::DerSignature = p384::ecdsa::SigningKey::from(key)
                    .sign_prehash(input)
                    .ok()?;
                Some(signature.as_bytes().to_vec())
            }
            (Self::Ed25519(key), 0xe0) => Some(key.sign(input).to_bytes().to_vec()),
            (Self::Rsa(key), 0x07) if input.len() == key.size() => {
                let raw = BigUint::from_bytes_be(input).modpow(key.d(), key.n());
                let raw = raw.to_bytes_be();
                Some([vec![0; key.size() - raw.len()], raw].concat())
            }
            _ => None,
        }
    }

    fn ecdh(&self, algorithm: u8, point: &[u8]) -> Option<Vec<u8>> {
        let (Self::P256(key), 0x11) = (self, algorithm) else {
            return None;
        };
        let peer = p256::PublicKey::from_sec1_bytes(point).ok()?;
        let secret = p256::ecdh::diffie_hellman(key.to_nonzero_scalar(), peer.as_affine());
        Some(secret.raw_secret_bytes().to_vec())
    }

    /// A self-issued certificate for the key with subject `CN=sim-<slot>`
    /// and a placeholder signature.
    fn certificate(&self, slot: Slot) -> Vec<u8> {
        let spki = match self {
            Self::P256(key) => SubjectPublicKeyInfoOwned::from_key(key.public_key()),
            Self::P384(key) => SubjectPublicKeyInfoOwned::from_key(key.public_key()),
            Self::Rsa(key) => SubjectPublicKeyInfoOwned::from_key(key.to_public_key()),
            Self::Ed25519(key) => Ok(SubjectPublicKeyInfoOwned {
                algorithm: AlgorithmIdentifierOwned {
                    oid: ObjectIdentifier::new_unwrap("1.3.101.112"),
                    parameters: None,
                },
                subject_public_key: BitString::from_bytes(key.verifying_key().as_bytes())
                    .expect("bit string"),
            }),
        }
        .expect("public key");
        let name: Name = format!("CN=sim-{:02x}", slot.0).parse().expect("name");
        let algorithm = AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2"),
            parameters: None,
        };
        let time = |secs| {
            Time::GeneralTime(
                GeneralizedTime::from_unix_duration(Duration::from_secs(secs)).expect("time"),
            )
        };
        Certificate {
            tbs_certificate: TbsCertificate {
                version: Version::V3,
                serial_number: SerialNumber::new(&[1]).expect("serial"),
                signature: algorithm.clone(),
                issuer: name.clone(),
                validity: Validity {
                    not_before: time(1_700_000_000),
                    not_after: time(4_102_444_800),
                },
                subject: name,
                subject_public_key_info: spki,
                issuer_unique_id: None,
                subject_unique_id: None,
                extensions: None,
            },
            signature_algorithm: algorithm,
            signature: BitString::from_bytes(&[0]).expect("bit string"),
        }
        .to_der()
        .expect("certificate")
    }
}

/// A PIN or PUK and its retry counter.
struct Reference {
    padded: [u8; 8],
    retries: u8,
}

impl Reference {
    fn new(padded: &[u8; 8]) -> Self {
        Self {
            padded: *padded,
            retries: RETRIES,
        }
    }

    /// 63Cx with the remaining retries, or 6983 when blocked.
    fn status(&self) -> Status {
        match self.retries {
            0 => Status::AUTH_BLOCKED,
            n => Status::from_retries(n).expect("simulator retry count fits status"),
        }
    }

    fn check(&mut self, value: &[u8]) -> Result<(), Status> {
        if self.retries == 0 {
            return Err(Status::AUTH_BLOCKED);
        }
        if value != self.padded {
            self.retries -= 1;
            return Err(
                Status::from_retries(self.retries).expect("simulator retry count fits status")
            );
        }
        self.retries = RETRIES;
        Ok(())
    }
}

/// A YubiKey 5.7.1 in software, blank with factory PIN/PUK and a legacy
/// 3DES management key until written. Factory reset restores the 5.7 AES-192
/// management key. Keys in 9E work without the PIN; other slots need it. PIN and
/// management-key authentication persist across transactions until one
/// that required a reset ends ([`SimCard::end_transaction`]).
pub struct SimCard {
    arena: Arena,
    objects: HashMap<Vec<u8>, Vec<u8>>,
    keys: HashMap<u8, SimKey>,
    /// PIN and touch policy ids that GET METADATA reports for a key slot,
    /// and that GENERAL AUTHENTICATE honours for the PIN.
    policies: HashMap<u8, [u8; 2]>,
    pin: Reference,
    puk: Reference,
    admin: ManagementKey,
    seed: u8,
    yubikey: bool,
    version: [u8; 3],
    verified: bool,
    admin_verified: bool,
    challenge: Option<Vec<u8>>,
    chain: Vec<u8>,
    reset: bool,
    fail_pinfo_write: bool,
    pinfo_requires_pin: bool,
    // Header metadata only; never retain APDU payloads or PIN bytes.
    apdu_log: Vec<(u8, u8, u8)>,
}

impl Default for SimCard {
    fn default() -> Self {
        let arena = Arena::new().expect("arena");
        Self {
            objects: HashMap::new(),
            keys: HashMap::new(),
            policies: HashMap::new(),
            pin: Reference::new(yubikey::factory_pin(&arena).expect("PIN").padded()),
            puk: Reference::new(yubikey::factory_puk(&arena).expect("PUK").padded()),
            admin: yubikey::factory_management_key(&arena, ManagementAlgorithm::TripleDes)
                .expect("management key"),
            arena,
            seed: 0,
            yubikey: true,
            version: [5, 7, 1],
            verified: false,
            admin_verified: false,
            challenge: None,
            chain: Vec::new(),
            reset: false,
            fail_pinfo_write: false,
            pinfo_requires_pin: false,
            apdu_log: Vec::new(),
        }
    }
}

impl SimCard {
    pub fn new() -> Self {
        Self::default()
    }

    /// Instruction, P1, and P2 of transmitted APDUs, for policy tests.
    pub fn apdu_log(&self) -> &[(u8, u8, u8)] {
        &self.apdu_log
    }

    /// A card without the YubiKey extensions (instructions F0–FF).
    pub fn plain() -> Self {
        Self {
            yubikey: false,
            ..Self::default()
        }
    }

    /// Put `key` and its certificate in `slot`; returns the certificate.
    pub fn insert(&mut self, slot: Slot, key: SimKey) -> Vec<u8> {
        let der = key.certificate(slot);
        self.set_certificate(slot, &der);
        self.keys.insert(slot.0, key);
        der
    }

    /// Replace the certificate in `slot` with `der`, leaving its key alone.
    pub fn set_certificate(&mut self, slot: Slot, der: &[u8]) {
        let object = [tlv(0x70, der), vec![0x71, 1, 0]].concat();
        self.objects.insert(
            crate::object_id(slot.object().expect("key slot")).unwrap(),
            object,
        );
    }

    /// Delete the certificate in `slot`, leaving its key alone.
    pub fn remove_certificate(&mut self, slot: Slot) {
        self.objects
            .remove(&crate::object_id(slot.object().expect("key slot")).unwrap());
    }

    /// Report `pin` and `touch` in GET METADATA for `slot`, whose key
    /// metadata is otherwise unsupported, or 6A88 if the slot has no key.
    pub fn set_policy(&mut self, slot: Slot, pin: yubikey::PinPolicy, touch: yubikey::TouchPolicy) {
        self.policies.insert(slot.0, [pin.id(), touch.id()]);
    }

    /// The PIN and touch policy ids of `slot`'s key, set by GENERATE, IMPORT
    /// or [`Self::set_policy`].
    pub fn policy(&self, slot: Slot) -> Option<[u8; 2]> {
        self.policies.get(&slot.0).copied()
    }

    /// Report firmware `major.minor.patch` (default 5.7.1). Below 5.4.0,
    /// SET MANAGEMENT KEY accepts only 3DES. Nothing else depends on it.
    pub fn set_version(&mut self, major: u8, minor: u8, patch: u8) {
        self.version = [major, minor, patch];
    }

    pub fn pin_retries(&self) -> u8 {
        self.pin.retries
    }

    pub fn puk_retries(&self) -> u8 {
        self.puk.retries
    }

    /// Fail the next Printed Information write after key rotation, to test
    /// recovery when a management key changed but its saved copy did not.
    pub fn fail_next_pinfo_write(&mut self) {
        self.fail_pinfo_write = true;
    }

    /// Require PIN verification before reading Printed Information.
    pub fn protect_pinfo(&mut self) {
        self.pinfo_requires_pin = true;
    }

    /// End a transaction. One armed to reset ends with a card reset, which
    /// drops PIN and management-key authentication; returns whether it did.
    pub fn end_transaction(&mut self) -> bool {
        let reset = std::mem::take(&mut self.reset);
        if reset {
            self.verified = false;
            self.admin_verified = false;
        }
        reset
    }

    fn execute(&mut self, ins: u8, p1: u8, p2: u8, data: &[u8]) -> Result<Vec<u8>, Status> {
        if ins >= 0xf0 && !self.yubikey {
            return Err(Status::INS_NOT_SUPPORTED);
        }
        match ins {
            0xa4 => Ok(Vec::new()),
            0xcb => {
                let (_, id, _) = crate::tlv(data).ok_or(Status::INCORRECT_DATA)?;
                if id == [0x5f, 0xc1, 0x09] && self.pinfo_requires_pin && !self.verified {
                    return Err(Status::SECURITY_STATUS_NOT_SATISFIED);
                }
                let object = self.objects.get(id).ok_or(Status::NOT_FOUND)?;
                Ok(tlv(0x53, object))
            }
            0xdb => {
                self.require_admin()?;
                let (_, id, rest) = crate::tlv(data).ok_or(Status::INCORRECT_DATA)?;
                if id == [0x5f, 0xc1, 0x09] && std::mem::take(&mut self.fail_pinfo_write) {
                    return Err(Status::INCORRECT_DATA);
                }
                let (_, object, _) = crate::tlv(rest).ok_or(Status::INCORRECT_DATA)?;
                if object.is_empty() {
                    self.objects.remove(id);
                } else {
                    self.objects.insert(id.to_vec(), object.to_vec());
                }
                Ok(Vec::new())
            }
            0x20 if p2 == 0x80 => match (p1, data) {
                (0xff, _) => {
                    self.verified = false;
                    Ok(Vec::new())
                }
                (_, []) if self.verified => Ok(Vec::new()),
                (_, []) => Err(self.pin.status()),
                _ => {
                    self.pin.check(data)?;
                    self.verified = true;
                    Ok(Vec::new())
                }
            },
            0x24 if data.len() == 16 => {
                let reference = match p2 {
                    0x80 => &mut self.pin,
                    0x81 => &mut self.puk,
                    _ => return Err(Status::REFERENCED_DATA_NOT_FOUND),
                };
                reference.check(&data[..8])?;
                reference.padded.copy_from_slice(&data[8..]);
                Ok(Vec::new())
            }
            0x2c if p2 == 0x80 && data.len() == 16 => {
                self.puk.check(&data[..8])?;
                self.pin = Reference::new(data[8..].try_into().expect("eight-byte PIN"));
                Ok(Vec::new())
            }
            0x87 if p2 == 0x9b => self.authenticate_admin(p1, data),
            0x87 => self.general_authenticate(p1, p2, data),
            0x47 => self.generate(p2, data),
            0xfe => self.import(p1, p2, data),
            0xfd => Ok(self.version.to_vec()),
            0xf8 => Ok(SERIAL.to_be_bytes().to_vec()),
            0xf7 if p2 == 0x9b => Ok(vec![1, 1, self.admin.algorithm().parameters().0]),
            0xf7 => match self.policies.get(&p2) {
                Some(&[pin, touch]) => Ok(vec![2, 2, pin, touch]),
                // As on a YubiKey, an empty key slot is reported absent.
                None if Slot(p2).object().is_some() && !self.keys.contains_key(&p2) => {
                    Err(Status::REFERENCED_DATA_NOT_FOUND)
                }
                None => Err(Status::INS_NOT_SUPPORTED),
            },
            0xf9 => {
                let key = self
                    .keys
                    .get(&p1)
                    .ok_or(Status::REFERENCED_DATA_NOT_FOUND)?;
                Ok(key.certificate(Slot(p1)))
            }
            0xff => {
                self.require_admin()?;
                let algorithm = data
                    .first()
                    .and_then(|id| ManagementAlgorithm::try_from(*id).ok())
                    .ok_or(Status::INCORRECT_DATA)?;
                if algorithm != ManagementAlgorithm::TripleDes && self.version < [5, 4, 0] {
                    return Err(Status::INCORRECT_DATA);
                }
                let key = data.get(3..).ok_or(Status::INCORRECT_DATA)?;
                self.admin = SecretBuffer::copy_from(&self.arena, key)
                    .ok()
                    .and_then(|key| ManagementKey::from_buffer(algorithm, key).ok())
                    .ok_or(Status::INCORRECT_DATA)?;
                Ok(Vec::new())
            }
            0xfb if self.pin.retries == 0 && self.puk.retries == 0 => {
                self.objects.clear();
                self.keys.clear();
                self.policies.clear();
                self.pin = Reference::new(yubikey::factory_pin(&self.arena).expect("PIN").padded());
                self.puk = Reference::new(yubikey::factory_puk(&self.arena).expect("PUK").padded());
                self.admin =
                    yubikey::factory_management_key(&self.arena, ManagementAlgorithm::Aes192)
                        .expect("management key");
                self.seed = 0;
                self.verified = false;
                self.admin_verified = false;
                self.challenge = None;
                self.fail_pinfo_write = false;
                self.pinfo_requires_pin = false;
                self.chain.clear();
                self.reset = true;
                Ok(Vec::new())
            }
            0xfb => Err(Status::SECURITY_STATUS_NOT_SATISFIED),
            _ => Err(Status::INS_NOT_SUPPORTED),
        }
    }

    fn require_admin(&self) -> Result<(), Status> {
        match self.admin_verified {
            true => Ok(()),
            false => Err(Status::SECURITY_STATUS_NOT_SATISFIED),
        }
    }

    /// Dynamic authentication template (7C) contents: one tag and value
    /// after an optional empty response tag 82.
    fn template(data: &[u8]) -> Result<(u32, &[u8]), Status> {
        let (_, mut body, _) = crate::tlv(data).ok_or(Status::INCORRECT_DATA)?;
        if body.starts_with(&[0x82, 0]) {
            body = &body[2..];
        }
        let (tag, value, _) = crate::tlv(body).ok_or(Status::INCORRECT_DATA)?;
        Ok((tag, value))
    }

    fn authenticate_admin(&mut self, algorithm: u8, data: &[u8]) -> Result<Vec<u8>, Status> {
        let key_algorithm = self.admin.algorithm();
        if algorithm != key_algorithm.parameters().0 {
            return Err(Status::INCORRECT_DATA);
        }
        match Self::template(data)? {
            (0x81, []) => {
                let block = if key_algorithm == ManagementAlgorithm::TripleDes {
                    8
                } else {
                    16
                };
                let challenge = vec![0x5a; block];
                let reply = tlv(0x7c, &tlv(0x81, &challenge));
                self.challenge = Some(challenge);
                Ok(reply)
            }
            (0x82, response) => {
                let expected = self.challenge.take().and_then(|challenge| {
                    admin::encrypt_challenge(
                        &self.arena,
                        key_algorithm,
                        self.admin.bytes(),
                        &challenge,
                    )
                });
                if expected.is_none_or(|expected| expected.expose() != response) {
                    return Err(Status::SECURITY_STATUS_NOT_SATISFIED);
                }
                self.admin_verified = true;
                Ok(Vec::new())
            }
            _ => Err(Status::INCORRECT_DATA),
        }
    }

    fn general_authenticate(
        &mut self,
        algorithm: u8,
        slot: u8,
        data: &[u8],
    ) -> Result<Vec<u8>, Status> {
        let key = self
            .keys
            .get(&slot)
            .ok_or(Status::REFERENCED_DATA_NOT_FOUND)?;
        let needs_pin = match self.policies.get(&slot) {
            Some([pin, _]) => *pin != yubikey::PinPolicy::Never.id(),
            None => slot != Slot::CARD_AUTHENTICATION.0,
        };
        if needs_pin && !self.verified {
            return Err(Status::SECURITY_STATUS_NOT_SATISFIED);
        }
        let output = match Self::template(data)? {
            (0x81, input) => key.sign(algorithm, input),
            (0x85, point) => key.ecdh(algorithm, point),
            _ => None,
        };
        Ok(tlv(
            0x7c,
            &tlv(0x82, &output.ok_or(Status::INCORRECT_DATA)?),
        ))
    }

    fn generate(&mut self, slot: u8, data: &[u8]) -> Result<Vec<u8>, Status> {
        self.require_admin()?;
        let (_, template, _) = crate::tlv(data).ok_or(Status::INCORRECT_DATA)?;
        let Some((0x80, &[algorithm], policies)) = crate::tlv(template) else {
            return Err(Status::INCORRECT_DATA);
        };
        self.seed += 1;
        let curve25519 = self.version >= [5, 7, 0];
        let key = match algorithm {
            0x11 => SimKey::p256(self.seed),
            0x14 => SimKey::p384(self.seed),
            0xe0 if curve25519 => SimKey::ed25519(self.seed),
            0x07 => SimKey::rsa2048(),
            _ => return Err(Status::INCORRECT_DATA),
        };
        let public = [&[0x7f][..], &tlv(0x49, &key.public())].concat();
        self.store(slot, key, policies)?;
        Ok(public)
    }

    /// YubiKey IMPORT ASYMMETRIC KEY: private key TLVs for `algorithm`,
    /// then optional policies. RSA CRT values must agree with p and q.
    fn import(&mut self, algorithm: u8, slot: u8, data: &[u8]) -> Result<Vec<u8>, Status> {
        self.require_admin()?;
        let curve25519 = self.version >= [5, 7, 0];
        let tags = match algorithm {
            0x07 | 0x05 | 0x16 => 1..=5,
            0x11 | 0x14 => 6..=6,
            0xe0 if curve25519 => 7..=7,
            _ => return Err(Status::INCORRECT_DATA),
        };
        let mut values = Vec::new();
        let mut rest = data;
        for expected in tags {
            let (_, value, next) = crate::tlv(rest)
                .filter(|(tag, ..)| *tag == expected)
                .ok_or(Status::INCORRECT_DATA)?;
            values.push(value);
            rest = next;
        }
        let int = |bytes: &[u8]| BigUint::from_bytes_be(bytes);
        let key = match (algorithm, &values[..]) {
            (0x11, [s]) => p256::SecretKey::from_slice(s).ok().map(SimKey::P256),
            (0x14, [s]) => p384::SecretKey::from_slice(s).ok().map(SimKey::P384),
            (0xe0, [s]) => <[u8; 32]>::try_from(*s)
                .ok()
                .map(|s| SimKey::Ed25519(ed25519_dalek::SigningKey::from_bytes(&s))),
            (_, [p, q, dp, dq, qinv]) => {
                RsaPrivateKey::from_p_q(int(p), int(q), BigUint::from(65_537u32))
                    .ok()
                    .filter(|key| {
                        key.dp() == Some(&int(dp))
                            && key.dq() == Some(&int(dq))
                            && key.crt_coefficient() == Some(int(qinv))
                    })
                    .map(|key| SimKey::Rsa(Box::new(key)))
            }
            _ => None,
        };
        self.store(slot, key.ok_or(Status::INCORRECT_DATA)?, rest)?;
        Ok(Vec::new())
    }

    /// Put `key` in `slot` with the PIN (AA) and touch (AB) policies in
    /// `tlvs`, or the slot's defaults: no PIN for 9E, once elsewhere, and
    /// no touch.
    fn store(&mut self, slot: u8, key: SimKey, mut tlvs: &[u8]) -> Result<(), Status> {
        let pin = match slot {
            0x9e => yubikey::PinPolicy::Never,
            _ => yubikey::PinPolicy::Once,
        };
        let mut policy = [pin.id(), yubikey::TouchPolicy::Never.id()];
        while !tlvs.is_empty() {
            let (tag, value, rest) = crate::tlv(tlvs).ok_or(Status::INCORRECT_DATA)?;
            match (tag, value) {
                (0xaa, [id]) => policy[0] = *id,
                (0xab, [id]) => policy[1] = *id,
                _ => return Err(Status::INCORRECT_DATA),
            }
            tlvs = rest;
        }
        self.keys.insert(slot, key);
        self.policies.insert(slot, policy);
        Ok(())
    }
}

impl Transport for SimCard {
    type Error = Infallible;
    fn transmit(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, Self::Error> {
        if command.len() >= 4 {
            self.apdu_log.push((command[1], command[2], command[3]));
        }
        let data = match command {
            [_, _, _, _] => Ok(&[][..]),
            [_, _, _, _, lc, rest @ ..] => rest.get(..usize::from(*lc)).ok_or(Status::WRONG_LENGTH),
            _ => Err(Status::WRONG_LENGTH),
        };
        let reply = if let Ok(data) = data {
            if command[0] & 0x10 != 0 {
                self.chain.extend_from_slice(data);
                Ok(Vec::new())
            } else {
                let mut data = data.to_vec();
                if !self.chain.is_empty() {
                    data = [std::mem::take(&mut self.chain), data].concat();
                }
                self.execute(command[1], command[2], command[3], &data)
            }
        } else {
            Err(Status::WRONG_LENGTH)
        };
        let (body, status) = match reply {
            Ok(body) => (body, Status::SUCCESS),
            Err(status) => (Vec::new(), status),
        };
        let len = body.len() + 2;
        response[..body.len()].copy_from_slice(&body);
        response[body.len()..len].copy_from_slice(&status.0.to_be_bytes());
        Ok(len)
    }
    fn require_reset(&mut self) {
        self.reset = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_lc_returns_status_instead_of_panicking() {
        let mut card = SimCard::new();
        let mut response = [0; 16];
        let len = card
            .transmit(&[0, 0x20, 0, 0x80, 8, 1], &mut response)
            .unwrap();
        assert_eq!(
            &response[..len],
            &u16::from(Status::WRONG_LENGTH).to_be_bytes()
        );
    }
}
