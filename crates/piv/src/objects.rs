// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Codecs for PIV data objects. Values here exclude the outer GET DATA tag 53.

use super::{
    Admin, Error, INITIAL_OBJECT_HEAP_CAPACITY, ObjectReadSizing, PrintedInformation,
    SHORT_APDU_REPLY_CAPACITY, Session, Status, Transport, object_id, secure_append,
    secure_tlv_len, tlv_len_size,
};
use super::{Fascn, put_tlv_len, tlv};
use crate::apdu::{exchange_into_with_sizing, expect_empty_success, guarded_command, send_payload};
use crate::pinfo;
use crate::protocol::{ins, object, tag};
use buffers::{
    ByteView, HeapBuffer, ProtectedSlice, ProtectedView, ProtectedWriter, ReceiveBuffer,
    SecretBuffer,
};
use std::fmt;
use std::io::Read;

#[derive(Debug)]
#[non_exhaustive]
pub enum ObjectFormatError {
    InvalidData,
    UnsupportedVersion,
    Memory(std::io::Error),
}
impl std::fmt::Display for ObjectFormatError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidData => f.write_str("invalid PIV object data"),
            Self::UnsupportedVersion => f.write_str("unsupported PIV object version"),
            Self::Memory(error) => write!(f, "PIV object secure memory: {error}"),
        }
    }
}
impl std::error::Error for ObjectFormatError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Memory(error) => Some(error),
            _ => None,
        }
    }
}

mod chuid_tag {
    pub const BUFFER_LENGTH: u8 = 0xee;
    pub const FASCN: u8 = 0x30;
    pub const ORGANIZATION_ID: u8 = 0x32;
    pub const DUNS: u8 = 0x33;
    pub const GUID: u8 = 0x34;
    pub const EXPIRY: u8 = 0x35;
    pub const CARDHOLDER_UUID: u8 = 0x36;
    pub const AUTHENTICATION_KEY_MAP: u8 = 0x3d;
    pub const SIGNATURE: u8 = 0x3e;
    pub const LRC: u8 = 0xfe;
}

mod ccc_tag {
    pub const CARD_ID: u8 = 0xf0;
    pub const CONTAINER_VERSION: u8 = 0xf1;
    pub const GRAMMAR_VERSION: u8 = 0xf2;
    pub const APPLICATION_CARDURL: u8 = 0xf3;
    pub const PKCS15: u8 = 0xf4;
    pub const DATA_MODEL: u8 = 0xf5;
    pub const ACCESS_RULES: u8 = 0xf6;
    pub const CARD_APDUS: u8 = 0xf7;
    pub const REDIRECTION: u8 = 0xfa;
    pub const CAPABILITY_TUPLES: u8 = 0xfb;
    pub const STATUS_TUPLES: u8 = 0xfc;
    pub const NEXT_CCC: u8 = 0xfd;
    pub const LRC: u8 = 0xfe;
}

fn field(out: &mut Vec<u8>, tag: u8, value: &[u8]) {
    out.push(tag);
    put_tlv_len(out, value.len());
    out.extend_from_slice(value);
}

fn optional_field(out: &mut Vec<u8>, tag: u8, value: &Option<Vec<u8>>) {
    if let Some(value) = value {
        field(out, tag, value);
    }
}

/// Card Holder Unique Identifier. The FASC-N is validated as ISO 7811 BCD;
/// the CMS signature is retained as encoded bytes and is not authenticated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chuid {
    pub guid: Guid,
    pub buffer_length: Option<u16>,        // EE
    pub fascn: Option<Vec<u8>>,            // 30
    pub organization_id: Option<Vec<u8>>,  // 32
    pub duns: Option<Vec<u8>>,             // 33
    pub expiry: Option<Vec<u8>>,           // 35
    pub cardholder_uuid: Option<[u8; 16]>, // 36
    /// DER CMS ContentInfo, or None for the compulsory empty 3E tag.
    pub signature: Option<Vec<u8>>,
    /// Deprecated authentication key map (3D), preserved if present.
    pub authentication_key_map: Option<Vec<u8>>,
    /// Optional CHUID LRC (FE), preserved if present.
    pub lrc: Option<Vec<u8>>,
}

impl Chuid {
    pub fn new(guid: Guid) -> Self {
        Self {
            guid,
            buffer_length: None,
            fascn: None,
            organization_id: None,
            duns: None,
            expiry: None,
            cardholder_uuid: None,
            signature: None,
            authentication_key_map: None,
            lrc: None,
        }
    }

    pub fn decode(mut data: &[u8]) -> Result<Self, ObjectFormatError> {
        let mut result = Self::new(Guid([0; 16]));
        let mut seen = [false; 256];
        while !data.is_empty() {
            let (tag, value, rest) = tlv(data).ok_or(ObjectFormatError::InvalidData)?;
            let index = usize::try_from(tag).map_err(|_| ObjectFormatError::InvalidData)?;
            if index >= seen.len() || seen[index] {
                return Err(ObjectFormatError::InvalidData);
            }
            seen[index] = true;
            match tag as u8 {
                chuid_tag::BUFFER_LENGTH if value.len() == 2 => {
                    result.buffer_length = Some(u16::from_be_bytes([value[0], value[1]]));
                }
                chuid_tag::FASCN => {
                    Fascn::decode(value)?;
                    result.fascn = Some(value.to_vec());
                }
                chuid_tag::ORGANIZATION_ID => result.organization_id = Some(value.to_vec()),
                chuid_tag::DUNS => result.duns = Some(value.to_vec()),
                chuid_tag::GUID if value.len() == 16 => {
                    result.guid = Guid(value.try_into().expect("checked length"));
                }
                chuid_tag::EXPIRY => result.expiry = Some(value.to_vec()),
                chuid_tag::CARDHOLDER_UUID if value.len() == 16 => {
                    result.cardholder_uuid = Some(value.try_into().expect("checked length"));
                }
                chuid_tag::AUTHENTICATION_KEY_MAP => {
                    result.authentication_key_map = Some(value.to_vec())
                }
                chuid_tag::SIGNATURE => {
                    if !value.is_empty() {
                        let (outer, _, trailing) =
                            tlv(value).ok_or(ObjectFormatError::InvalidData)?;
                        if outer != 0x30 || !trailing.is_empty() {
                            return Err(ObjectFormatError::InvalidData);
                        }
                        result.signature = Some(value.to_vec());
                    }
                }
                chuid_tag::LRC => result.lrc = Some(value.to_vec()),
                _ => return Err(ObjectFormatError::InvalidData),
            }
            data = rest;
        }
        if !seen[chuid_tag::GUID as usize] {
            return Err(ObjectFormatError::InvalidData);
        }
        Ok(result)
    }

    pub fn encode(&self) -> Result<Vec<u8>, ObjectFormatError> {
        if let Some(fascn) = &self.fascn {
            Fascn::decode(fascn)?;
        }
        if [
            &self.fascn,
            &self.organization_id,
            &self.duns,
            &self.expiry,
            &self.signature,
            &self.authentication_key_map,
            &self.lrc,
        ]
        .iter()
        .any(|value| {
            value
                .as_ref()
                .is_some_and(|bytes| bytes.len() > u16::MAX as usize)
        }) {
            return Err(ObjectFormatError::InvalidData);
        }
        let mut out = Vec::new();
        if let Some(length) = self.buffer_length {
            field(&mut out, chuid_tag::BUFFER_LENGTH, &length.to_be_bytes());
        }
        optional_field(&mut out, chuid_tag::FASCN, &self.fascn);
        optional_field(&mut out, chuid_tag::ORGANIZATION_ID, &self.organization_id);
        optional_field(&mut out, chuid_tag::DUNS, &self.duns);
        field(&mut out, chuid_tag::GUID, &self.guid.0);
        optional_field(&mut out, chuid_tag::EXPIRY, &self.expiry);
        if let Some(uuid) = self.cardholder_uuid {
            field(&mut out, chuid_tag::CARDHOLDER_UUID, &uuid);
        }
        optional_field(
            &mut out,
            chuid_tag::AUTHENTICATION_KEY_MAP,
            &self.authentication_key_map,
        );
        if let Some(signature) = &self.signature {
            let (outer, _, trailing) = tlv(signature).ok_or(ObjectFormatError::InvalidData)?;
            if outer != 0x30 || !trailing.is_empty() {
                return Err(ObjectFormatError::InvalidData);
            }
            field(&mut out, chuid_tag::SIGNATURE, signature);
        } else {
            field(&mut out, chuid_tag::SIGNATURE, &[]);
        }
        optional_field(&mut out, chuid_tag::LRC, &self.lrc);
        Ok(out)
    }

    pub fn parsed_fascn(&self) -> Result<Option<Fascn>, ObjectFormatError> {
        self.fascn.as_deref().map(Fascn::decode).transpose()
    }

    pub fn set_fascn(&mut self, fascn: &Fascn) -> Result<(), ObjectFormatError> {
        self.fascn = Some(fascn.encode()?);
        Ok(())
    }
}

/// Card Capability Container. F8 and F9 are not defined by the C codec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardCapability {
    pub card_id: Option<Vec<u8>>,             // F0, at most 21 bytes
    pub container_version: u8,                // F1
    pub grammar_version: u8,                  // F2
    pub application_cardurl: Option<Vec<u8>>, // F3
    pub pkcs15: Option<Vec<u8>>,              // F4, empty or one byte
    pub data_model: Option<u8>,               // F5
    pub access_rules: Option<Vec<u8>>,        // F6
    pub card_apdus: Option<Vec<u8>>,          // F7, empty or six bytes
    pub redirection: Option<Vec<u8>>,         // FA
    pub capability_tuples: Option<Vec<u8>>,   // FB
    pub status_tuples: Option<Vec<u8>>,       // FC
    pub next_ccc: Option<Vec<u8>>,            // FD
    pub lrc: Option<Vec<u8>>,                 // FE, empty or one byte
}

impl Default for CardCapability {
    fn default() -> Self {
        Self {
            card_id: Some(vec![0xa0, 0, 0, 1, 0x16, 0xff, 2]),
            container_version: 0x21,
            grammar_version: 0x21,
            application_cardurl: None,
            pkcs15: None,
            data_model: Some(0x10),
            access_rules: None,
            card_apdus: None,
            redirection: None,
            capability_tuples: None,
            status_tuples: None,
            next_ccc: None,
            lrc: None,
        }
    }
}

impl CardCapability {
    fn check(&self) -> Result<(), ObjectFormatError> {
        if self.container_version >> 4 > 2 || self.grammar_version >> 4 > 2 {
            return Err(ObjectFormatError::UnsupportedVersion);
        }
        if self.card_id.as_ref().is_some_and(|id| id.len() > 21) {
            return Err(ObjectFormatError::InvalidData);
        }
        if self.pkcs15.as_ref().is_some_and(|value| value.len() > 1)
            || self
                .card_apdus
                .as_ref()
                .is_some_and(|value| !value.is_empty() && value.len() != 6)
            || self.lrc.as_ref().is_some_and(|value| value.len() > 1)
        {
            return Err(ObjectFormatError::InvalidData);
        }
        if [
            &self.application_cardurl,
            &self.access_rules,
            &self.redirection,
            &self.capability_tuples,
            &self.status_tuples,
            &self.next_ccc,
        ]
        .iter()
        .any(|value| {
            value
                .as_ref()
                .is_some_and(|bytes| bytes.len() > u16::MAX as usize)
        }) {
            return Err(ObjectFormatError::InvalidData);
        }
        Ok(())
    }

    pub fn decode(mut data: &[u8]) -> Result<Self, ObjectFormatError> {
        let mut result = Self {
            card_id: None,
            data_model: None,
            ..Self::default()
        };
        let mut seen = [false; 256];
        while !data.is_empty() {
            let (tag, value, rest) = tlv(data).ok_or(ObjectFormatError::InvalidData)?;
            let index = usize::try_from(tag).map_err(|_| ObjectFormatError::InvalidData)?;
            if index >= seen.len() || seen[index] {
                return Err(ObjectFormatError::InvalidData);
            }
            seen[index] = true;
            match tag as u8 {
                ccc_tag::CARD_ID if value.len() <= 21 => result.card_id = Some(value.to_vec()),
                ccc_tag::CONTAINER_VERSION if value.len() == 1 => {
                    result.container_version = value[0]
                }
                ccc_tag::GRAMMAR_VERSION if value.len() == 1 => result.grammar_version = value[0],
                ccc_tag::APPLICATION_CARDURL => result.application_cardurl = Some(value.to_vec()),
                ccc_tag::PKCS15 if value.len() <= 1 => result.pkcs15 = Some(value.to_vec()),
                ccc_tag::DATA_MODEL if value.len() == 1 => result.data_model = Some(value[0]),
                ccc_tag::ACCESS_RULES => result.access_rules = Some(value.to_vec()),
                ccc_tag::CARD_APDUS if value.is_empty() || value.len() == 6 => {
                    result.card_apdus = Some(value.to_vec());
                }
                ccc_tag::REDIRECTION => result.redirection = Some(value.to_vec()),
                ccc_tag::CAPABILITY_TUPLES => result.capability_tuples = Some(value.to_vec()),
                ccc_tag::STATUS_TUPLES => result.status_tuples = Some(value.to_vec()),
                ccc_tag::NEXT_CCC => result.next_ccc = Some(value.to_vec()),
                ccc_tag::LRC if value.len() <= 1 => result.lrc = Some(value.to_vec()),
                _ => return Err(ObjectFormatError::InvalidData),
            }
            data = rest;
        }
        if !seen[ccc_tag::CONTAINER_VERSION as usize] || !seen[ccc_tag::GRAMMAR_VERSION as usize] {
            return Err(ObjectFormatError::InvalidData);
        }
        result.check()?;
        Ok(result)
    }

    pub fn encode(&self) -> Result<Vec<u8>, ObjectFormatError> {
        self.check()?;
        let mut out = Vec::new();
        optional_field(&mut out, ccc_tag::CARD_ID, &self.card_id);
        field(
            &mut out,
            ccc_tag::CONTAINER_VERSION,
            &[self.container_version],
        );
        field(&mut out, ccc_tag::GRAMMAR_VERSION, &[self.grammar_version]);
        optional_field(
            &mut out,
            ccc_tag::APPLICATION_CARDURL,
            &self.application_cardurl,
        );
        optional_field(&mut out, ccc_tag::PKCS15, &self.pkcs15);
        if let Some(value) = self.data_model {
            field(&mut out, ccc_tag::DATA_MODEL, &[value]);
        }
        optional_field(&mut out, ccc_tag::ACCESS_RULES, &self.access_rules);
        optional_field(&mut out, ccc_tag::CARD_APDUS, &self.card_apdus);
        optional_field(&mut out, ccc_tag::REDIRECTION, &self.redirection);
        optional_field(
            &mut out,
            ccc_tag::CAPABILITY_TUPLES,
            &self.capability_tuples,
        );
        optional_field(&mut out, ccc_tag::STATUS_TUPLES, &self.status_tuples);
        optional_field(&mut out, ccc_tag::NEXT_CCC, &self.next_ccc);
        optional_field(&mut out, ccc_tag::LRC, &self.lrc);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chuid_preserves_optional_fields_and_empty_signature() {
        let mut chuid = Chuid::new(Guid([0x42; 16]));
        chuid.buffer_length = Some(512);
        chuid.fascn = Some(vec![0; 25]);
        chuid.organization_id = Some(vec![1, 2]);
        chuid.duns = Some(vec![3, 4]);
        chuid.expiry = Some(b"20300101".to_vec());
        chuid.cardholder_uuid = Some([0x55; 16]);
        let encoded = chuid.encode().unwrap();
        assert!(encoded.ends_with(&[0x3e, 0]));
        assert_eq!(Chuid::decode(&encoded).unwrap(), chuid);
    }

    #[test]
    fn chuid_rejects_malformed_fixed_fields_and_duplicate_guid() {
        for data in [
            vec![0x34, 15, 0],
            vec![0x34, 1, 0],
            vec![0x34, 16]
                .into_iter()
                .chain([0; 16])
                .chain([0x34, 16])
                .chain([0; 16])
                .collect(),
        ] {
            assert!(matches!(
                Chuid::decode(&data),
                Err(ObjectFormatError::InvalidData)
            ));
        }
    }

    #[test]
    fn cardcap_round_trip_and_rejects_bad_versions_and_lengths() {
        let mut cap = CardCapability {
            card_apdus: Some(vec![1, 2, 3, 4, 5, 6]),
            capability_tuples: Some(vec![0xaa; 140]),
            lrc: Some(vec![0]),
            ..Default::default()
        };
        let encoded = cap.encode().unwrap();
        assert_eq!(CardCapability::decode(&encoded).unwrap(), cap);
        cap.pkcs15 = Some(Vec::new());
        cap.card_apdus = Some(Vec::new());
        cap.lrc = Some(Vec::new());
        assert_eq!(CardCapability::decode(&cap.encode().unwrap()).unwrap(), cap);
        for data in [
            vec![0xf1, 1, 0x21],
            vec![0xf1, 1, 0x31, 0xf2, 1, 0x21],
            vec![0xf1, 1, 0x21, 0xf2, 1, 0x21, 0xf7, 5, 1, 2, 3, 4, 5],
            vec![0xf1, 1, 0x21, 0xf2, 1, 0x21, 0xfe, 2, 1, 2],
        ] {
            assert!(CardCapability::decode(&data).is_err());
        }
    }
}

/// A PIV card GUID.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Guid(pub [u8; 16]);

/// Preferred authentication method advertised by the PIV discovery object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthenticationMethod {
    ApplicationPin,
    GlobalPin,
    OnCardComparison,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Discovery {
    pub application_pin: bool,
    pub global_pin: bool,
    pub on_card_comparison: bool,
    pub virtual_contact_interface: bool,
    pub preferred: Option<AuthenticationMethod>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyHistory {
    pub on_card: u8,
    pub off_card: u8,
    pub off_card_url: Option<String>,
}

/// Certificate-bearing PIV key slot (9A, 9C, 9D, 9E, F9, or retired 82–95).
///
/// Displays as two uppercase hex digits. Parses, ignoring case, from two hex
/// digits with optional `0x`, a [`Slot::name`] with or without its `piv-`
/// prefix, or `signature`; only key slots are accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Slot(pub(crate) u8);
impl Slot {
    pub const AUTHENTICATION: Self = Self(0x9a);
    pub const SIGNATURE: Self = Self(0x9c);
    pub const KEY_MANAGEMENT: Self = Self(0x9d);
    pub const CARD_AUTHENTICATION: Self = Self(0x9e);
    pub const ATTESTATION: Self = Self(0xf9);

    /// 9A, 9C, 9D and 9E.
    pub const STANDARD: [Self; 4] = [Self(0x9a), Self(0x9c), Self(0x9d), Self(0x9e)];

    /// Retired slots 82 to 95, in order.
    pub fn retired() -> impl Iterator<Item = Self> {
        (0x82..=0x95).map(Self)
    }

    /// 1 for 82 through 20 for 95, as key history counts them.
    pub fn retired_index(self) -> Option<u8> {
        (0x82..=0x95).contains(&self.0).then(|| self.0 - 0x81)
    }

    /// Holds a key that may sign: every key slot but attestation (F9).
    pub fn is_signing(self) -> bool {
        self != Self::ATTESTATION
    }

    /// APDU slot identifier.
    pub const fn id(self) -> u8 {
        self.0
    }

    /// One of the key slots listed above.
    pub fn is_key(self) -> bool {
        self.object().is_some()
    }

    /// pivy-style name, such as `piv-auth` or `piv-retired-3`.
    pub fn name(self) -> Option<&'static str> {
        SLOT_NAMES
            .iter()
            .find(|(slot, _)| *slot == self)
            .map(|(_, name)| *name)
    }

    pub(crate) fn object(self) -> Option<u32> {
        if self.0 == 0xf9 {
            return Some(0x5f_ff_01);
        }
        let n = match self.0 {
            0x9a => 0x05,
            0x9c => 0x0a,
            0x9d => 0x0b,
            0x9e => 0x01,
            0x82..=0x95 => 0x0d + self.0 - 0x82,
            _ => return None,
        };
        Some(0x5f_c1_00 | u32::from(n))
    }
}

impl TryFrom<u8> for Slot {
    type Error = ParseSlotError;

    fn try_from(id: u8) -> Result<Self, Self::Error> {
        let slot = Self(id);
        slot.is_key().then_some(slot).ok_or(ParseSlotError)
    }
}

impl From<Slot> for u8 {
    fn from(slot: Slot) -> Self {
        slot.id()
    }
}

const SLOT_NAMES: [(Slot, &str); 25] = [
    (Slot::AUTHENTICATION, "piv-auth"),
    (Slot::SIGNATURE, "piv-sign"),
    (Slot::KEY_MANAGEMENT, "piv-key-mgmt"),
    (Slot::CARD_AUTHENTICATION, "piv-card-auth"),
    (Slot::ATTESTATION, "piv-attestation"),
    (Slot(0x82), "piv-retired-1"),
    (Slot(0x83), "piv-retired-2"),
    (Slot(0x84), "piv-retired-3"),
    (Slot(0x85), "piv-retired-4"),
    (Slot(0x86), "piv-retired-5"),
    (Slot(0x87), "piv-retired-6"),
    (Slot(0x88), "piv-retired-7"),
    (Slot(0x89), "piv-retired-8"),
    (Slot(0x8a), "piv-retired-9"),
    (Slot(0x8b), "piv-retired-10"),
    (Slot(0x8c), "piv-retired-11"),
    (Slot(0x8d), "piv-retired-12"),
    (Slot(0x8e), "piv-retired-13"),
    (Slot(0x8f), "piv-retired-14"),
    (Slot(0x90), "piv-retired-15"),
    (Slot(0x91), "piv-retired-16"),
    (Slot(0x92), "piv-retired-17"),
    (Slot(0x93), "piv-retired-18"),
    (Slot(0x94), "piv-retired-19"),
    (Slot(0x95), "piv-retired-20"),
];

impl fmt::Display for Slot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:02X}", self.0)
    }
}

/// The text names no key slot; see [`Slot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseSlotError;

impl fmt::Display for ParseSlotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid PIV slot")
    }
}

impl std::error::Error for ParseSlotError {}

impl std::str::FromStr for Slot {
    type Err = ParseSlotError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let lower = s.to_ascii_lowercase();
        let hex = lower.strip_prefix("0x").unwrap_or(&lower);
        let name = lower.strip_prefix("piv-").unwrap_or(&lower);
        let slot = if name == "signature" {
            Some(Self::SIGNATURE)
        } else if hex.len() == 2 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            u8::from_str_radix(hex, 16).ok().map(Self)
        } else {
            SLOT_NAMES
                .iter()
                .find(|(_, known)| known[4..] == *name)
                .map(|(slot, _)| *slot)
        };
        slot.filter(|slot| slot.is_key()).ok_or(ParseSlotError)
    }
}

#[cfg(test)]
mod slot_tests {
    use super::*;

    #[test]
    fn names_round_trip_and_only_key_slots_parse() {
        for (slot, name) in SLOT_NAMES {
            assert!(slot.is_key());
            assert_eq!(slot.name(), Some(name));
            assert_eq!(name.parse(), Ok(slot));
            assert_eq!(name[4..].to_uppercase().parse(), Ok(slot));
            assert_eq!(slot.to_string().parse(), Ok(slot));
            assert_eq!(format!("0x{:02x}", slot.0).parse(), Ok(slot));
        }
        assert_eq!(Slot::AUTHENTICATION.to_string(), "9A");
        assert_eq!(Slot(0x05).to_string(), "05");
        assert_eq!("Signature".parse(), Ok(Slot::SIGNATURE));
        assert_eq!("PIV-KEY-MGMT".parse(), Ok(Slot::KEY_MANAGEMENT));
        assert_eq!("piv-retired-20".parse(), Ok(Slot(0x95)));
        for bad in "9b 96 00 9 09a +a 0x piv-9a retired-0 retired-21 ".split(' ') {
            assert_eq!(bad.parse::<Slot>(), Err(ParseSlotError), "{bad}");
        }
        assert_eq!(Slot(0x9b).name(), None);
        assert_eq!(Slot::try_from(0x9b), Err(ParseSlotError));
        assert_eq!(Slot::try_from(0x9c), Ok(Slot::SIGNATURE));
    }
}

/// SubjectPublicKeyInfo in DER, as found in the certificate. No trust validation is performed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    pub spki_der: Vec<u8>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub slot: Slot,
    pub certificate_der: Vec<u8>,
    pub public_key: PublicKey,
}

/// Encoding used when storing a PIV certificate object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateCompression {
    None,
    Gzip,
}

/// Fixed PIV object IDs whose contents may be copied to ordinary storage.
/// Certificate IDs come from checked key slots instead.
#[repr(u32)]
#[derive(Clone, Copy)]
pub(crate) enum PublicObject {
    Chuid = object::CHUID,
    CardCapability = object::CARD_CAPABILITY,
    Discovery = 0x7e,
    KeyHistory = object::KEY_HISTORY,
}

impl PublicObject {
    fn initial_capacity(self) -> usize {
        match self {
            Self::Chuid => INITIAL_OBJECT_HEAP_CAPACITY,
            Self::CardCapability | Self::Discovery | Self::KeyHistory => SHORT_APDU_REPLY_CAPACITY,
        }
    }
}

impl<T: Transport> Session<T> {
    /// Heap reads are restricted to object kinds known not to contain secrets.
    pub(crate) fn read_public_object(
        &mut self,
        object: PublicObject,
    ) -> Result<Vec<u8>, Error<T::Error>> {
        let mut response = HeapBuffer::with_capacity(object.initial_capacity());
        Ok(self
            .read_object_raw_into(
                object as u32,
                &mut response,
                if matches!(object, PublicObject::Discovery) {
                    ObjectReadSizing::ChainedHeap
                } else {
                    ObjectReadSizing::Heap
                },
            )?
            .to_vec())
    }

    fn read_certificate_object(&mut self, slot: Slot) -> Result<Vec<u8>, Error<T::Error>> {
        let tag = slot.object().expect("Slot is a key slot");
        let mut response = HeapBuffer::with_capacity(INITIAL_OBJECT_HEAP_CAPACITY);
        Ok(self
            .read_object_raw_into(tag, &mut response, ObjectReadSizing::Heap)?
            .to_vec())
    }

    /// Read any object into guarded storage, including Printed Information.
    /// Object identifiers are encoded in their shortest 1–3 byte form.
    /// The returned subrange remains tied to `response`.
    ///
    /// ```compile_fail
    /// use buffers::HeapBuffer;
    /// fn read_into_heap<T: piv::Transport>(session: &mut piv::Session<T>) {
    ///     let mut heap = HeapBuffer::with_capacity(32);
    ///     let _ = session.read_object_into(0x5f_c1_09, &mut heap);
    /// }
    /// ```
    pub fn read_object_into<'b, B: ProtectedWriter>(
        &mut self,
        tag: u32,
        response: &'b mut B,
    ) -> Result<ProtectedSlice<'b>, Error<T::Error>> {
        let body = self.read_object_raw_into(tag, response, ObjectReadSizing::Caller)?;
        let body_start = body.as_ptr() as usize;
        let body_len = body.len();
        let start = body_start
            .checked_sub(response.protected_bytes().as_ptr() as usize)
            .ok_or(Error::InvalidData("PIV object response"))?;
        let end = start
            .checked_add(body_len)
            .ok_or(Error::InvalidData("PIV object response"))?;
        ProtectedSlice::subrange(response, start..end)
            .ok_or(Error::InvalidData("PIV object response"))
    }

    fn read_object_raw_into<'b, B: ReceiveBuffer>(
        &mut self,
        tag: u32,
        response: &'b mut B,
        sizing: ObjectReadSizing,
    ) -> Result<&'b [u8], Error<T::Error>> {
        let _span = tracing::debug_span!("piv_read_object", tag).entered();
        let id = object_id(tag).ok_or(Error::Unsupported("object identifier"))?;
        let mut command = vec![
            0,
            ins::GET_DATA,
            0x3f,
            0xff,
            (id.len() + 2) as u8,
            tag::OBJECT_ID,
            id.len() as u8,
        ];
        command.extend(id);
        command.push(0);
        let command = guarded_command(&self.arena, &command)?;
        let status = exchange_into_with_sizing(&mut self.transport, command, response, sizing)?;
        if !status.has_data() {
            return Err(Error::Status(status));
        }
        let (response_tag, body, rest) =
            tlv(response.committed_bytes()).ok_or(Error::InvalidData("PIV object response"))?;
        if !rest.is_empty() {
            return Err(Error::InvalidData("PIV object response"));
        }
        if response_tag == tag::OBJECT_DATA {
            Ok(body)
        } else if tag == 0x7e && response_tag == tag {
            // YubiKeys return the Discovery object directly, without tag 53.
            Ok(response.committed_bytes())
        } else {
            Err(Error::InvalidData("PIV object response"))
        }
    }
}

impl<T: Transport> Admin<'_, T> {
    /// Write a PIV object through PUT DATA. The object contents are wrapped in
    /// tag 53 and fragmented according to the selected APDU mode.
    pub fn write_object(&mut self, tag: u32, contents: &[u8]) -> Result<(), Error<T::Error>> {
        let _span = tracing::info_span!("piv_write_object", tag).entered();
        let id = object_id(tag).ok_or(Error::Unsupported("object identifier"))?;
        if contents.len() > 65_525 {
            return Err(Error::Unsupported("object length"));
        }
        let size = 2 + id.len() + 1 + tlv_len_size(contents.len()) + contents.len();
        let session = &mut *self.session;
        let mut payload = SecretBuffer::new(&session.arena, size).map_err(Error::SecureMemory)?;
        secure_append(&mut payload, &[tag::OBJECT_ID, id.len() as u8])?;
        secure_append(&mut payload, &id)?;
        secure_append(&mut payload, &[tag::OBJECT_DATA as u8])?;
        secure_tlv_len(&mut payload, contents.len())?;
        secure_append(&mut payload, contents)?;
        let reply = send_payload(
            &mut session.transport,
            &session.arena,
            ins::PUT_DATA,
            0x3f,
            0xff,
            payload.expose(),
            session.extended_cmd_max,
        )?;
        expect_empty_success(reply, "PIV object response")
    }

    /// Write a CHUID, including the compulsory signature tag (empty when unsigned).
    pub fn write_chuid(&mut self, chuid: &Chuid) -> Result<(), Error<T::Error>> {
        let data = chuid.encode().map_err(Error::from)?;
        self.write_object(object::CHUID, &data)
    }

    /// Write the card capability container object.
    pub fn write_card_capability(
        &mut self,
        capability: &CardCapability,
    ) -> Result<(), Error<T::Error>> {
        let data = capability.encode().map_err(Error::from)?;
        self.write_object(object::CARD_CAPABILITY, &data)
    }

    /// Write the Printed Information object.
    pub fn write_printed_information(
        &mut self,
        information: &PrintedInformation,
    ) -> Result<(), Error<T::Error>> {
        let data = information
            .encode(&self.session.arena)
            .map_err(Error::from)?;
        self.write_object(pinfo::OBJECT_ID, data.expose())
    }

    /// Replace the key-history object. At most 20 retired slots are available.
    pub fn write_key_history(&mut self, history: &KeyHistory) -> Result<(), Error<T::Error>> {
        if history.on_card > 20
            || history.off_card > 20
            || u16::from(history.on_card) + u16::from(history.off_card) > 20
            || (history.off_card > 0 && history.off_card_url.is_none())
        {
            return Err(Error::Unsupported("key history counts or URL"));
        }
        let mut data = vec![
            tag::key_history::ON_CARD as u8,
            1,
            history.on_card,
            tag::key_history::OFF_CARD as u8,
            1,
            history.off_card,
        ];
        if let Some(url) = &history.off_card_url {
            if url.len() > 65_500 {
                return Err(Error::Unsupported("key history URL length"));
            }
            data.push(tag::key_history::URL as u8);
            put_tlv_len(&mut data, url.len());
            data.extend_from_slice(url.as_bytes());
        }
        self.write_object(object::KEY_HISTORY, &data)
    }

    /// Store a certificate with the selected encoding.
    /// Slot F9 is the Yubico attestation certificate and is read-only here.
    pub fn write_certificate(
        &mut self,
        slot: Slot,
        certificate: &[u8],
        compression: CertificateCompression,
    ) -> Result<(), Error<T::Error>> {
        let _span = tracing::info_span!("piv_write_certificate", slot = slot.0).entered();
        if slot == Slot::ATTESTATION {
            return Err(Error::Unsupported("attestation certificate write"));
        }
        let object = slot.object().expect("Slot is a key slot");
        if certificate.is_empty() || certificate.len() > 65_515 {
            return Err(Error::InvalidData("certificate input"));
        }
        use std::io::Write;
        let encoded = match compression {
            CertificateCompression::None => None,
            CertificateCompression::Gzip => {
                if certificate.len() > 16_384 {
                    return Err(Error::InvalidData("certificate input"));
                }
                let mut encoder =
                    flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
                encoder.write_all(certificate).map_err(Error::Compression)?;
                Some(encoder.finish().map_err(Error::Compression)?)
            }
        };
        let stored = encoded.as_deref().unwrap_or(certificate);
        if stored.len() > 65_515 {
            return Err(Error::InvalidData("certificate input"));
        }
        let mut data = vec![tag::CERTIFICATE as u8];
        put_tlv_len(&mut data, stored.len());
        data.extend_from_slice(stored);
        data.extend([
            tag::CERTIFICATE_INFO as u8,
            1,
            u8::from(compression == CertificateCompression::Gzip),
        ]);
        self.write_object(object, &data)
    }

    /// Delete a certificate object. Slot F9 is read-only here.
    pub fn delete_certificate(&mut self, slot: Slot) -> Result<(), Error<T::Error>> {
        if slot == Slot::ATTESTATION {
            return Err(Error::Unsupported("attestation certificate write"));
        }
        let object = slot.object().expect("Slot is a key slot");
        self.write_object(object, &[])
    }
}

impl<T: Transport> Session<T> {
    pub fn chuid(&mut self) -> Result<Chuid, Error<T::Error>> {
        Chuid::decode(&self.read_public_object(PublicObject::Chuid)?).map_err(Error::from)
    }

    /// Read the card capability container object.
    pub fn card_capability(&mut self) -> Result<CardCapability, Error<T::Error>> {
        CardCapability::decode(&self.read_public_object(PublicObject::CardCapability)?)
            .map_err(Error::from)
    }

    /// Read the Printed Information object, including optional extensions.
    pub fn printed_information(&mut self) -> Result<PrintedInformation, Error<T::Error>> {
        let mut data = SecretBuffer::new(&self.arena, pinfo::MAX_ENCODED_LEN + 6)
            .map_err(Error::SecureMemory)?;
        let body = self.read_object_into(pinfo::OBJECT_ID, &mut data)?;
        if body.protected_bytes().len() > pinfo::MAX_ENCODED_LEN {
            return Err(Error::InvalidData("PIV object response"));
        }
        PrintedInformation::decode_protected(&self.arena, &body).map_err(Error::from)
    }

    /// Read the discovery object and derive the card's preferred PIN method.
    pub fn discovery(&mut self) -> Result<Discovery, Error<T::Error>> {
        const AID: &[u8] = &[0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 1, 0];
        let data = self.read_public_object(PublicObject::Discovery)?;
        let (tag, body, rest) =
            tlv(data.bytes()).ok_or(Error::InvalidData("PIV object response"))?;
        if tag != tag::discovery::TEMPLATE || !rest.is_empty() {
            return Err(Error::InvalidData("PIV object response"));
        }
        let mut result = Discovery {
            application_pin: false,
            global_pin: false,
            on_card_comparison: false,
            virtual_contact_interface: false,
            preferred: None,
        };
        let mut remaining = body;
        let mut seen_aid = false;
        let mut seen_policy = false;
        while !remaining.is_empty() {
            let (tag, value, rest) =
                tlv(remaining).ok_or(Error::InvalidData("PIV object response"))?;
            match tag {
                tag::discovery::AID if !seen_aid && !value.is_empty() && AID.starts_with(value) => {
                    seen_aid = true
                }
                tag::discovery::PIN_POLICY
                    if !seen_policy && !value.is_empty() && value.len() <= 4 =>
                {
                    let policy = value
                        .iter()
                        .fold(0u32, |acc, byte| (acc << 8) | u32::from(*byte));
                    result.application_pin = policy & 0x4000 != 0;
                    result.global_pin = policy & 0x2000 != 0;
                    result.on_card_comparison = policy & 0x1000 != 0;
                    result.virtual_contact_interface = policy & 0x0800 != 0;
                    result.preferred = if result.application_pin || policy & 0xff == 0x10 {
                        Some(AuthenticationMethod::ApplicationPin)
                    } else if result.global_pin {
                        Some(AuthenticationMethod::GlobalPin)
                    } else if result.on_card_comparison {
                        Some(AuthenticationMethod::OnCardComparison)
                    } else {
                        None
                    };
                    if policy & 0xff == 0x20 && result.global_pin {
                        result.preferred = Some(AuthenticationMethod::GlobalPin);
                    }
                    seen_policy = true;
                }
                _ => return Err(Error::InvalidData("PIV object response")),
            }
            remaining = rest;
        }
        Ok(result)
    }

    /// Read counts and optional off-card certificate URL for retired keys.
    pub fn key_history(&mut self) -> Result<KeyHistory, Error<T::Error>> {
        let data = self.read_public_object(PublicObject::KeyHistory)?;
        let mut result = KeyHistory {
            on_card: 0,
            off_card: 0,
            off_card_url: None,
        };
        let mut seen_on_card = false;
        let mut seen_off_card = false;
        let mut remaining = data.as_slice();
        while !remaining.is_empty() {
            let (tag, value, rest) =
                tlv(remaining).ok_or(Error::InvalidData("PIV object response"))?;
            match tag {
                tag::key_history::ON_CARD if value.len() == 1 && !seen_on_card => {
                    result.on_card = value[0];
                    seen_on_card = true;
                }
                tag::key_history::OFF_CARD if value.len() == 1 && !seen_off_card => {
                    result.off_card = value[0];
                    seen_off_card = true;
                }
                tag::key_history::URL if result.off_card_url.is_none() => {
                    result.off_card_url = Some(
                        String::from_utf8(value.to_vec())
                            .map_err(|_| Error::InvalidData("PIV object response"))?,
                    );
                }
                0xfe => (),
                _ => return Err(Error::InvalidData("PIV object response")),
            }
            remaining = rest;
        }
        Ok(result)
    }
    pub fn certificate(&mut self, slot: Slot) -> Result<Vec<u8>, Error<T::Error>> {
        let data = self.read_certificate_object(slot)?;
        let mut rest = data.as_slice();
        let mut cert = None;
        let mut info = None;
        while !rest.is_empty() {
            let (tag, value, next) = tlv(rest).ok_or(Error::InvalidData("PIV object response"))?;
            match tag {
                tag::CERTIFICATE if cert.is_none() => cert = Some(value),
                tag::CERTIFICATE_INFO if info.is_none() && value.len() == 1 => {
                    info = Some(value[0])
                }
                tag::CERTIFICATE | tag::CERTIFICATE_INFO => {
                    return Err(Error::InvalidData("PIV object response"));
                }
                _ => (),
            }
            rest = next;
        }
        let info = info.unwrap_or(0);
        if info & !0x03 != 0 {
            return Err(Error::InvalidData("PIV object response"));
        }
        let cert = cert.ok_or(Error::InvalidData("PIV object response"))?;
        match info & 0x03 {
            0 => Ok(cert.to_vec()),
            1 => {
                let mut out = Vec::new();
                let mut decoder = flate2::bufread::GzDecoder::new(std::io::Cursor::new(cert));
                decoder
                    .by_ref()
                    .take(16_385)
                    .read_to_end(&mut out)
                    .map_err(|_| Error::InvalidData("PIV object response"))?;
                if out.is_empty()
                    || out.len() > 16_384
                    || decoder.into_inner().position() as usize != cert.len()
                {
                    return Err(Error::InvalidData("PIV object response"));
                }
                Ok(out)
            }
            _ => Err(Error::UnsupportedCompression),
        }
    }
    /// Reads identities from standard and retired certificate slots. As in
    /// pivy's `piv_read_all_certs`, a slot is skipped when its object is
    /// missing (6A82/6A88), refused (6982), rejected (6A80/6A81), or holds a
    /// corrupt certificate; transport and all other card errors are returned.
    pub fn identities(&mut self) -> Result<Vec<Identity>, Error<T::Error>> {
        let mut identities = Vec::new();
        for slot in Slot::STANDARD.into_iter().chain(Slot::retired()) {
            match self.identity(slot) {
                Ok(identity) => identities.push(identity),
                Err(Error::Status(status)) if status.is_absent() => (),
                Err(error) if error.is_unreadable_certificate() => {
                    tracing::debug!(slot = slot.0, "skipping unreadable certificate slot");
                }
                Err(error) => return Err(error),
            }
        }
        Ok(identities)
    }
    pub fn identity(&mut self, slot: Slot) -> Result<Identity, Error<T::Error>> {
        let certificate_der = self.certificate(slot)?;
        let spki_der = certificate_spki(&certificate_der)
            .ok_or(Error::InvalidData("PIV object response"))?
            .to_vec();
        Ok(Identity {
            slot,
            certificate_der,
            public_key: PublicKey { spki_der },
        })
    }
}

impl<E> Error<E> {
    /// Besides an absent object, the certificate-slot read failures that
    /// pivy's `piv_read_all_certs` skips: the read was refused (6982) or
    /// rejected (6A80/6A81), or the slot holds a corrupt certificate.
    pub fn is_unreadable_certificate(&self) -> bool {
        match self {
            Self::Status(status) => {
                *status == Status::SECURITY_STATUS_NOT_SATISFIED || status.is_unknown_object()
            }
            Self::InvalidData(_) | Self::UnsupportedCompression => true,
            _ => false,
        }
    }
}

// Extract SPKI without requiring the rest of the certificate to pass full
// X.509 validation. The PIV layer can still expose a card's certificate;
// higher layers that need an X.509 identity parse the full certificate.
// Keep the original SPKI DER so this layer does not re-encode card data.
fn certificate_spki(cert: &[u8]) -> Option<&[u8]> {
    let (tag, outer, rest) = tlv(cert)?;
    if tag != 0x30 || !rest.is_empty() {
        return None;
    }
    let (tag, tbs, _) = tlv(outer)?;
    if tag != 0x30 {
        return None;
    }
    let mut fields = tbs;
    if fields.first() == Some(&0xa0) {
        fields = tlv(fields)?.2;
    }
    for expected in [0x02, 0x30, 0x30, 0x30, 0x30] {
        let (tag, _, rest) = tlv(fields)?;
        if tag != expected {
            return None;
        }
        fields = rest;
    }
    let (tag, _, rest) = tlv(fields)?;
    if tag != 0x30 {
        return None;
    }
    Some(&fields[..fields.len() - rest.len()])
}
