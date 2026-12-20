// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Printed Information object (5F C1 09), including Yubico and key-value tags.

pub(crate) const OBJECT_ID: u32 = 0x5f_c1_09;
// Printed Information is human-readable metadata plus a management key. Bound
// it well below an arena chunk so a read and decoded secret fields fit together.
pub(crate) const MAX_ENCODED_LEN: usize = 8 * 1024;

use super::{ObjectFormatError, tlv};
use buffers::{
    Arena, ProtectedEncode, ProtectedSlice, ProtectedView, ProtectedWriter, SecretBuffer,
};

mod info_tag {
    pub const NAME: u8 = 0x01;
    pub const AFFILIATION: u8 = 0x02;
    pub const EXPIRY: u8 = 0x04;
    pub const SERIAL: u8 = 0x05;
    pub const ISSUER: u8 = 0x06;
    pub const ORGANIZATION_LINE_1: u8 = 0x07;
    pub const ORGANIZATION_LINE_2: u8 = 0x08;
    pub const ADMIN_KEY: u8 = 0x88;
    pub const ADMIN_KEY_VALUE: u8 = 0x89;
    pub const VALUE: u8 = 0x90;
    pub const VALUE_NAME: u8 = 0x01;
    pub const FLAG: u8 = 0x02;
    pub const INTEGER: u8 = 0x03;
    pub const TEXT: u8 = 0x04;
    pub const BYTES: u8 = 0x05;
    pub const LRC: u8 = 0xfe;
}

#[derive(Debug)]
pub enum PrintedValue {
    Flag,
    Integer(u32),
    Text(String),
    Bytes(SecretBuffer),
}

impl PartialEq for PrintedValue {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Flag, Self::Flag) => true,
            (Self::Integer(a), Self::Integer(b)) => a == b,
            (Self::Text(a), Self::Text(b)) => a == b,
            (Self::Bytes(a), Self::Bytes(b)) => a.expose() == b.expose(),
            _ => false,
        }
    }
}
impl Eq for PrintedValue {}

#[derive(Default)]
pub struct PrintedInformation {
    pub name: Option<String>,
    pub affiliation: Option<String>,
    pub expiry: Option<String>,
    pub serial: Option<String>,
    pub issuer: Option<String>,
    pub organization_line_1: Option<String>,
    pub organization_line_2: Option<String>,
    pub values: Vec<(String, PrintedValue)>,
    pub lrc: Option<Vec<u8>>,
    admin_key: Option<SecretBuffer>,
}

impl PartialEq for PrintedInformation {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.affiliation == other.affiliation
            && self.expiry == other.expiry
            && self.serial == other.serial
            && self.issuer == other.issuer
            && self.organization_line_1 == other.organization_line_1
            && self.organization_line_2 == other.organization_line_2
            && self.values == other.values
            && self.lrc == other.lrc
            && self.admin_key.as_ref().map(SecretBuffer::expose)
                == other.admin_key.as_ref().map(SecretBuffer::expose)
    }
}
impl Eq for PrintedInformation {}

impl std::fmt::Debug for PrintedInformation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrintedInformation")
            .field("name", &self.name)
            .field("affiliation", &self.affiliation)
            .field("expiry", &self.expiry)
            .field("serial", &self.serial)
            .field("issuer", &self.issuer)
            .field("organization_line_1", &self.organization_line_1)
            .field("organization_line_2", &self.organization_line_2)
            .field("values_count", &self.values.len())
            .field("lrc", &self.lrc)
            .field("admin_key", &self.admin_key.as_ref().map(|_| "[redacted]"))
            .finish()
    }
}

impl PrintedInformation {
    /// The Yubico-stored management key, as a guarded view.
    pub fn admin_key(&self) -> Option<ProtectedSlice<'_>> {
        self.admin_key.as_ref().map(ProtectedSlice::full)
    }
    /// Transfer a key already constructed in guarded storage. The previous key
    /// is wiped by `SecretBuffer::drop`.
    pub fn set_admin_key(&mut self, key: Option<SecretBuffer>) {
        self.admin_key = key;
    }

    /// Decode from guarded storage; byte values and the management key are
    /// copied into `arena`.
    pub fn decode_protected(
        arena: &Arena,
        source: &(impl ProtectedView + ?Sized),
    ) -> Result<Self, ObjectFormatError> {
        let protected_copy = |bytes: &[u8]| {
            let mut out =
                SecretBuffer::new(arena, bytes.len()).map_err(ObjectFormatError::Memory)?;
            protected_append(&mut out, bytes)?;
            Ok::<_, ObjectFormatError>(out)
        };
        let mut data = source.protected_bytes();
        let mut result = Self::default();
        let mut seen = [false; 256];
        while !data.is_empty() {
            let (tag, value, rest) = tlv(data).ok_or(ObjectFormatError::InvalidData)?;
            if tag > 255 {
                return Err(ObjectFormatError::InvalidData);
            }
            if tag != u32::from(info_tag::VALUE) && seen[tag as usize] {
                return Err(ObjectFormatError::InvalidData);
            }
            seen[tag as usize] = true;
            match tag as u8 {
                info_tag::NAME => result.name = Some(text(value)?),
                info_tag::AFFILIATION => result.affiliation = Some(text(value)?),
                info_tag::EXPIRY => result.expiry = Some(text(value)?),
                info_tag::SERIAL => result.serial = Some(text(value)?),
                info_tag::ISSUER => result.issuer = Some(text(value)?),
                info_tag::ORGANIZATION_LINE_1 => result.organization_line_1 = Some(text(value)?),
                info_tag::ORGANIZATION_LINE_2 => result.organization_line_2 = Some(text(value)?),
                info_tag::ADMIN_KEY => {
                    let (inner, key, trailing) =
                        tlv(value).ok_or(ObjectFormatError::InvalidData)?;
                    if inner != u32::from(info_tag::ADMIN_KEY_VALUE) || !trailing.is_empty() {
                        return Err(ObjectFormatError::InvalidData);
                    }
                    result.admin_key = Some(protected_copy(key)?);
                }
                info_tag::VALUE => {
                    let (name_tag, name, tail) =
                        tlv(value).ok_or(ObjectFormatError::InvalidData)?;
                    let (kind, contents, trailing) =
                        tlv(tail).ok_or(ObjectFormatError::InvalidData)?;
                    if name_tag != u32::from(info_tag::VALUE_NAME) || !trailing.is_empty() {
                        return Err(ObjectFormatError::InvalidData);
                    }
                    let name = text(name)?;
                    if result.values.iter().any(|(existing, _)| existing == &name) {
                        return Err(ObjectFormatError::InvalidData);
                    }
                    let kind = u8::try_from(kind).map_err(|_| ObjectFormatError::InvalidData)?;
                    let value = match kind {
                        info_tag::FLAG if contents.is_empty() => PrintedValue::Flag,
                        info_tag::INTEGER if (1..=4).contains(&contents.len()) => {
                            PrintedValue::Integer(
                                contents
                                    .iter()
                                    .fold(0u32, |acc, byte| (acc << 8) | u32::from(*byte)),
                            )
                        }
                        info_tag::TEXT => PrintedValue::Text(text(contents)?),
                        info_tag::BYTES => PrintedValue::Bytes(protected_copy(contents)?),
                        _ => return Err(ObjectFormatError::InvalidData),
                    };
                    result.values.push((name, value));
                }
                info_tag::LRC => result.lrc = Some(value.to_vec()),
                _ => return Err(ObjectFormatError::InvalidData),
            }
            data = rest;
        }
        Ok(result)
    }

    /// Encode directly into guarded storage because tag 88 may carry the
    /// management key. The returned buffer wipes its full region on drop.
    pub fn encode(&self, arena: &Arena) -> Result<SecretBuffer, ObjectFormatError> {
        let len = self.encoded_len()?;
        let mut out = SecretBuffer::new(arena, len).map_err(ObjectFormatError::Memory)?;
        self.encode_protected(&mut out)?;
        Ok(out)
    }

    fn encoded_len(&self) -> Result<usize, ObjectFormatError> {
        let mut total = 0usize;
        let mut add = |len: usize| -> Result<(), ObjectFormatError> {
            total = total
                .checked_add(len)
                .ok_or(ObjectFormatError::InvalidData)?;
            if total > MAX_ENCODED_LEN {
                return Err(ObjectFormatError::InvalidData);
            }
            Ok(())
        };
        for value in [
            &self.name,
            &self.affiliation,
            &self.expiry,
            &self.serial,
            &self.issuer,
            &self.organization_line_1,
            &self.organization_line_2,
        ]
        .into_iter()
        .flatten()
        {
            add(field_len(value.len()))?;
        }
        if let Some(key) = &self.admin_key {
            add(field_len(field_len(key.len())))?;
        }
        for (name, value) in &self.values {
            let contents_len = match value {
                PrintedValue::Flag => 0,
                PrintedValue::Integer(value) => {
                    let bytes = value.to_be_bytes();
                    4 - bytes.iter().position(|byte| *byte != 0).unwrap_or(3)
                }
                PrintedValue::Text(value) => value.len(),
                PrintedValue::Bytes(value) => value.len(),
            };
            add(field_len(field_len(name.len()) + field_len(contents_len)))?;
        }
        if let Some(lrc) = &self.lrc {
            add(field_len(lrc.len()))?;
        }
        Ok(total)
    }
}

impl ProtectedEncode for PrintedInformation {
    type Error = ObjectFormatError;

    fn encode_protected<W: ProtectedWriter + ?Sized>(
        &self,
        out: &mut W,
    ) -> Result<(), Self::Error> {
        for (tag, value) in [
            (info_tag::NAME, &self.name),
            (info_tag::AFFILIATION, &self.affiliation),
            (info_tag::EXPIRY, &self.expiry),
            (info_tag::SERIAL, &self.serial),
            (info_tag::ISSUER, &self.issuer),
            (info_tag::ORGANIZATION_LINE_1, &self.organization_line_1),
            (info_tag::ORGANIZATION_LINE_2, &self.organization_line_2),
        ] {
            if let Some(value) = value {
                field(out, tag, value.as_bytes())?;
            }
        }
        if let Some(key) = &self.admin_key {
            header(out, info_tag::ADMIN_KEY, field_len(key.len()))?;
            field(out, info_tag::ADMIN_KEY_VALUE, key.expose())?;
        }
        for (index, (name, value)) in self.values.iter().enumerate() {
            if self.values[..index]
                .iter()
                .any(|(existing, _)| existing == name)
            {
                return Err(ObjectFormatError::InvalidData);
            }
            let number;
            let (kind, contents): (u8, &[u8]) = match value {
                PrintedValue::Flag => (info_tag::FLAG, &[]),
                PrintedValue::Integer(value) => {
                    number = value.to_be_bytes();
                    let first = number.iter().position(|byte| *byte != 0).unwrap_or(3);
                    (info_tag::INTEGER, &number[first..])
                }
                PrintedValue::Text(text) => (info_tag::TEXT, text.as_bytes()),
                PrintedValue::Bytes(bytes) => (info_tag::BYTES, bytes.expose()),
            };
            header(
                out,
                info_tag::VALUE,
                field_len(name.len()) + field_len(contents.len()),
            )?;
            field(out, info_tag::VALUE_NAME, name.as_bytes())?;
            field(out, kind, contents)?;
        }
        if let Some(lrc) = &self.lrc {
            field(out, info_tag::LRC, lrc)?;
        }
        Ok(())
    }
}

fn text(bytes: &[u8]) -> Result<String, ObjectFormatError> {
    let text = std::str::from_utf8(bytes).map_err(|_| ObjectFormatError::InvalidData)?;
    if text.contains('\0') {
        return Err(ObjectFormatError::InvalidData);
    }
    Ok(text.to_owned())
}

fn protected_append<W: ProtectedWriter + ?Sized>(
    out: &mut W,
    bytes: &[u8],
) -> Result<(), ObjectFormatError> {
    out.write_in_place(bytes.len(), |dst| {
        dst.copy_from_slice(bytes);
        Ok::<(), ()>(())
    })
    .map_err(|_| ObjectFormatError::InvalidData)
}

/// Encoded size of a one-byte-tag TLV with a `len`-byte value.
fn field_len(len: usize) -> usize {
    1 + match len {
        0..128 => 1,
        128..256 => 2,
        _ => 3,
    } + len
}

fn header<W: ProtectedWriter + ?Sized>(
    out: &mut W,
    tag: u8,
    len: usize,
) -> Result<(), ObjectFormatError> {
    if len > u16::MAX as usize {
        return Err(ObjectFormatError::InvalidData);
    }
    protected_append(out, &[tag])?;
    if len < 128 {
        protected_append(out, &[len as u8])
    } else if len < 256 {
        protected_append(out, &[0x81, len as u8])
    } else {
        protected_append(out, &[0x82, (len >> 8) as u8, len as u8])
    }
}

fn field<W: ProtectedWriter + ?Sized>(
    out: &mut W,
    tag: u8,
    value: &[u8],
) -> Result<(), ObjectFormatError> {
    header(out, tag, value.len())?;
    protected_append(out, value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_with_extensions() {
        let arena = Arena::new().unwrap();
        let mut value = PrintedInformation {
            name: Some("Alice".into()),
            affiliation: Some("Research".into()),
            ..Default::default()
        };
        let mut admin_key = SecretBuffer::new(&arena, 24).unwrap();
        admin_key.spare_mut()[..24].fill(0x42);
        admin_key.commit(24).unwrap();
        value.set_admin_key(Some(admin_key));
        value.values = vec![
            ("enabled".into(), PrintedValue::Flag),
            ("count".into(), PrintedValue::Integer(513)),
            ("label".into(), PrintedValue::Text("test".into())),
            (
                "blob".into(),
                PrintedValue::Bytes(SecretBuffer::copy_from(&arena, &[1, 2, 3]).unwrap()),
            ),
            ("long".into(), PrintedValue::Text("x".repeat(300))),
        ];
        let encoded = value.encode(&arena).unwrap();
        assert_eq!(encoded.capacity(), encoded.len());
        assert_eq!(
            PrintedInformation::decode_protected(&arena, &encoded).unwrap(),
            value
        );
        let mut selected = SecretBuffer::new(&arena, 65_525).unwrap();
        value.encode_protected(&mut selected).unwrap();
        assert_eq!(selected.expose(), encoded.expose());
        assert!(!format!("{value:?}").contains("BBBB"));
    }

    #[test]
    fn rejects_printed_information_larger_than_cap() {
        let arena = Arena::new().unwrap();
        let value = PrintedInformation {
            name: Some("x".repeat(MAX_ENCODED_LEN)),
            ..Default::default()
        };
        assert!(value.encode(&arena).is_err());
    }

    #[test]
    fn reject_malformed_nested_tags() {
        for bytes in [
            vec![0x88, 3, 0x89, 0, 0],
            vec![0x90, 3, 1, 1, b'a'],
            vec![0x90, 7, 1, 1, b'a', 3, 2, 1],
            vec![1, 1, 0xff],
            vec![1, 1, b'a', 1, 1, b'b'],
        ] {
            let arena = Arena::new().unwrap();
            let protected = SecretBuffer::copy_from(&arena, &bytes).unwrap();
            assert!(PrintedInformation::decode_protected(&arena, &protected).is_err());
        }
    }
}
