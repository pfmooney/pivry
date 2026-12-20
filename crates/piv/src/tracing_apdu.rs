// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Reviewed TRACE representation of PIV APDUs. Unknown shapes disclose no
//! command bytes. In particular, a familiar instruction byte is insufficient
//! to classify a vendor or secure-messaging command as safe.

use crate::apdu::payload_shape;
use crate::protocol::{SELECT_APDU, YUBIKEY_VERSION_APDU, ins, object, tag};
use crate::{CardHashAlgorithm, KeyAlgorithm, ManagementAlgorithm, Slot, pinfo};
use std::fmt;

pub(super) struct SafeApdu<'a>(pub &'a [u8]);

fn write_hex(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    for byte in bytes {
        write!(f, "{byte:02x}")?;
    }
    Ok(())
}

/// PIV key reference of the card management key (SP 800-78 table 4).
const MANAGEMENT_KEY_SLOT: u8 = 0x9b;

/// Every key slot the crate signs with or generates in, F9 included.
fn key_slot(p2: u8) -> bool {
    Slot(p2).is_key()
}

fn key_algorithm(p1: u8) -> bool {
    KeyAlgorithm::ALL.iter().any(|a| a.id() == p1)
}

fn reviewed_header(cla: u8, ins: u8, p1: u8, p2: u8) -> bool {
    if !matches!(cla, 0 | 0x10) {
        return false;
    }
    match ins {
        ins::VERIFY => p1 == 0 && matches!(p2, 0 | 0x80 | 0x81 | 0x96 | 0x97),
        ins::CHANGE_REFERENCE | ins::RESET_RETRY => p1 == 0 && matches!(p2, 0 | 0x80 | 0x81),
        ins::GENERAL_AUTHENTICATE if p2 == MANAGEMENT_KEY_SLOT => {
            ManagementAlgorithm::try_from(p1).is_ok()
        }
        ins::GENERAL_AUTHENTICATE => {
            key_slot(p2)
                && (key_algorithm(p1) || CardHashAlgorithm::ALL.iter().any(|a| a.code() == p1))
        }
        ins::PUT_DATA => p1 == 0x3f && p2 == 0xff,
        ins::GENERATE_KEY => p1 == 0 && key_slot(p2),
        // Import refuses the attestation slot (`import_key_with_policy`).
        ins::YUBIKEY_IMPORT_KEY => {
            key_algorithm(p1) && key_slot(p2) && p2 != Slot::ATTESTATION.id()
        }
        ins::YUBIKEY_SET_MANAGEMENT_KEY => p1 == 0xff && matches!(p2, 0xfe | 0xff),
        _ => false,
    }
}

/// Object tags whose identity (never contents) may be traced: fixed public
/// objects, printed information, and every key slot's certificate object.
fn reviewed_object(id: u32) -> bool {
    matches!(
        id,
        tag::discovery::TEMPLATE
            | object::CHUID
            | object::CARD_CAPABILITY
            | object::KEY_HISTORY
            | pinfo::OBJECT_ID
    ) || (0..=u8::MAX).any(|slot| Slot(slot).object() == Some(id))
}

/// The object tag of a well-formed short `GET DATA 3FFF` with Le, if it is
/// a minimally encoded one- or three-byte tag.
fn get_data_object(bytes: &[u8]) -> Option<&[u8]> {
    let [
        0,
        ins::GET_DATA,
        0x3f,
        0xff,
        lc,
        tag::OBJECT_ID,
        len,
        rest @ ..,
    ] = bytes
    else {
        return None;
    };
    let (id, [0]) = rest.split_at_checked(usize::from(*len))? else {
        return None;
    };
    (matches!(len, 1 | 3) && id[0] != 0 && usize::from(*lc) == 2 + id.len()).then_some(id)
}

impl fmt::Display for SafeApdu<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bytes = self.0;
        if bytes == SELECT_APDU
            || bytes == YUBIKEY_VERSION_APDU
            || (bytes.len() == 5 && bytes[..4] == [0, ins::GET_RESPONSE, 0, 0])
        {
            return write_hex(f, bytes);
        }
        if bytes.len() == 4
            && bytes[0] == 0
            && bytes[1] == ins::VERIFY
            && matches!(bytes[2], 0 | 0xff)
            && matches!(bytes[3], 0 | 0x80 | 0x81)
        {
            return write_hex(f, bytes);
        }
        if let Some(id) = get_data_object(bytes)
            && reviewed_object(id.iter().fold(0, |tag, b| tag << 8 | u32::from(*b)))
        {
            f.write_str("get_data object=")?;
            return write_hex(f, id);
        }
        if bytes.len() >= 5
            && reviewed_header(bytes[0], bytes[1], bytes[2], bytes[3])
            && let Some((header_len, len, le)) = payload_shape(bytes)
        {
            f.write_str("header=")?;
            write_hex(f, &bytes[..4])?;
            write!(f, " lc={len} le={le} <payload redacted>")?;
            if header_len == 7 {
                f.write_str(" extended")?;
            }
            return Ok(());
        }
        f.write_str("apdu_unclassified")
    }
}

pub(super) fn request(sequence: usize, command: &[u8]) {
    tracing::trace!(sequence, apdu = %SafeApdu(command), "PIV APDU request");
}

pub(super) fn response(sequence: usize, command: &[u8], status: u16, data: &[u8]) {
    if command == YUBIKEY_VERSION_APDU
        && status == u16::from(crate::Status::SUCCESS)
        && data.len() == 3
    {
        tracing::trace!(
            sequence,
            status,
            version_major = data[0],
            version_minor = data[1],
            version_patch = data[2],
            "PIV APDU response"
        );
    } else {
        tracing::trace!(sequence, status, "PIV APDU response");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view(bytes: &[u8]) -> String {
        SafeApdu(bytes).to_string()
    }

    #[test]
    fn exact_fixed_commands_can_show_bytes() {
        assert_eq!(view(SELECT_APDU), "00a404000ba00000030800001000010000");
        assert_eq!(view(YUBIKEY_VERSION_APDU), "00fd000000");
        assert_eq!(view(&[0, 0xc0, 0, 0, 0x20]), "00c0000020");
        assert_eq!(view(&[0, 0x20, 0, 0x80]), "00200080");
        assert_eq!(
            view(&[0, 0xcb, 0x3f, 0xff, 5, 0x5c, 3, 0x5f, 0xc1, 9, 0]),
            "get_data object=5fc109"
        );
        assert_eq!(
            view(&[0, 0xcb, 0x3f, 0xff, 3, 0x5c, 1, 0x7e, 0]),
            "get_data object=7e"
        );
        for (id, shown) in [
            ([0x5f, 0xc1, 0x0d], "5fc10d"),
            ([0x5f, 0xc1, 0x20], "5fc120"),
            ([0x5f, 0xff, 0x01], "5fff01"),
        ] {
            let command = [&[0, 0xcb, 0x3f, 0xff, 5, 0x5c, 3][..], &id, &[0]].concat();
            assert_eq!(view(&command), format!("get_data object={shown}"));
        }
    }

    #[test]
    fn reviewed_headers_cover_every_algorithm_the_crate_sends() {
        for header in [
            [0, 0x87, 0x05, 0x9a], // RSA-3072 sign
            [0, 0x87, 0x16, 0x95], // RSA-4096 sign, retired slot
            [0, 0x87, 0xf0, 0x9c], // card-hash EC P-256/SHA-1
            [0, 0x87, 0xf4, 0x9e], // card-hash EC P-384/SHA-384
            [0, 0x87, 0x11, 0xf9], // EC P-256 sign, attestation slot
            [0, 0x47, 0, 0xf9],    // generate, attestation slot
            [0, 0x87, 0x03, 0x9b], // 3DES management
            [0, 0x87, 0x08, 0x9b], // AES-128 management
            [0, 0x87, 0x0c, 0x9b], // AES-256 management
            [0, 0xfe, 0x05, 0x9d], // RSA-3072 import
            [0, 0xfe, 0x16, 0x82], // RSA-4096 import
        ] {
            let command = [&header[..], &[2, 0xaa, 0xbb]].concat();
            let rendered = view(&command);
            assert!(rendered.starts_with("header="), "{rendered}");
            assert!(!rendered.contains("aabb"), "{rendered}");
        }
        for header in [
            [0, 0x87, 0x11, 0x9b], // key algorithm on the management key
            [0, 0x87, 0x08, 0x9a], // management algorithm on a key slot
            [0, 0xfe, 0xf0, 0x9a], // card-hash is not an import algorithm
            [0, 0xfe, 0x11, 0xf9], // import refuses the attestation slot
        ] {
            let command = [&header[..], &[2, 0xaa, 0xbb]].concat();
            assert_eq!(view(&command), "apdu_unclassified");
        }
    }

    #[test]
    fn secret_payloads_are_redacted_for_short_extended_and_chained_apdus() {
        for command in [
            vec![
                0, 0x20, 0, 0x80, 8, b'S', b'E', b'C', b'R', b'E', b'T', b'1', b'2',
            ],
            vec![
                0, 0x24, 0, 0x80, 8, b'S', b'E', b'C', b'R', b'E', b'T', b'1', b'2',
            ],
            vec![
                0, 0x87, 0x11, 0x9a, 8, b'S', b'E', b'C', b'R', b'E', b'T', b'1', b'2',
            ],
            vec![
                0x10, 0xdb, 0x3f, 0xff, 8, b'S', b'E', b'C', b'R', b'E', b'T', b'1', b'2',
            ],
            vec![
                0, 0xfe, 0x11, 0x9a, 8, b'S', b'E', b'C', b'R', b'E', b'T', b'1', b'2',
            ],
            vec![
                0, 0xff, 0xff, 0xfe, 8, b'S', b'E', b'C', b'R', b'E', b'T', b'1', b'2',
            ],
            vec![
                0, 0x87, 0x11, 0x9a, 0, 0, 8, b'S', b'E', b'C', b'R', b'E', b'T', b'1', b'2',
            ],
        ] {
            let rendered = view(&command);
            assert!(rendered.contains("<payload redacted>"), "{rendered}");
            assert!(!rendered.contains("SECRET"));
        }
    }

    #[test]
    fn unknown_and_malformed_commands_show_no_bytes() {
        for command in [
            vec![0x0c, 0x20, 0, 0x80, 8, 1, 2, 3, 4, 5, 6, 7, 8],
            vec![0, 0x20, 0, 0x80, 8, 1, 2],
            vec![0, 0x99, 0, 0, 5],
            vec![0, 0xcb, 0x3f, 0xff, 5, 0x5c, 3, 0x5f, 0xc1, 0x21, 0],
            vec![0, 0xcb, 0x3f, 0xff, 3, 0x5c, 1, 0x7f, 0],
            vec![0, 0xcb, 0x3f, 0xff, 5, 0x5c, 3, 0x5f, 0xff, 0x00, 0],
            vec![0, 0xcb, 0x3f, 0xff, 3, 0x5c, 1, 0x7e],
            vec![0, 0xcb, 0x3f, 0xff, 5, 0x5c, 3, 0, 0, 0x7e, 0],
            vec![
                0, 0xa4, 4, 0, 0x0b, 0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 1, 0, 1,
            ],
        ] {
            assert_eq!(view(&command), "apdu_unclassified");
        }
    }
}
