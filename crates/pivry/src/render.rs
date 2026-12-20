// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Text renderings of tool results.

use pivry::{
    AuthenticationMethod, Fascn, Hex, TerminalText,
    ssh::KeyKind,
    tool::{CardSummary, PrintedInfoReport},
};
use std::fmt::Write;
use x509_cert::name::Name;

fn hex_guid(card: &CardSummary) -> String {
    card.guid
        .map(|guid| Hex(&guid.0).to_string())
        .unwrap_or_default()
}

/// `list` default output, ending with a blank line.
pub fn list_text(card: &CardSummary) -> String {
    let guid = hex_guid(card);
    let short = if guid.is_empty() {
        "uninitialized".to_owned()
    } else {
        guid[..8].to_uppercase()
    };
    let chuid = if card.guid.is_none() {
        "not set (needs initialization)"
    } else if card.chuid_signed {
        "ok, signature present (unverified)"
    } else {
        "ok"
    };
    let mut out = format!(
        "{:>10}: {short}\n{:>10}: {}\n{:>10}: {chuid}\n",
        "card",
        "device",
        TerminalText(&card.reader),
        "chuid"
    );
    if !guid.is_empty() {
        let _ = writeln!(out, "{:>10}: {}", "guid", guid.to_uppercase());
    }
    if let Some(fascn) = &card.fascn {
        let _ = writeln!(out, "{:>10}: {}", "fasc-n", format_fascn(fascn));
    }
    if let Some(expiry) = card.expiry.as_deref().and_then(chuid_expiry) {
        let _ = writeln!(out, "{:>10}: {}", "expiry", TerminalText(&expiry));
    }
    if card.extended_apdu {
        let _ = writeln!(out, "{:>10}: supports extended-length APDUs", "xapdu");
    }
    if let Some(version) = card.yubikey_version {
        let _ = writeln!(
            out,
            "{:>10}: implements YubicoPIV extensions (v{}.{}.{})",
            "yubico", version.0, version.1, version.2
        );
    }
    if let Some(capability) = &card.card_capability {
        let mut parts = Vec::new();
        if capability.data_model == Some(0x10) {
            parts.push("PIV data model".to_owned());
        }
        if let Some(id) = &capability.card_id
            && id.len() >= 7
            && id.starts_with(&[0xa0, 0, 0, 1, 0x16])
        {
            parts.push(format!("Manuf {:02X}", id[5]));
            if id.len() > 7 {
                parts.push(format!("ID: {}", Hex(&id[7..]).to_string().to_uppercase()));
            }
        }
        if !parts.is_empty() {
            let _ = writeln!(out, "{:>10}: {}", "cardcap", parts.join(", "));
        }
    }
    if let Some(method) = card.authentication {
        let label = match method {
            AuthenticationMethod::ApplicationPin => "PIN*",
            AuthenticationMethod::GlobalPin => "global PIN*",
            AuthenticationMethod::OnCardComparison => "on-card comparison*",
        };
        let _ = writeln!(out, "{:>10}: {label}", "auth");
    }
    if !card.slots.is_empty() {
        let _ = writeln!(out, "{:>10}:", "slots");
        let _ = writeln!(out, "{:>10} ID   TYPE     BITS  CERTIFICATE", "");
        let mut slots = card.slots.iter().collect::<Vec<_>>();
        slots.sort_by_key(|slot| match slot.slot.id() {
            0x9e => 0,
            0x9a => 1,
            0x9c => 2,
            0x9d => 3,
            id => id as usize,
        });
        for slot in slots {
            let kind = match slot.kind {
                Some(KeyKind::P256 | KeyKind::P384) => "ECDSA",
                Some(KeyKind::Rsa(_)) => "RSA",
                Some(KeyKind::Ed25519) => "Ed25519",
                None => "?",
            };
            let bits = slot.bits.map(|n| n.to_string()).unwrap_or_default();
            let _ = writeln!(
                out,
                "{:>10} {:02x}   {kind:<8} {bits:<5} {}",
                "",
                slot.slot.id(),
                TerminalText(&pivy_dn(&slot.subject))
            );
        }
    }
    out.push('\n');
    out
}

fn format_fascn(fascn: &Fascn) -> String {
    let category = match fascn.organization_category {
        3 => "commercial".to_owned(),
        other => other.to_string(),
    };
    let association = match fascn.association {
        1 => "employee".to_owned(),
        other => other.to_string(),
    };
    format!(
        "{}-{}-{}-{}-{}/{category}:{}/{association}:{}",
        fascn.agency,
        fascn.system,
        fascn.credential_number,
        fascn.credential_series,
        fascn.individual_credential_issue,
        fascn.organization_id,
        fascn.person_id
    )
}

fn pivy_key_type(slot: &pivry::tool::SlotSummary) -> &'static str {
    match slot.kind {
        Some(KeyKind::P256) => "ecdsa-sha2-nistp256",
        Some(KeyKind::P384) => "ecdsa-sha2-nistp384",
        Some(KeyKind::Rsa(_)) => "ssh-rsa",
        Some(KeyKind::Ed25519) => "ssh-ed25519",
        None => "",
    }
}

fn pivy_slot_algorithm(slot: &pivry::tool::SlotSummary) -> &'static str {
    match (slot.kind, slot.bits) {
        (Some(KeyKind::P256), _) => "ECCP256",
        (Some(KeyKind::P384), _) => "ECCP384",
        (Some(KeyKind::Ed25519), _) => "ED25519",
        (Some(KeyKind::Rsa(_)), Some(1024)) => "RSA1024",
        (Some(KeyKind::Rsa(_)), Some(2048)) => "RSA2048",
        (Some(KeyKind::Rsa(_)), Some(3072)) => "RSA3072",
        (Some(KeyKind::Rsa(_)), Some(4096)) => "RSA4096",
        _ => "",
    }
}

/// `list -p`: pivy's reader, card metadata, algorithms and five slot records.
pub fn list_parseable(card: &CardSummary) -> String {
    let guid = hex_guid(card);
    let guid = if guid.is_empty() {
        "0".repeat(32)
    } else {
        guid
    };
    let version = card.yubikey_version.map_or_else(
        || "0.0.0".to_owned(),
        |v| format!("{}.{}.{}", v.0, v.1, v.2),
    );
    let mut out = format!(
        "{}:{}:{}:{}:{version}:{}:{}",
        TerminalText(&card.reader),
        guid,
        card.chuid_present,
        card.yubikey_version.is_some(),
        card.yubikey_serial.unwrap_or(0),
        pivy_algorithms(card).collect::<Vec<_>>().join(",")
    );
    for id in 0x9a..=0x9e {
        let _ = write!(out, ":{id:02X}");
        if let Some(slot) = card.slots.iter().find(|slot| slot.slot.id() == id) {
            let _ = write!(
                out,
                ";{};{};{}",
                TerminalText(&pivy_dn(&slot.subject)),
                pivy_key_type(slot),
                slot.bits.unwrap_or(0)
            );
        }
    }
    out
}

/// `list -j`: one pivy-shaped JSON object per card.
pub fn list_json(card: &CardSummary) -> String {
    let guid = hex_guid(card);
    let guid = if guid.is_empty() {
        "0".repeat(32)
    } else {
        guid
    };
    let short = if guid.is_empty() {
        "00000000"
    } else {
        &guid[..8]
    };
    let mut out = format!(
        "{{\"short_id\":\"{short}\",\"guid\":\"{guid}\",\"reader\":\"{}\",\"chuid\":",
        json_escape(&card.reader)
    );
    if card.chuid_present {
        let _ = write!(out, "{{\"signed\":{}", card.chuid_signed);
        if let Some(owner) = card.cardholder_uuid {
            let _ = write!(out, ",\"cardholder\":\"{}\"", Hex(&owner));
        }
        let fascn = card.fascn.as_ref().map(format_fascn).unwrap_or_default();
        let _ = write!(
            out,
            ",\"fasc-n\":\"{}\",\"expiry\":\"{}\",\"expired\":false}}",
            json_escape(&fascn),
            json_escape(
                card.expiry
                    .as_deref()
                    .and_then(|e| str::from_utf8(e).ok())
                    .unwrap_or("")
            )
        );
    } else {
        out.push_str("null");
    }
    let ykpiv = card.yubikey_version.is_some();
    let _ = write!(out, ",\"ykpiv\":{ykpiv}");
    if let Some(serial) = card.yubikey_serial {
        let _ = write!(out, ",\"serial\":{serial}");
    }
    if let Some(v) = card.yubikey_version {
        let _ = write!(out, ",\"ykpiv_version\":\"{}.{}.{}\"", v.0, v.1, v.2);
    }
    if let Some(uri) = &card.applet_uri {
        let _ = write!(out, ",\"applet_uri\":\"{}\"", json_escape(uri));
    }
    if let Some(label) = &card.applet_label {
        let _ = write!(out, ",\"applet\":\"{}\"", json_escape(label));
    }
    out.push_str(",\"auth\":{");
    for (index, (name, supported, method)) in [
        (
            "pin",
            card.discovery.as_ref().is_none_or(|d| d.application_pin),
            AuthenticationMethod::ApplicationPin,
        ),
        (
            "global_pin",
            card.discovery.as_ref().is_some_and(|d| d.global_pin),
            AuthenticationMethod::GlobalPin,
        ),
        (
            "biometrics",
            card.discovery
                .as_ref()
                .is_some_and(|d| d.on_card_comparison),
            AuthenticationMethod::OnCardComparison,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        if index > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "\"{name}\":{{\"supported\":{supported},\"default\":{}}}",
            card.authentication.or_else(|| {
                card.discovery
                    .is_none()
                    .then_some(AuthenticationMethod::ApplicationPin)
            }) == Some(method)
        );
    }
    let _ = write!(
        out,
        "}},\"vci_supported\":{},\"algorithms\":[",
        card.discovery
            .as_ref()
            .is_some_and(|d| d.virtual_contact_interface)
    );
    for (index, algorithm) in pivy_algorithms(card).enumerate() {
        if index > 0 {
            out.push(',');
        }
        let _ = write!(out, "\"{algorithm}\"");
    }
    out.push_str("],\"slots\":{");
    let mut slots = card.slots.iter().collect::<Vec<_>>();
    slots.sort_by_key(|slot| match slot.slot.id() {
        0x9e => 0,
        0x9a => 1,
        0x9c => 2,
        0x9d => 3,
        id => id as usize,
    });
    for (index, slot) in slots.into_iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        let name = match slot.slot.id() {
            0x9d => "key-mgmt".to_owned(),
            0x9e => "card-auth".to_owned(),
            0x82..=0x95 => format!("retired-{}", slot.slot.id() - 0x81),
            _ => slot.slot.name().unwrap_or("").to_owned(),
        };
        let _ = write!(
            out,
            "\"{:02x}\":{{\"name\":\"{}\",\"algorithm\":\"{}\",\"key_type\":\"{}\",\"key_size\":{},\"subject\":\"{}\",\"issuer\":\"{}\",\"cert_serial\":\"{}\",\"pubkey\":\"{}\"}}",
            slot.slot.id(),
            name,
            pivy_slot_algorithm(slot),
            pivy_key_type(slot),
            slot.bits.unwrap_or(0),
            json_escape(&pivy_dn(&slot.subject)),
            json_escape(&pivy_dn(&slot.issuer)),
            pivy_serial(slot.cert_serial.as_bytes()),
            json_escape(&slot.pubkey)
        );
    }
    out.push_str("}}");
    out
}

fn pivy_dn(name: &Name) -> String {
    let mut out = String::new();
    for rdn in &name.0 {
        for attribute in rdn.0.iter() {
            out.push('/');
            out.push_str(&attribute.to_string());
        }
    }
    out
}

/// The DER INTEGER `der` as pivy prints it (`BN_bn2hex`): uppercase,
/// sign and leading zero bytes dropped, `-` for negatives, `0` for zero.
fn pivy_serial(der: &[u8]) -> String {
    let negative = der.first().is_some_and(|byte| byte & 0x80 != 0);
    let mut magnitude = der.to_vec();
    if negative {
        let mut carry = true;
        for byte in magnitude.iter_mut().rev() {
            (*byte, carry) = (!*byte).overflowing_add(u8::from(carry));
        }
    }
    let start = magnitude.iter().position(|&byte| byte != 0);
    let Some(start) = start else {
        return "0".into();
    };
    let hex = Hex(&magnitude[start..]).to_string().to_uppercase();
    if negative { format!("-{hex}") } else { hex }
}

/// The applet's algorithms that pivy names, in its names.
fn pivy_algorithms(card: &CardSummary) -> impl Iterator<Item = &'static str> {
    card.algorithms.iter().copied().filter_map(pivy_algorithm)
}

fn pivy_algorithm(code: u32) -> Option<&'static str> {
    Some(match code {
        0x03 => "3DES",
        0x06 => "RSA1024",
        0x07 => "RSA2048",
        0x05 => "RSA3072",
        0x16 => "RSA4096",
        0x08 => "AES128",
        0x0a => "AES192",
        0x0c => "AES256",
        0x11 => "ECCP256",
        0x14 => "ECCP384",
        0x27 => "SM-CS2-ECCP256",
        0x2e => "SM-CS7-ECCP384",
        0xe0 => "ED25519",
        0xe1 => "X25519",
        0xf0 => "ECCP256-SHA1",
        0xf1 => "ECCP256-SHA256",
        0xf2 => "ECCP384-SHA1",
        0xf3 => "ECCP384-SHA256",
        0xf4 => "ECCP384-SHA384",
        _ => return None,
    })
}

fn chuid_expiry(bytes: &[u8]) -> Option<String> {
    if bytes.len() != 8 || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let date = std::str::from_utf8(bytes).ok()?;
    Some(format!("{}-{}-{}", &date[..4], &date[4..6], &date[6..8]))
}

pub(crate) fn json_escape(value: &str) -> String {
    let mut out = String::new();
    for character in value.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// `pinfo` output.
pub fn pinfo(value: &PrintedInfoReport) -> String {
    let mut out = String::new();
    for (label, field) in [
        ("name", &value.name),
        ("affiliation", &value.affiliation),
        ("expiry", &value.expiry),
        ("serial", &value.serial),
        ("issuer", &value.issuer),
    ] {
        let _ = writeln!(
            out,
            "{label:>12}: {}",
            TerminalText(field.as_deref().unwrap_or(""))
        );
    }
    let organization = [&value.organization_line_1, &value.organization_line_2];
    if organization.iter().any(|line| line.is_some()) {
        let [first, second] = organization.map(|line| line.as_deref().unwrap_or(""));
        let _ = writeln!(
            out,
            "{:>12}: {}\n{:>12}  {}",
            "organization",
            TerminalText(first),
            "",
            TerminalText(second)
        );
    }
    if value.admin_key_stored {
        let _ = writeln!(out, "{:>12}: contains admin key", "yubico");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use pivry::{CardCapability, Guid, Slot, YubiKeyVersion, tool::SlotSummary};
    use std::str::FromStr;
    use x509_cert::{Certificate, der::Decode, serial_number::SerialNumber};

    fn alice() -> SlotSummary {
        SlotSummary {
            slot: Slot::AUTHENTICATION,
            kind: Some(KeyKind::P256),
            bits: Some(256),
            subject: Name::from_str("CN=Alice").unwrap(),
            issuer: Name::from_str("CN=Issuer").unwrap(),
            cert_serial: SerialNumber::new(&[1]).unwrap(),
            pubkey: "ecdsa-sha2-nistp256 AAAA".into(),
        }
    }

    #[test]
    fn list_shows_card_metadata() {
        let card = CardSummary {
            reader: "YubiKey".into(),
            guid: Some(Guid([0x42; 16])),
            chuid_present: true,
            fascn: Some(Fascn::zero()),
            expiry: Some(b"20361109".to_vec()),
            extended_apdu: true,
            yubikey_version: Some(YubiKeyVersion(4, 3, 7)),
            card_capability: Some(CardCapability {
                card_id: Some(vec![0xa0, 0, 0, 1, 0x16, 0xff, 2, 0x96, 0x37]),
                ..CardCapability::default()
            }),
            authentication: Some(AuthenticationMethod::ApplicationPin),
            ..CardSummary::default()
        };
        let text = list_text(&card);
        for detail in [
            "card: 42424242",
            "guid: 42424242424242424242424242424242",
            "fasc-n: 0000-0000-000000-0-1/commercial:0000/employee:0000000000",
            "expiry: 2036-11-09",
            "xapdu: supports extended-length APDUs",
            "yubico: implements YubicoPIV extensions (v4.3.7)",
            "cardcap: PIV data model, Manuf FF, ID: 9637",
            "auth: PIN*",
        ] {
            assert!(text.contains(detail), "missing {detail} from {text}");
        }
        let json = list_json(&card);
        assert!(json.contains("\"ykpiv_version\":\"4.3.7\""));
        assert!(
            json.contains(
                "\"fasc-n\":\"0000-0000-000000-0-1/commercial:0000/employee:0000000000\""
            )
        );
    }

    #[test]
    fn list_formats() {
        {
            let information = PrintedInfoReport {
                name: Some("Alice".into()),
                admin_key_stored: true,
                ..PrintedInfoReport::default()
            };
            let output = pinfo(&information);
            assert!(output.contains("name: Alice"));
            assert!(output.contains("contains admin key"));
        }
        let card = CardSummary {
            reader: "Reader \"A\"".into(),
            guid: Some(Guid([0x42; 16])),
            chuid_present: true,
            chuid_signed: false,
            slots: vec![alice()],
            ..CardSummary::default()
        };
        assert!(list_text(&card).contains("9a   ECDSA    256   /CN=Alice"));
        let guid = "42".repeat(16);
        assert_eq!(
            list_parseable(&card),
            format!(
                "Reader \"A\":{guid}:true:false:0.0.0:0::9A;/CN=Alice;ecdsa-sha2-nistp256;256:9B:9C:9D:9E"
            )
        );
        let json = list_json(&card);
        assert!(json.contains(&format!("\"guid\":\"{guid}\"")));
        assert!(json.contains("\"chuid\":{\"signed\":false"));
        assert!(json.contains("\"key_type\":\"ecdsa-sha2-nistp256\",\"key_size\":256"));
    }

    #[test]
    fn list_output_contract_fixtures() {
        let card = CardSummary {
            reader: "Reader A".into(),
            guid: Some(Guid([0x42; 16])),
            chuid_present: true,
            cardholder_uuid: Some([0xaa; 16]),
            expiry: Some(b"20361109".to_vec()),
            yubikey_version: Some(YubiKeyVersion(5, 7, 1)),
            yubikey_serial: Some(1234),
            // pivy leaves out algorithms it has no name for.
            algorithms: vec![0x11, 0x99, 0x07],
            applet_label: Some("PIV".into()),
            applet_uri: Some("urn:piv".into()),
            slots: vec![alice()],
            ..CardSummary::default()
        };
        assert_eq!(
            format!("{}\n", list_parseable(&card)),
            include_str!("../tests/fixtures/list.parseable")
        );
        assert_eq!(
            format!("{}\n", list_json(&card)),
            include_str!("../tests/fixtures/list.jsonl")
        );
    }

    #[test]
    fn blank_card_uses_pivy_zero_guid() {
        let card = CardSummary {
            reader: "Reader B".into(),
            ..CardSummary::default()
        };
        assert!(list_parseable(&card).starts_with(&format!("Reader B:{}:false:", "0".repeat(32))));
        let json = list_json(&card);
        assert!(json.contains(&format!("\"guid\":\"{}\"", "0".repeat(32))));
        assert!(json.contains("\"chuid\":null"));
    }

    #[test]
    fn card_text_does_not_emit_terminal_controls() {
        let card = CardSummary {
            reader: "Reader\u{1b}[31m\u{9b}".into(),
            guid: None,
            chuid_signed: false,
            slots: vec![SlotSummary {
                slot: Slot::AUTHENTICATION,
                kind: None,
                bits: None,
                subject: Name::from_str("CN=Alice\n\u{7f}").unwrap(),
                issuer: Name::default(),
                cert_serial: SerialNumber::new(&[0]).unwrap(),
                pubkey: String::new(),
            }],
            ..CardSummary::default()
        };
        let printed = PrintedInfoReport {
            name: Some("Alice\r\u{1b}[2J".into()),
            organization_line_1: Some("X\u{85}Y".into()),
            ..PrintedInfoReport::default()
        };
        for output in [
            list_text(&card),
            list_parseable(&card),
            list_json(&card),
            pinfo(&printed),
        ] {
            assert!(output.chars().all(|c| c == '\n' || !c.is_control()));
        }
        assert!(list_text(&card).contains("\\u{1b}"));
        assert!(list_json(&card).contains("\\u001b"));
        assert!(pinfo(&printed).contains("\\u{d}"));
    }

    #[test]
    fn pivy_dn_and_serial_of_a_certificate() {
        let der = include_bytes!("../../pivry-core/tests/fixtures/p256.der");
        let tbs = Certificate::from_der(der).unwrap().tbs_certificate;
        assert_eq!(pivy_dn(&tbs.subject), "/CN=pivry-p256");
        assert_eq!(
            pivy_serial(tbs.serial_number.as_bytes()),
            "339D7FDA082B8323E3412DE6132A1C0D331B3364"
        );
        // Certificate order, most significant RDN first.
        let name = Name::from_str("CN=Alice,O=Example").unwrap();
        assert_eq!(pivy_dn(&name), "/O=Example/CN=Alice");
    }

    #[test]
    fn chuid_expiry_needs_eight_digits() {
        assert_eq!(chuid_expiry(b"20361109").as_deref(), Some("2036-11-09"));
        for bad in [&b"2036110"[..], b"2036-1109", b"203611090"] {
            assert_eq!(chuid_expiry(bad), None);
        }
    }

    #[test]
    fn pivy_serial_matches_bn_bn2hex() {
        assert_eq!(pivy_serial(&[0x00, 0x89, 0x0a]), "890A");
        assert_eq!(pivy_serial(&[0x09, 0x89]), "0989");
        assert_eq!(pivy_serial(&[0x00]), "0");
        assert_eq!(pivy_serial(&[0xff, 0x7f]), "-81");
        assert_eq!(pivy_serial(&[0xff, 0x00]), "-0100");
    }
}
