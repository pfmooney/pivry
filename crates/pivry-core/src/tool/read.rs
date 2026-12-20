// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Read-only card inspection.

use super::{ask, slot_identity, spare_last_attempt};
use crate::{
    Error, ErrorKind, Step,
    card::{CardSource, Selector, SkippedReader, pin_reference},
    prompt::{PromptProvider, SecretKind},
    ssh::{self, KeyKind},
};
use buffers::{Arena, ProtectedView};
use piv::{
    AuthenticationMethod, CardCapability, Discovery, Fascn, Guid, Identity, PinCode, PinCodeRef,
    RsaSize, Session, Slot, Transport, YubiKeyVersion,
};
use x509_cert::der::pem::{self, LineEnding};
use x509_cert::{Certificate, der::Decode, name::Name, serial_number::SerialNumber};

/// Cards found by [`list`].
#[derive(Debug)]
pub struct ListReport {
    pub cards: Vec<CardSummary>,
    /// Readers whose card could not be probed.
    pub skipped: Vec<SkippedReader>,
}

/// One card. Failures after selection are kept in `errors`; the other
/// fields hold what could be read.
#[derive(Debug, Default)]
pub struct CardSummary {
    pub reader: String,
    /// `None` for a blank card.
    pub guid: Option<Guid>,
    pub chuid_present: bool,
    /// The CHUID carries a signature, not verified.
    pub chuid_signed: bool,
    pub cardholder_uuid: Option<[u8; 16]>,
    pub fascn: Option<Fascn>,
    /// CHUID expiration as stored: YYYYMMDD by the standard, unchecked.
    pub expiry: Option<Vec<u8>>,
    pub extended_apdu: bool,
    pub yubikey_version: Option<YubiKeyVersion>,
    pub yubikey_serial: Option<u32>,
    pub applet_label: Option<String>,
    pub applet_uri: Option<String>,
    /// Algorithm IDs the applet advertises.
    pub algorithms: Vec<u32>,
    pub card_capability: Option<CardCapability>,
    pub authentication: Option<AuthenticationMethod>,
    pub discovery: Option<Discovery>,
    pub slots: Vec<SlotSummary>,
    pub errors: Vec<Error>,
}

/// A slot holding a certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotSummary {
    pub slot: Slot,
    pub kind: Option<KeyKind>,
    pub bits: Option<u16>,
    pub subject: Name,
    pub issuer: Name,
    pub cert_serial: SerialNumber,
    /// The certificate key as an OpenSSH public key, or empty.
    pub pubkey: String,
}

/// Read a slot's certificate as PEM, without validating its trust chain.
pub fn cert(arena: &Arena, card: &Selector, slot: Slot) -> Result<String, Error> {
    let mut card = card.unique(arena)?;
    card.with_session(|session| {
        let der = slot_certificate(session, slot)?;
        cert_pem(&der)
    })
    .map_err(|error| error.context(Step::ReadSlot(slot)))
}

fn cert_pem(der: &[u8]) -> Result<String, Error> {
    Certificate::from_der(der).map_err(|_| Error::invalid_data())?;
    pem::encode_string("CERTIFICATE", LineEnding::LF, der).map_err(|_| Error::invalid_data())
}

/// Read a slot's certificate key as an OpenSSH public key line.
pub fn pubkey(arena: &Arena, card: &Selector, slot: Slot) -> Result<String, Error> {
    let mut card = card.unique(arena)?;
    let guid = card.guid().unwrap_or_default();
    card.with_session(|session| {
        let identity = slot_identity(session, slot)?;
        pubkey_line(&identity, guid)
    })
    .map_err(|error| error.context(Step::ReadSlot(slot)))
}

fn pubkey_line(identity: &Identity, guid: Guid) -> Result<String, Error> {
    let key = ssh::identity(identity).map_err(|_| Error::invalid_data())?;
    let public =
        ssh_key::PublicKey::from_bytes(&key.key_blob).map_err(|_| Error::invalid_data())?;
    let guid = crate::Hex(&guid.0).to_string();
    Ok(format!(
        "{} PIV_slot_{:02X}@{} \"{}\"\n",
        public.to_openssh().map_err(|_| Error::invalid_data())?,
        identity.slot.id(),
        guid,
        crate::TerminalText(&key.subject)
    ))
}

fn slot_certificate<T: Transport>(session: &mut Session<T>, slot: Slot) -> Result<Vec<u8>, Error>
where
    T::Error: Into<Error>,
{
    session
        .certificate(slot)
        .map_err(Error::from)
        .map_err(|error| match error {
            Error::NotFound => Error::EmptySlot(slot),
            other => other,
        })
}

/// Printed Information fields. A management key stored in the object is
/// reported only as present, never returned.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrintedInfoReport {
    pub name: Option<String>,
    pub affiliation: Option<String>,
    pub expiry: Option<String>,
    pub serial: Option<String>,
    pub issuer: Option<String>,
    pub organization_line_1: Option<String>,
    pub organization_line_2: Option<String>,
    pub admin_key_stored: bool,
}

impl From<piv::PrintedInformation> for PrintedInfoReport {
    fn from(value: piv::PrintedInformation) -> Self {
        Self {
            admin_key_stored: value
                .admin_key()
                .is_some_and(|key| !key.protected_bytes().is_empty()),
            name: value.name,
            affiliation: value.affiliation,
            expiry: value.expiry,
            serial: value.serial,
            issuer: value.issuer,
            organization_line_1: value.organization_line_1,
            organization_line_2: value.organization_line_2,
        }
    }
}

/// Summarize every matching card. Read retired slots named by key history;
/// `all_retired` probes the full retired range.
pub fn list(arena: &Arena, card: &Selector, all_retired: bool) -> Result<ListReport, Error> {
    let scan = card.scan(arena)?;
    let cards = scan
        .cards
        .into_iter()
        .map(|mut card| {
            let mut summary = CardSummary {
                reader: card.reader().to_owned(),
                guid: card.guid(),
                ..CardSummary::default()
            };
            if let Err(e) = card.with_session(|s| summarize(s, all_retired, &mut summary)) {
                summary.errors.push(e);
            }
            summary
        })
        .collect();
    Ok(ListReport {
        cards,
        skipped: scan.skipped,
    })
}

pub(super) fn summarize<T: Transport>(
    session: &mut Session<T>,
    all_retired: bool,
    card: &mut CardSummary,
) -> Result<(), Error>
where
    T::Error: Into<Error>,
{
    if card.guid.is_some() {
        match session.chuid() {
            Ok(chuid) => {
                card.chuid_present = true;
                card.chuid_signed = chuid.signature.is_some();
                card.cardholder_uuid = chuid.cardholder_uuid;
                match chuid.parsed_fascn() {
                    Ok(fascn) => card.fascn = fascn,
                    Err(_) => card.record(Error::invalid_data())?,
                }
                card.expiry = chuid.expiry;
            }
            Err(e) => card.record(Error::from(e).context(Step::ReadChuid))?,
        }
    }
    match session.card_capability() {
        Ok(capability) => card.card_capability = Some(capability),
        Err(piv::Error::Status(status)) if status.is_absent() => {}
        Err(e) => card.record(e.into())?,
    }
    match session.discovery() {
        Ok(discovery) => {
            card.authentication = discovery.preferred;
            card.discovery = Some(discovery);
        }
        Err(piv::Error::Status(status)) if status.is_absent() || status.is_unknown_object() => {
            card.authentication = Some(AuthenticationMethod::ApplicationPin);
        }
        Err(e) => card.record(e.into())?,
    }
    let select_extended = match session.select_properties() {
        Ok(properties) => properties.is_some_and(|p| {
            card.applet_label = p.label;
            card.applet_uri = p.uri;
            card.algorithms = p.algorithms;
            p.extended_apdu.is_some()
        }),
        Err(e) => {
            card.record(e.into())?;
            false
        }
    };
    match session.yubikey() {
        Ok(mut yubikey) => {
            let version = yubikey.version();
            card.yubikey_version = Some(version);
            if version >= YubiKeyVersion(5, 0, 0) {
                match yubikey.serial() {
                    Ok(serial) => card.yubikey_serial = Some(serial),
                    Err(e) => card.record(e.into())?,
                }
            }
        }
        Err(piv::Error::Status(_)) => {}
        Err(e) => card.record(e.into())?,
    }
    card.extended_apdu =
        session.supports_extended_apdu() && (select_extended || card.yubikey_version.is_some());
    let retired_count = match session.key_history() {
        Ok(history) => history.on_card.min(20),
        Err(piv::Error::Status(status)) if status.is_absent() => 0,
        Err(e) => {
            card.record(e.into())?;
            0
        }
    };
    let retired = if all_retired { 20 } else { retired_count };
    for slot in Slot::STANDARD
        .into_iter()
        .chain(Slot::retired().take(usize::from(retired)))
    {
        // Skip slots as pivy's `piv_read_all_certs` does; record other errors.
        match session.identity(slot) {
            Ok(identity) => match Certificate::from_der(&identity.certificate_der) {
                Ok(cert) => {
                    let key = ssh::identity(&identity).ok();
                    let (kind, bits) = key
                        .as_ref()
                        .map(|key| (Some(key.kind), Some(key_bits(key.kind))))
                        .unwrap_or((None, None));
                    let pubkey = key
                        .as_ref()
                        .and_then(|key| ssh_key::PublicKey::from_bytes(&key.key_blob).ok())
                        .and_then(|key| key.to_openssh().ok())
                        .unwrap_or_default();
                    let tbs = cert.tbs_certificate;
                    card.slots.push(SlotSummary {
                        slot,
                        kind,
                        bits,
                        subject: tbs.subject,
                        issuer: tbs.issuer,
                        cert_serial: tbs.serial_number,
                        pubkey,
                    });
                }
                Err(_) => tracing::debug!(%slot, "skipping corrupt certificate slot"),
            },
            Err(piv::Error::Status(status)) if status.is_absent() => {}
            Err(e) if e.is_unreadable_certificate() => {
                tracing::debug!(%slot, "skipping unreadable certificate slot");
            }
            Err(e) => card.record(Error::from(e).context(Step::ReadSlot(slot)))?,
        }
    }
    Ok(())
}

fn key_bits(kind: KeyKind) -> u16 {
    match kind {
        KeyKind::P256 | KeyKind::Ed25519 => 256,
        KeyKind::P384 => 384,
        KeyKind::Rsa(size) => match size {
            RsaSize::Bits1024 => 1024,
            RsaSize::Bits2048 => 2048,
            RsaSize::Bits3072 => 3072,
            RsaSize::Bits4096 => 4096,
        },
    }
}

impl CardSummary {
    /// Keep a failure and go on, unless the card is gone.
    fn record(&mut self, error: Error) -> Result<(), Error> {
        if error.kind() == ErrorKind::CardLost {
            return Err(error);
        }
        self.errors.push(error);
        Ok(())
    }
}

/// Read Printed Information from the one matching card. Only if the card
/// demands it is the PIN verified: `pin`, or one prompted for. A PIN with
/// one attempt left is not tried ([`Error::LastAttempt`]).
pub fn pinfo(
    arena: &Arena,
    card: &Selector,
    pin: Option<PinCode>,
    prompts: &dyn PromptProvider,
) -> Result<PrintedInfoReport, Error> {
    let mut card = card.unique(arena)?;
    #[expect(
        clippy::redundant_closure,
        reason = "the fn item is not lifetime-generic"
    )]
    let reference = match card.with_session(|s| read_or_reference(s))? {
        PinfoRead::Ready(information) => return Ok(information),
        PinfoRead::NeedsPin(reference) => reference,
    };
    let pin = pin.map_or_else(|| ask(arena, prompts, SecretKind::Pin), Ok)?;
    card.with_session(|s| {
        s.verify_pin(reference, &pin)
            .map_err(|e| Error::from(e).context(Step::VerifyPin))?;
        printed(s)
    })
}

/// Printed Information if readable without a PIN; otherwise the PIN to
/// verify first.
enum PinfoRead {
    Ready(PrintedInfoReport),
    NeedsPin(PinCodeRef),
}

fn read_or_reference<T: Transport>(session: &mut Session<T>) -> Result<PinfoRead, Error>
where
    T::Error: Into<Error>,
{
    match printed(session) {
        Err(e) if matches!(e.root(), Error::AuthRequired) => {}
        result => return result.map(PinfoRead::Ready),
    }
    let reference = pin_reference(session)?;
    let status = session
        .pin_status(reference)
        .map_err(|e| Error::from(e).context(Step::VerifyPin))?;
    spare_last_attempt(status, false)?;
    Ok(PinfoRead::NeedsPin(reference))
}

fn printed<T: Transport>(session: &mut Session<T>) -> Result<PrintedInfoReport, Error>
where
    T::Error: Into<Error>,
{
    session
        .printed_information()
        .map(Into::into)
        .map_err(|e| Error::from(e).context(Step::PrintedInformation))
}

#[cfg(test)]
mod tests {
    use super::*;
    use buffers::SecretBuffer;
    use piv::test_support::{Script, certificate, get_data, object};

    const CERT: &[u8] = include_bytes!("../../tests/fixtures/p256.der");
    const ABSENT: [u8; 2] = [0x6a, 0x82];
    const PINFO: [u8; 3] = [0x5f, 0xc1, 0x09];
    const DISCOVERY: [u8; 9] = [0, 0xcb, 0x3f, 0xff, 3, 0x5c, 1, 0x7e, 0];

    #[test]
    fn pubkey_line_uses_pivy_comment_and_certificate_key() {
        let identity = Identity {
            slot: Slot::AUTHENTICATION,
            certificate_der: CERT.to_vec(),
            public_key: piv::PublicKey {
                spki_der: Vec::new(),
            },
        };
        let line = pubkey_line(&identity, Guid([0x42; 16])).unwrap();
        assert!(line.starts_with("ecdsa-sha2-nistp256 "));
        assert!(line.contains(" PIV_slot_9A@42424242424242424242424242424242 \""));
        assert!(line.ends_with("\"\n"));
    }

    #[test]
    fn cert_pem_is_single_certificate_with_lf_lines() {
        let pem = cert_pem(CERT).unwrap();
        assert!(pem.starts_with("-----BEGIN CERTIFICATE-----\n"));
        assert!(pem.ends_with("-----END CERTIFICATE-----\n"));
        assert_eq!(pem.matches("-----BEGIN CERTIFICATE-----").count(), 1);
        assert!(cert_pem(b"not DER").is_err());
    }

    #[test]
    fn missing_slot_certificate_is_reported_as_empty_slot() {
        let mut script = Script::selected([(get_data(&[0x5f, 0xc1, 0x05]), ABSENT.to_vec())]);
        let mut session = Session::select(&mut script, &Arena::new().unwrap()).unwrap();
        assert!(matches!(
            slot_certificate(&mut session, Slot::AUTHENTICATION),
            Err(Error::EmptySlot(Slot::AUTHENTICATION))
        ));
        session.finish();
        assert!(script.done());
    }

    #[test]
    fn list_skips_slots_like_pivy_and_records_other_errors() {
        let mut script = Script::selected([
            (get_data(&[0x5f, 0xc1, 0x07]), ABSENT.to_vec()),
            (DISCOVERY.to_vec(), vec![0x6a, 0x80]),
            (vec![0, 0xfd, 0, 0, 0], vec![0x6d, 0]),
            (get_data(&[0x5f, 0xc1, 0x0c]), ABSENT.to_vec()),
            (get_data(&[0x5f, 0xc1, 0x05]), certificate(CERT)),
            (get_data(&[0x5f, 0xc1, 0x0a]), certificate(b"not DER")),
            (get_data(&[0x5f, 0xc1, 0x0b]), vec![0x69, 0x82]),
            (get_data(&[0x5f, 0xc1, 0x01]), vec![0x6f, 0]),
        ]);
        let mut session = Session::select(&mut script, &Arena::new().unwrap()).unwrap();
        let mut card = CardSummary {
            reader: "r".into(),
            ..CardSummary::default()
        };
        summarize(&mut session, false, &mut card).unwrap();
        session.finish();
        assert!(script.done());
        assert_eq!(
            card.authentication,
            Some(AuthenticationMethod::ApplicationPin)
        );
        assert!(card.discovery.is_none());
        assert_eq!(card.slots.len(), 1);
        assert_eq!(card.slots[0].slot, Slot::AUTHENTICATION);
        assert!(!card.slots[0].subject.0.is_empty());
        // Corrupt (9C) and refused (9D) slots are skipped; pivy aborts on
        // other errors, which are kept here.
        assert!(matches!(
            card.errors.as_slice(),
            [Error::Step(Step::ReadSlot(Slot::CARD_AUTHENTICATION), _)]
        ));
    }

    fn read(steps: Vec<(Vec<u8>, Vec<u8>)>) -> Result<PinfoRead, Error> {
        let mut script = Script::selected(steps);
        let mut session = Session::select(&mut script, &Arena::new().unwrap()).unwrap();
        let result = read_or_reference(&mut session);
        session.finish();
        assert!(script.done());
        result
    }

    #[test]
    fn pinfo_reports_but_never_returns_admin_key() {
        let mut stored = piv::PrintedInformation::default();
        stored.name = Some("Alice".into());
        let arena = Arena::new().unwrap();
        stored.set_admin_key(Some(SecretBuffer::copy_from(&arena, &[7; 24]).unwrap()));
        let body = stored.encode(&arena).unwrap();
        let read = read(vec![(get_data(&PINFO), object(body.expose()))]);
        let PinfoRead::Ready(information) = read.unwrap() else {
            panic!("printed information should be readable");
        };
        assert_eq!(information.name.as_deref(), Some("Alice"));
        assert!(information.admin_key_stored);
    }

    #[test]
    fn pinfo_needs_pin_only_on_auth_required_and_spares_last_attempt() {
        let steps = |retries: u8| {
            vec![
                (get_data(&PINFO), vec![0x69, 0x82]),
                (DISCOVERY.to_vec(), ABSENT.to_vec()),
                (vec![0, 0x20, 0, 0x80], vec![0x63, 0xc0 | retries]),
            ]
        };
        assert!(matches!(
            read(steps(3)),
            Ok(PinfoRead::NeedsPin(PinCodeRef::Application))
        ));
        assert!(matches!(read(steps(1)), Err(Error::LastAttempt)));
        assert!(matches!(read(steps(0)), Err(Error::Blocked)));
        let absent = read(vec![(get_data(&PINFO), ABSENT.to_vec())]);
        assert!(matches!(
            absent,
            Err(Error::Step(Step::PrintedInformation, _))
        ));
    }

    #[test]
    fn discovery_absent_or_rejected_falls_back_to_application_pin() {
        let reference = |reply: Vec<u8>| {
            let mut script = Script::selected([(DISCOVERY.to_vec(), reply)]);
            let mut session = Session::select(&mut script, &Arena::new().unwrap()).unwrap();
            let result = pin_reference(&mut session);
            session.finish();
            assert!(script.done());
            result
        };
        for status in [ABSENT, [0x6a, 0x88], [0x6a, 0x80], [0x6a, 0x81]] {
            assert!(
                matches!(reference(status.to_vec()), Ok(PinCodeRef::Application)),
                "{status:02x?}"
            );
        }
        // As in pivy, a refused read or a malformed object is still an error.
        assert!(reference(vec![0x69, 0x82]).is_err());
        assert!(reference(object(&[0x01, 0])).is_err());
    }
}
