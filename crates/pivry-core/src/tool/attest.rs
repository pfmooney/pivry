// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! YubiKey slot attestation.

use crate::{
    Error, Step,
    card::{CardSource, Selector},
};
use buffers::Arena;
use piv::{Session, Slot, Transport};
use x509_cert::{
    Certificate,
    der::{
        Decode,
        pem::{self, LineEnding},
    },
};

/// A slot's attestation certificate and the device certificate that signed
/// it, both DER.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attestation {
    pub slot: Vec<u8>,
    pub device: Vec<u8>,
}

impl Attestation {
    /// Both certificates as PEM, slot first.
    pub fn to_pem(&self) -> Result<String, Error> {
        [&self.slot, &self.device]
            .into_iter()
            .map(|der| {
                pem::encode_string("CERTIFICATE", LineEnding::LF, der)
                    .map_err(|_| Error::invalid_data())
            })
            .collect()
    }
}

/// Attest the key in `slot`, which must hold a certificate. Both returned
/// certificates parse as X.509.
pub fn attest(arena: &Arena, card: &Selector, slot: Slot) -> Result<Attestation, Error> {
    card.unique(arena)
        .and_then(|mut card| card.with_session(|s| read(s, slot)))
        .map_err(|e| e.context(Step::Attest(slot)))
}

fn read<T: Transport>(session: &mut Session<T>, slot: Slot) -> Result<Attestation, Error>
where
    T::Error: Into<Error>,
{
    if let Err(e) = session.certificate(slot) {
        return Err(match Error::from(e) {
            Error::NotFound => Error::EmptySlot(slot),
            e => e,
        });
    }
    let attestation = super::yubikey(session)?.attest(slot)?;
    let device = session.certificate(Slot::ATTESTATION)?;
    for der in [&attestation, &device] {
        Certificate::from_der(der).map_err(|_| Error::invalid_data())?;
    }
    Ok(Attestation {
        slot: attestation,
        device,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use piv::test_support::{OK, Script, certificate, get_data};

    const CERT: &[u8] = include_bytes!("../../tests/fixtures/p256.der");
    const VERSION: [u8; 5] = [0, 0xfd, 0, 0, 0];
    const ATTEST_9A: [u8; 5] = [0, 0xf9, 0x9a, 0, 0];

    fn run(steps: Vec<(Vec<u8>, Vec<u8>)>) -> Result<Attestation, Error> {
        let mut script = Script::selected(steps);
        let mut session = Session::select(&mut script, &Arena::new().unwrap()).unwrap();
        let result = read(&mut session, Slot::AUTHENTICATION);
        session.finish();
        assert!(script.done());
        result
    }

    fn with_ok(data: &[u8]) -> Vec<u8> {
        [data, &OK].concat()
    }

    #[test]
    fn returns_both_certificates_as_pem() {
        let attestation = run(vec![
            (get_data(&[0x5f, 0xc1, 0x05]), certificate(CERT)),
            (VERSION.to_vec(), with_ok(&[5, 4, 3])),
            (ATTEST_9A.to_vec(), with_ok(CERT)),
            (get_data(&[0x5f, 0xff, 0x01]), certificate(CERT)),
        ])
        .unwrap();
        assert_eq!((&*attestation.slot, &*attestation.device), (CERT, CERT));
        let pem = attestation.to_pem().unwrap();
        assert_eq!(pem.matches("-----BEGIN CERTIFICATE-----\n").count(), 2);
        assert_eq!(pem.matches("-----END CERTIFICATE-----\n").count(), 2);
    }

    #[test]
    fn requires_slot_certificate_yubikey_and_valid_der() {
        let empty = run(vec![(get_data(&[0x5f, 0xc1, 0x05]), vec![0x6a, 0x82])]);
        assert!(matches!(empty, Err(Error::EmptySlot(Slot::AUTHENTICATION))));
        let other = run(vec![
            (get_data(&[0x5f, 0xc1, 0x05]), certificate(CERT)),
            (VERSION.to_vec(), vec![0x6d, 0]),
        ]);
        assert!(matches!(other, Err(Error::NotYubiKey)));
        let bad = run(vec![
            (get_data(&[0x5f, 0xc1, 0x05]), certificate(CERT)),
            (VERSION.to_vec(), with_ok(&[5, 4, 3])),
            (ATTEST_9A.to_vec(), with_ok(CERT)),
            (get_data(&[0x5f, 0xff, 0x01]), certificate(b"not DER")),
        ]);
        assert!(matches!(bad, Err(Error::Card(_))));
    }
}
