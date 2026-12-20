// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Standard PIV identity objects for a new card.

use super::admin::{AdminAuth, AdminKeySource, with_admin};
use crate::{
    Error, Step,
    card::{CardSource, Selector},
};
use buffers::Arena;
use piv::{Admin, CardCapability, Chuid, Fascn, Guid, PrintedInformation, PrintedValue, Transport};
use std::{
    io,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use x509_cert::der::DateTime;

/// Identity values for [`init`]. FASC-N fields are decimal digits.
#[derive(Debug, Clone)]
pub struct InitFields {
    pub agency_code: Option<String>,
    pub system_code: Option<String>,
    pub credential_number: Option<String>,
    pub person_id: Option<String>,
    /// Printed name; "pivy user" if `None`.
    pub name: Option<String>,
    pub affiliation: Option<String>,
    pub issuer: Option<String>,
    /// Printed serial number; a YubiKey's own serial if `None`.
    pub serial: Option<String>,
    /// Validity of the CHUID, Printed Information and, in setup, the
    /// certificates.
    pub lifetime: Duration,
}

impl InitFields {
    pub const DEFAULT_LIFETIME: Duration = Duration::from_secs(3650 * 86_400);
}

impl Default for InitFields {
    fn default() -> Self {
        Self {
            agency_code: None,
            system_code: None,
            credential_number: None,
            person_id: None,
            name: None,
            affiliation: None,
            issuer: None,
            serial: None,
            lifetime: Self::DEFAULT_LIFETIME,
        }
    }
}

/// Write the card capability container, a CHUID with a new random GUID, and
/// Printed Information; returns the card's previous GUID and the new one.
/// Blank cards qualify. Nothing is written unless management-key
/// authentication succeeds. Without a given key, only the factory key is
/// tried.
pub fn init(
    arena: &Arena,
    card: &Selector,
    mut auth: AdminAuth,
    fields: InitFields,
) -> Result<(Option<Guid>, Guid), Error> {
    auth.key.get_or_insert(AdminKeySource::Default);
    let mut objects = Objects::new(&fields, random()?, unix_now()?)?;
    let mut card = card.unique(arena)?;
    let previous = card.guid();
    card.with_session(|s| with_admin(s, &auth, |admin| objects.write(admin)))?;
    tracing::info!("PIV identity objects written");
    Ok((previous, objects.chuid.guid))
}

/// The objects [`init`] writes.
pub(super) struct Objects {
    capability: CardCapability,
    pub chuid: Chuid,
    printed: PrintedInformation,
}

impl Objects {
    /// Builds objects from 30 random bytes: 14 for the card ID, 16 for the
    /// GUID.
    pub fn new(fields: &InitFields, random: [u8; 30], now: Duration) -> Result<Self, Error> {
        let (card_id, guid) = random.split_at(14);
        let mut capability = CardCapability::default();
        capability
            .card_id
            .as_mut()
            .expect("default card ID")
            .extend_from_slice(card_id);
        let mut chuid = Chuid::new(Guid(guid.try_into().expect("16 GUID bytes")));
        let mut fascn = Fascn::zero();
        for (value, field) in [
            (&fields.agency_code, &mut fascn.agency),
            (&fields.system_code, &mut fascn.system),
            (&fields.credential_number, &mut fascn.credential_number),
            (&fields.person_id, &mut fascn.person_id),
        ] {
            if let Some(value) = value {
                field.clone_from(value);
            }
        }
        chuid
            .set_fascn(&fascn)
            .map_err(|_| Error::InvalidInput("invalid FASC-N field"))?;
        let expiry = now
            .checked_add(fields.lifetime)
            .and_then(|at| DateTime::from_unix_duration(at).ok())
            .ok_or(Error::InvalidInput("lifetime out of range"))?;
        let (year, month, day) = (expiry.year(), expiry.month(), expiry.day());
        chuid.expiry = Some(format!("{year:04}{month:02}{day:02}").into_bytes());
        const MONTHS: [&str; 12] = [
            "JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC",
        ];
        let mut printed = PrintedInformation::default();
        printed.name = Some(fields.name.as_deref().unwrap_or("pivy user").to_owned());
        printed.affiliation.clone_from(&fields.affiliation);
        printed.issuer.clone_from(&fields.issuer);
        printed.serial.clone_from(&fields.serial);
        printed.expiry = Some(format!(
            "{year:04}{}{day:02}",
            MONTHS[usize::from(month) - 1]
        ));
        printed
            .values
            .push(("generator".into(), PrintedValue::Text("pivry".into())));
        Ok(Self {
            capability,
            chuid,
            printed,
        })
    }

    /// Writes CCC, CHUID, then Printed Information, as pivy does. Without a
    /// given serial, Printed Information gets a YubiKey's own, if the card
    /// has one; unlike pivy, a failed serial read stops the write.
    pub fn write<T: Transport>(&mut self, admin: &mut Admin<'_, T>) -> Result<(), Error>
    where
        T::Error: Into<Error>,
    {
        if self.printed.serial.is_none() {
            match admin
                .yubikey()
                .and_then(|mut yk| yk.serial())
                .map_err(Error::from)
            {
                Ok(serial) => self.printed.serial = Some(serial.to_string()),
                // Not a YubiKey, or firmware before 5.0.
                Err(Error::Unsupported(_)) => {}
                Err(e) => return Err(e.context(Step::Initialize)),
            }
        }
        admin
            .write_card_capability(&self.capability)
            .and_then(|()| admin.write_chuid(&self.chuid))
            .and_then(|()| admin.write_printed_information(&self.printed))
            .map_err(|e| Error::from(e).context(Step::Initialize))
    }
}

pub(super) fn random<const N: usize>() -> Result<[u8; N], Error> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|e| io::Error::other(format!("random source: {e}")))?;
    Ok(bytes)
}

pub(super) fn unix_now() -> Result<Duration, Error> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| std::io::Error::other("system clock is before 1970").into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tool::tests::scripted_admin;
    use piv::{
        Session,
        test_support::{OK, Script, admin_auth, put_data},
    };

    fn written(steps: Vec<(Vec<u8>, Vec<u8>)>, objects: &mut Objects) -> (Result<(), Error>, bool) {
        let mut script = Script::selected(steps);
        let mut session = Session::select(&mut script, &Arena::new().unwrap()).unwrap();
        let result = with_admin(&mut session, &scripted_admin(), |a| objects.write(a));
        session.finish();
        assert!(script.done());
        (result, script.reset())
    }

    #[test]
    fn builds_c_compatible_objects_and_expiry() {
        let fields = InitFields {
            agency_code: Some("1234".into()),
            name: Some("Example".into()),
            lifetime: Duration::from_secs(86_400),
            ..InitFields::default()
        };
        let objects = Objects::new(&fields, [0x42; 30], Duration::ZERO).unwrap();
        assert_eq!(objects.capability.card_id.as_ref().unwrap().len(), 21);
        assert_eq!(objects.chuid.guid.0, [0x42; 16]);
        assert_eq!(
            objects.chuid.expiry.as_deref(),
            Some(b"19700102".as_slice())
        );
        assert_eq!(objects.printed.expiry.as_deref(), Some("1970JAN02"));
        assert_eq!(objects.printed.name.as_deref(), Some("Example"));
        assert_eq!(
            objects.chuid.parsed_fascn().unwrap().unwrap().agency,
            "1234"
        );
        let leap = Objects::new(
            &InitFields::default(),
            [0; 30],
            Duration::from_secs(1_700_000_000),
        )
        .unwrap();
        assert_eq!(leap.printed.expiry.as_deref(), Some("2033NOV11"));
    }

    #[test]
    fn rejects_bad_fascn_and_lifetime() {
        let fields = InitFields {
            agency_code: Some("not-digits".into()),
            ..InitFields::default()
        };
        assert!(Objects::new(&fields, [0; 30], Duration::ZERO).is_err());
        let fields = InitFields {
            lifetime: Duration::MAX,
            ..InitFields::default()
        };
        assert!(Objects::new(&fields, [0; 30], Duration::ZERO).is_err());
    }

    #[test]
    fn writes_objects_in_c_order_after_auth_and_stops_on_failure() {
        // A given serial skips the YubiKey serial read.
        let fields = InitFields {
            serial: Some("1".into()),
            ..InitFields::default()
        };
        let mut objects = Objects::new(&fields, [0x42; 30], Duration::ZERO).unwrap();
        let puts = [
            put_data(&[0x5f, 0xc1, 0x07], &objects.capability.encode().unwrap()),
            put_data(&[0x5f, 0xc1, 0x02], &objects.chuid.encode().unwrap()),
            put_data(
                &[0x5f, 0xc1, 0x09],
                objects
                    .printed
                    .encode(&Arena::new().unwrap())
                    .unwrap()
                    .expose(),
            ),
        ];
        let mut steps = admin_auth().to_vec();
        steps.extend(puts.iter().map(|put| (put.clone(), OK.to_vec())));
        let (result, reset) = written(steps, &mut objects);
        assert!(result.is_ok() && reset);

        let mut steps = admin_auth().to_vec();
        steps.push((puts[0].clone(), OK.to_vec()));
        steps.push((puts[1].clone(), vec![0x69, 0x82]));
        let error = written(steps, &mut objects).0.unwrap_err();
        assert!(matches!(error, Error::Step(Step::Initialize, _)), "{error}");
    }

    #[test]
    fn serial_read_is_optional_only_when_unsupported() {
        const VERSION: [u8; 5] = [0, 0xfd, 0, 0, 0];
        const SERIAL: [u8; 5] = [0, 0xf8, 0, 0, 0];
        let yk = (VERSION.to_vec(), Some([&[5, 7, 1][..], &OK].concat()));
        let run = |yubikey: Vec<(Vec<u8>, Option<Vec<u8>>)>, writes: bool| {
            let mut objects =
                Objects::new(&InitFields::default(), [0x42; 30], Duration::ZERO).unwrap();
            let mut script = Script::selected(admin_auth());
            for (command, response) in yubikey {
                script.push(command, response);
            }
            if writes {
                let printed = objects.printed.encode(&Arena::new().unwrap()).unwrap();
                for put in [
                    put_data(&[0x5f, 0xc1, 0x07], &objects.capability.encode().unwrap()),
                    put_data(&[0x5f, 0xc1, 0x02], &objects.chuid.encode().unwrap()),
                    put_data(&[0x5f, 0xc1, 0x09], printed.expose()),
                ] {
                    script.push(put, Some(OK.to_vec()));
                }
            }
            let mut session = Session::select(&mut script, &Arena::new().unwrap()).unwrap();
            let result = with_admin(&mut session, &scripted_admin(), |a| objects.write(a));
            session.finish();
            assert!(script.done());
            result
        };
        // Not a YubiKey, or no GET SERIAL: written without a serial.
        run(vec![(VERSION.to_vec(), Some(vec![0x6d, 0]))], true).unwrap();
        run(
            vec![yk.clone(), (SERIAL.to_vec(), Some(vec![0x6d, 0]))],
            true,
        )
        .unwrap();
        // A transport or card failure stops the write.
        for response in [None, Some(vec![0x6f, 0])] {
            let error = run(vec![yk.clone(), (SERIAL.to_vec(), response)], false).unwrap_err();
            assert!(matches!(error, Error::Step(Step::Initialize, _)), "{error}");
        }
    }
}
