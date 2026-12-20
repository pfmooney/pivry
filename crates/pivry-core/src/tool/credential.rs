// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! PIN and PUK changes.

use super::{ask, ask_puk};
use crate::{
    Error, Step,
    card::{CardSource, Selector, pin_reference},
    prompt::{PromptProvider, SecretKind},
};
use buffers::{Arena, ProtectedSlice, ProtectedView};
use piv::{PinCode, Puk, Session, Transport};

/// The credential to change, with values given up front. Missing values are
/// prompted for.
#[derive(Debug)]
pub enum Credential {
    Pin {
        current: Option<PinCode>,
        new: Option<PinCode>,
    },
    Puk {
        current: Option<Puk>,
        new: Option<Puk>,
    },
    ResetPin {
        puk: Option<Puk>,
        new: Option<PinCode>,
    },
}

/// Change the card's preferred PIN or PUK, or reset the application PIN using
/// the PUK. New values must pass [`valid_pin`](crate::valid_pin), and be
/// digits only unless the card is a YubiKey. A rejected current value is
/// [`Error::WrongPin`] or [`Error::Blocked`], wrapped in the matching
/// [`Step`].
pub fn change_credential(
    arena: &Arena,
    card: &Selector,
    which: Credential,
    prompts: &dyn PromptProvider,
) -> Result<(), Error> {
    let prepared = prepare_credential(arena, which, prompts)?;
    let step = match prepared {
        PreparedCredential::Pin(..) => Step::ChangePin,
        PreparedCredential::Puk(..) => Step::ChangePuk,
        PreparedCredential::ResetPin(..) => Step::ResetPin,
    };
    let mut selected = card.unique(arena).map_err(|e| e.context(step))?;
    change_on_card(&mut selected, prepared)
}

fn change_on_card(card: &mut impl CardSource, prepared: PreparedCredential) -> Result<(), Error> {
    match prepared {
        PreparedCredential::Pin(current, new) => card
            .with_session(|s| change_pin(s, &current, &new))
            .map_err(|e| e.context(Step::ChangePin)),
        PreparedCredential::Puk(current, new) => card
            .with_session(|s| change_puk(s, &current, &new))
            .map_err(|e| e.context(Step::ChangePuk)),
        PreparedCredential::ResetPin(puk, new) => card
            .with_session(|s| reset_pin(s, &puk, &new))
            .map_err(|e| e.context(Step::ResetPin)),
    }
}

enum PreparedCredential {
    Pin(PinCode, PinCode),
    Puk(Puk, Puk),
    ResetPin(Puk, PinCode),
}

fn prepare_credential(
    arena: &Arena,
    which: Credential,
    prompts: &dyn PromptProvider,
) -> Result<PreparedCredential, Error> {
    let ask = |kind| ask(arena, prompts, kind);
    let ask_puk = |kind| ask_puk(arena, prompts, kind);
    match which {
        Credential::Pin { current, new } => {
            check_new(new.as_ref().map(PinCode::protected))?;
            let current = current.map_or_else(|| ask(SecretKind::Pin), Ok)?;
            let new = new.map_or_else(|| ask(SecretKind::NewPin), Ok)?;
            check_new(Some(new.protected()))?;
            Ok(PreparedCredential::Pin(current, new))
        }
        Credential::Puk { current, new } => {
            check_new(new.as_ref().map(Puk::protected))?;
            let current = current.map_or_else(|| ask_puk(SecretKind::Puk), Ok)?;
            let new = new.map_or_else(|| ask_puk(SecretKind::NewPuk), Ok)?;
            check_new(Some(new.protected()))?;
            Ok(PreparedCredential::Puk(current, new))
        }
        Credential::ResetPin { puk, new } => {
            check_new(new.as_ref().map(PinCode::protected))?;
            let puk = puk.map_or_else(|| ask_puk(SecretKind::Puk), Ok)?;
            let new = new.map_or_else(|| ask(SecretKind::NewPin), Ok)?;
            check_new(Some(new.protected()))?;
            Ok(PreparedCredential::ResetPin(puk, new))
        }
    }
}

/// Non-numeric PINs and PUKs are set only on a YubiKey; other cards may
/// accept digits only.
fn check_charset<T: Transport>(session: &mut Session<T>, numeric: bool) -> Result<(), Error>
where
    T::Error: Into<Error>,
{
    if numeric {
        return Ok(());
    }
    match session.yubikey().map_err(Error::from) {
        Ok(_) => Ok(()),
        Err(Error::Unsupported(_)) => Err(Error::InvalidInput(
            "non-numeric PIN or PUK requires a YubiKey",
        )),
        Err(e) => Err(e),
    }
}

fn change_puk<T: Transport>(session: &mut Session<T>, current: &Puk, new: &Puk) -> Result<(), Error>
where
    T::Error: Into<Error>,
{
    check_charset(session, new.is_numeric())?;
    Ok(session.change_puk(current, new)?)
}

/// A new PIN or PUK, if given, must pass [`valid_pin`](crate::valid_pin).
pub(super) fn check_new(new: Option<ProtectedSlice<'_>>) -> Result<(), Error> {
    if new.is_none_or(|new| crate::valid_pin(new.protected_bytes())) {
        Ok(())
    } else {
        Err(Error::InvalidInput(
            "new PIN or PUK must be 4 to 8 ASCII letters and digits",
        ))
    }
}

fn change_pin<T: Transport>(
    session: &mut Session<T>,
    current: &PinCode,
    new: &PinCode,
) -> Result<(), Error>
where
    T::Error: Into<Error>,
{
    check_charset(session, new.is_numeric())?;
    let reference = pin_reference(session)?;
    Ok(session.change_pin(reference, current, new)?)
}

fn reset_pin<T: Transport>(session: &mut Session<T>, puk: &Puk, new: &PinCode) -> Result<(), Error>
where
    T::Error: Into<Error>,
{
    check_charset(session, new.is_numeric())?;
    Ok(session.reset_pin(piv::PinCodeRef::Application, puk, new)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{card::sim::SimSource, prompt::PromptError, tool::tests::Typist};
    use buffers::SecretBuffer;
    use piv::test_support::{OK, Script, SimCard};

    fn pin(value: &[u8]) -> PinCode {
        PinCode::from_buffer(SecretBuffer::copy_from(&Arena::new().unwrap(), value).unwrap())
            .unwrap()
    }

    fn puk(value: &[u8]) -> Puk {
        Puk::from_buffer(SecretBuffer::copy_from(&Arena::new().unwrap(), value).unwrap()).unwrap()
    }

    const DISCOVERY: [u8; 9] = [0, 0xcb, 0x3f, 0xff, 3, 0x5c, 1, 0x7e, 0];
    const ABSENT: [u8; 2] = [0x6a, 0x82];

    fn change(reference: u8, old: &[u8], new: &[u8]) -> Vec<u8> {
        let mut apdu = vec![0, 0x24, 0, reference, 16];
        for value in [old, new] {
            apdu.extend(value);
            apdu.resize(apdu.len() + 8 - value.len(), 0xff);
        }
        apdu
    }

    #[test]
    fn invalid_values_fail_before_card_selection() {
        let arena = Arena::new().unwrap();
        let prompts = Typist::new(&[b"1234", b"567"]);
        let which = Credential::Pin {
            current: None,
            new: None,
        };
        let error = prepare_credential(&arena, which, &prompts).err().unwrap();
        assert_eq!(error.to_string(), PromptError::Invalid.to_string());
        assert_eq!(prompts.asked(), [SecretKind::Pin, SecretKind::NewPin]);
        let which = Credential::Puk {
            current: None,
            new: Some(puk(b"123")),
        };
        let error = prepare_credential(&arena, which, &Typist::new(&[]))
            .err()
            .unwrap();
        assert!(error.to_string().contains("4 to 8"), "{error}");
        let prompts = Typist::new(&[b"12\x014"]);
        let which = Credential::Puk {
            current: None,
            new: Some(puk(b"1234")),
        };
        let error = prepare_credential(&arena, which, &prompts).err().unwrap();
        assert!(
            matches!(error, Error::Prompt(PromptError::Invalid)),
            "{error}"
        );
        assert_eq!(prompts.asked(), [SecretKind::Puk]);
    }

    #[test]
    fn non_numeric_values_need_a_yubikey() {
        let arena = Arena::new().unwrap();
        let factory_pin = || piv::yubikey::factory_pin(&arena).unwrap();
        let factory_puk = || piv::yubikey::factory_puk(&arena).unwrap();
        for yubikey in [false, true] {
            let card = if yubikey {
                SimCard::new()
            } else {
                SimCard::plain()
            };
            let mut source = SimSource::new(card);
            let pin_result =
                source.with_session(|s| change_pin(s, &factory_pin(), &pin(b"abc123")));
            let puk_result =
                source.with_session(|s| change_puk(s, &factory_puk(), &puk(b"xyz98765")));
            for result in [pin_result, puk_result] {
                match yubikey {
                    true => result.unwrap(),
                    false => assert!(matches!(result, Err(Error::InvalidInput(_)))),
                }
            }
            // A refused card still holds its factory PIN: nothing was sent.
            let factory = source
                .with_session(|s| Ok(s.verify_pin(piv::PinCodeRef::Application, &factory_pin())?));
            assert_eq!(factory.is_ok(), !yubikey);
        }
        let mut source = SimSource::new(SimCard::plain());
        source
            .with_session(|s| change_pin(s, &factory_pin(), &pin(b"24680")))
            .unwrap();
    }

    #[test]
    fn retries_and_blocked_are_typed() {
        for (status, retries) in [
            ([0x63, 0xc2], Some(2)),
            ([0x63, 0xc0], Some(0)),
            ([0x69, 0x83], None),
        ] {
            let mut script = Script::selected([
                (DISCOVERY.to_vec(), ABSENT.to_vec()),
                (change(0x80, b"1234", b"567890"), status.to_vec()),
            ]);
            let mut session = Session::select(&mut script, &Arena::new().unwrap()).unwrap();
            let error = change_pin(&mut session, &pin(b"1234"), &pin(b"567890")).unwrap_err();
            match retries {
                Some(n) => assert!(matches!(error, Error::WrongPin { retries } if retries == n)),
                None => assert!(matches!(error, Error::Blocked)),
            }
            session.finish();
            assert!(script.done());
        }
    }

    #[test]
    fn pin_change_uses_application_pin_without_discovery() {
        let mut script = Script::selected([
            (DISCOVERY.to_vec(), ABSENT.to_vec()),
            (change(0x80, b"1234", b"567890"), OK.to_vec()),
        ]);
        let mut session = Session::select(&mut script, &Arena::new().unwrap()).unwrap();
        change_pin(&mut session, &pin(b"1234"), &pin(b"567890")).unwrap();
        session.finish();
        assert!(script.done());
    }

    #[test]
    fn puk_resets_application_pin_and_rejects_wrong_puk() {
        let mut source = SimSource::new(SimCard::new());
        let wrong = puk(b"00000000");
        let new = pin(b"246810");
        let prepared = prepare_credential(
            &source.arena,
            Credential::ResetPin {
                puk: Some(wrong),
                new: Some(new),
            },
            &Typist::new(&[]),
        )
        .unwrap();
        let error = change_on_card(&mut source, prepared).unwrap_err();
        assert!(
            matches!(error, Error::Step(Step::ResetPin, inner) if matches!(*inner, Error::WrongPin { retries: 2 }))
        );
        assert_eq!(source.card.puk_retries(), 2);
        let new = pin(b"246810");
        let prepared = prepare_credential(
            &source.arena,
            Credential::ResetPin {
                puk: Some(puk(b"12345678")),
                new: Some(new),
            },
            &Typist::new(&[]),
        )
        .unwrap();
        change_on_card(&mut source, prepared).unwrap();
        let new = pin(b"246810");
        assert!(
            source
                .card
                .apdu_log()
                .iter()
                .any(|&(ins, _, p2)| ins == 0x2c && p2 == 0x80)
        );
        source
            .with_session(|s| Ok(s.verify_pin(piv::PinCodeRef::Application, &new)?))
            .unwrap();
        assert!(
            source
                .with_session(|s| Ok(s.verify_pin(piv::PinCodeRef::Application, &pin(b"123456"))?))
                .is_err()
        );
    }
}
