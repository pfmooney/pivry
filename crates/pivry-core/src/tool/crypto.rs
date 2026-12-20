// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Direct slot signing, ECDH, and proof of possession for `pivry tool`.

use super::{ask, slot_identity, spare_last_attempt};
use crate::{
    Error,
    card::{CardSource, Selector, pin_reference},
    prompt::{PromptProvider, SecretKind},
    ssh::{self, CardIdentity, KeyKind, SignatureKind},
};
use buffers::{Arena, SecretBuffer};
use piv::{
    CardHashAlgorithm, EcdhAlgorithm, PinCode, RsaDigest, Session, SignAlgorithm, Slot, Transport,
};
use sha2::{Digest, Sha256, Sha384};

/// Slot, optional algorithm override, and PIN policy for a private operation.
#[derive(Clone, Copy)]
pub struct CryptoOptions<'a> {
    pub slot: Slot,
    pub algorithm: Option<KeyKind>,
    pub pin: Option<&'a PinCode>,
    pub force: bool,
}

fn slot_spec<T: Transport>(
    session: &mut Session<T>,
    slot: Slot,
    override_algorithm: Option<KeyKind>,
) -> Result<KeyKind, Error>
where
    T::Error: Into<Error>,
{
    if let Some(spec) = override_algorithm {
        return Ok(spec);
    }
    let identity = slot_identity(session, slot)?;
    let identity = ssh::identity(&identity).map_err(|_| Error::invalid_data())?;
    Ok(identity.kind)
}

fn require_signing_slot(slot: Slot) -> Result<(), Error> {
    if slot.is_signing() {
        Ok(())
    } else {
        Err(Error::InvalidInput("slot cannot be used for signing"))
    }
}

fn require_ecdh_slot(slot: Slot) -> Result<(), Error> {
    if Slot::STANDARD.contains(&slot) {
        Ok(())
    } else {
        Err(Error::InvalidInput("ECDH requires slot 9A, 9C, 9D, or 9E"))
    }
}

fn verify_pin<T: Transport>(
    session: &mut Session<T>,
    pin: &PinCode,
    force: bool,
) -> Result<(), Error>
where
    T::Error: Into<Error>,
{
    let reference = pin_reference(session)?;
    spare_last_attempt(session.pin_status(reference).map_err(Error::from)?, force)?;
    session.verify_pin(reference, pin).map_err(Error::from)
}

pub(super) fn with_pin<T: Transport, R>(
    arena: &Arena,
    session: &mut Session<T>,
    supplied_pin: Option<&PinCode>,
    force: bool,
    prompts: &dyn PromptProvider,
    mut operation: impl FnMut(&mut Session<T>) -> Result<R, Error>,
) -> Result<R, Error>
where
    T::Error: Into<Error>,
{
    if let Some(pin) = supplied_pin {
        verify_pin(session, pin, force)?;
        return operation(session);
    }
    match operation(session) {
        Err(Error::AuthRequired) => {
            let pin = ask(arena, prompts, SecretKind::Pin)?;
            verify_pin(session, &pin, force)?;
            operation(session)
        }
        result => result,
    }
}

fn sign_message<T: Transport>(
    session: &mut Session<T>,
    slot: Slot,
    spec: KeyKind,
    message: &[u8],
) -> Result<Vec<u8>, Error>
where
    T::Error: Into<Error>,
{
    let properties = match spec {
        KeyKind::P256 | KeyKind::P384 => session.select_properties().map_err(Error::from)?,
        _ => None,
    };
    let card_hash = properties.as_ref().and_then(|properties| {
        let has = |id| properties.algorithms.contains(&id);
        match spec {
            KeyKind::P256 if has(0xf1) => Some(CardHashAlgorithm::EcP256Sha256),
            KeyKind::P256 if has(0xf0) => Some(CardHashAlgorithm::EcP256Sha1),
            KeyKind::P384 if has(0xf4) => Some(CardHashAlgorithm::EcP384Sha384),
            KeyKind::P384 if has(0xf3) => Some(CardHashAlgorithm::EcP384Sha256),
            KeyKind::P384 if has(0xf2) => Some(CardHashAlgorithm::EcP384Sha1),
            _ => None,
        }
    });
    if let Some(algorithm) = card_hash {
        return session
            .sign_card_hash(slot, algorithm, message)
            .map_err(Error::from);
    }
    sign_host_hash(session, slot, spec, message)
}

fn sign_host_hash<T: Transport>(
    session: &mut Session<T>,
    slot: Slot,
    spec: KeyKind,
    message: &[u8],
) -> Result<Vec<u8>, Error>
where
    T::Error: Into<Error>,
{
    let result = match spec {
        KeyKind::P256 => session.sign(slot, SignAlgorithm::EcP256, &Sha256::digest(message)),
        KeyKind::P384 => session.sign(slot, SignAlgorithm::EcP384, &Sha384::digest(message)),
        KeyKind::Ed25519 => session.sign(slot, SignAlgorithm::Ed25519, message),
        KeyKind::Rsa(size) => {
            session.sign_rsa_digest(slot, size, RsaDigest::Sha256, &Sha256::digest(message))
        }
    };
    result.map_err(Error::from)
}

/// Sign up to 16 KiB of original message bytes, returning the card's raw
/// signature (DER ECDSA, raw Ed25519, or raw RSA).
pub fn sign(
    arena: &Arena,
    selector: &Selector,
    options: CryptoOptions<'_>,
    message: &[u8],
    prompts: &dyn PromptProvider,
) -> Result<Vec<u8>, Error> {
    require_signing_slot(options.slot)?;
    if message.len() > 16_384 {
        return Err(Error::InvalidInput("signing input exceeds 16384 bytes"));
    }
    let mut source = selector.unique(arena)?;
    sign_with_source(arena, &mut source, options, message, prompts)
}

fn sign_with_source<S: CardSource>(
    arena: &Arena,
    source: &mut S,
    options: CryptoOptions<'_>,
    message: &[u8],
    prompts: &dyn PromptProvider,
) -> Result<Vec<u8>, Error> {
    source.with_session(|session| {
        let spec = slot_spec(session, options.slot, options.algorithm)?;
        with_pin(
            arena,
            session,
            options.pin,
            options.force,
            prompts,
            |session| sign_message(session, options.slot, spec, message),
        )
    })
}

/// Compute raw ECDH shared-secret bytes from an OpenSSH public key line.
pub fn ecdh(
    arena: &Arena,
    selector: &Selector,
    options: CryptoOptions<'_>,
    peer_key: &str,
    prompts: &dyn PromptProvider,
) -> Result<SecretBuffer, Error> {
    ecdh_opening(arena, || selector.unique(arena), options, peer_key, prompts)
}

/// Validate the peer key, and only then open the card.
fn ecdh_opening<S: CardSource>(
    arena: &Arena,
    open: impl FnOnce() -> Result<S, Error>,
    options: CryptoOptions<'_>,
    peer_key: &str,
    prompts: &dyn PromptProvider,
) -> Result<SecretBuffer, Error> {
    require_ecdh_slot(options.slot)?;
    if peer_key.len() > 8192 {
        return Err(Error::InvalidInput("ECDH input exceeds 8192 bytes"));
    }
    let blob = ssh::public_key_blob(peer_key)
        .map_err(|_| Error::InvalidInput("invalid SSH public key"))?;
    let (peer_algorithm, point) = ssh::ecdh_peer(&blob).map_err(|error| match error {
        ssh::Error::InvalidKey => Error::InvalidInput("invalid ECDH peer point"),
        _ => Error::InvalidInput("ECDH requires a P-256 or P-384 SSH public key"),
    })?;
    let mut source = open()?;
    ecdh_with_source(arena, &mut source, options, peer_algorithm, &point, prompts)
}

fn ecdh_with_source<S: CardSource>(
    arena: &Arena,
    source: &mut S,
    options: CryptoOptions<'_>,
    peer_algorithm: EcdhAlgorithm,
    point: &[u8],
    prompts: &dyn PromptProvider,
) -> Result<SecretBuffer, Error> {
    source.with_session(|session| {
        let spec = slot_spec(session, options.slot, options.algorithm)?;
        let expected = match spec {
            KeyKind::P256 => EcdhAlgorithm::EcP256,
            KeyKind::P384 => EcdhAlgorithm::EcP384,
            _ => return Err(Error::CardState("slot does not contain a P-curve key")),
        };
        if expected != peer_algorithm {
            return Err(Error::InvalidInput("peer and slot use different curves"));
        }
        with_pin(
            arena,
            session,
            options.pin,
            options.force,
            prompts,
            |session| {
                session
                    .ecdh(options.slot, peer_algorithm, point)
                    .map_err(Error::from)
            },
        )
    })
}

/// Verify the slot's private key against an OpenSSH public key line. Returns
/// no output on success.
pub fn auth(
    arena: &Arena,
    selector: &Selector,
    options: CryptoOptions<'_>,
    public_key: &str,
    prompts: &dyn PromptProvider,
) -> Result<(), Error> {
    require_signing_slot(options.slot)?;
    if public_key.len() > 16_384 {
        return Err(Error::InvalidInput(
            "authentication input exceeds 16384 bytes",
        ));
    }
    let blob = ssh::public_key_blob(public_key)
        .map_err(|_| Error::InvalidInput("invalid SSH public key"))?;
    let mut source = selector.unique(arena)?;
    auth_with_source(arena, &mut source, options, &blob, prompts)
}

fn auth_with_source<S: CardSource>(
    arena: &Arena,
    source: &mut S,
    options: CryptoOptions<'_>,
    public_key: &[u8],
    prompts: &dyn PromptProvider,
) -> Result<(), Error> {
    source.with_session(|session| {
        let spec = slot_spec(session, options.slot, options.algorithm)?;
        if ssh::key_kind(public_key).map_err(|_| Error::InvalidInput("invalid SSH public key"))?
            != spec
        {
            return Err(Error::InvalidInput(
                "public key algorithm differs from slot",
            ));
        }
        let identity = CardIdentity {
            slot: options.slot,
            subject: String::new(),
            key_blob: public_key.to_vec(),
            kind: spec,
        };
        let mut challenge = [0u8; 64];
        getrandom::fill(&mut challenge)
            .map_err(|_| std::io::Error::other("random challenge unavailable"))?;
        with_pin(
            arena,
            session,
            options.pin,
            options.force,
            prompts,
            |session| {
                let signature = sign_host_hash(session, options.slot, spec, &challenge)?;
                let kind = match spec {
                    KeyKind::P256 => SignatureKind::P256,
                    KeyKind::P384 => SignatureKind::P384,
                    KeyKind::Ed25519 => SignatureKind::Ed25519,
                    KeyKind::Rsa(_) => SignatureKind::RsaSha256,
                };
                ssh::verify_card_auth(&identity, &challenge, &signature, kind)
                    .map_err(|_| Error::CardState("key authentication failed"))
            },
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{card::sim::SimSource, tool::tests::Typist};
    use piv::test_support::{SimCard, SimKey};

    fn source(slot: Slot) -> SimSource {
        let mut card = SimCard::new();
        card.insert(slot, SimKey::p256(7));
        SimSource::new(card)
    }

    fn pin(arena: &Arena, value: &[u8]) -> PinCode {
        PinCode::from_buffer(SecretBuffer::copy_from(arena, value).unwrap()).unwrap()
    }

    fn options(slot: Slot) -> CryptoOptions<'static> {
        CryptoOptions {
            slot,
            algorithm: None,
            pin: None,
            force: false,
        }
    }

    fn identity(source: &mut SimSource, slot: Slot) -> CardIdentity {
        source
            .with_session(|session| {
                let identity = session.identity(slot)?;
                Ok(ssh::identity(&identity).unwrap())
            })
            .unwrap()
    }

    #[test]
    fn sign_prompts_after_auth_required_and_returns_raw_der() {
        let arena = Arena::new().unwrap();
        let slot = Slot::AUTHENTICATION;
        let mut source = source(slot);
        let key = identity(&mut source, slot);
        let message = b"original message";
        let prompts = Typist::new(&[b"123456"]);
        let signature =
            sign_with_source(&arena, &mut source, options(slot), message, &prompts).unwrap();
        assert_eq!(prompts.asked(), [SecretKind::Pin]);
        assert_eq!(signature.first(), Some(&0x30));
        ssh::verify_card_auth(&key, message, &signature, SignatureKind::P256).unwrap();
        let log = source.card.apdu_log();
        let verify = log.iter().position(|&(ins, _, _)| ins == 0x20).unwrap();
        let signs: Vec<_> = log
            .iter()
            .enumerate()
            .filter_map(|(i, &(ins, _, _))| (ins == 0x87).then_some(i))
            .collect();
        assert_eq!(signs.len(), 2);
        assert!(signs[0] < verify && verify < signs[1]);
    }

    #[test]
    fn ecdh_checks_curve_and_returns_raw_secret() {
        let arena = Arena::new().unwrap();
        let slot = Slot::CARD_AUTHENTICATION;
        let mut source = source(slot);
        let key = identity(&mut source, slot);
        let (algorithm, point) = ssh::ecdh_peer(&key.key_blob).unwrap();
        let secret = ecdh_with_source(
            &arena,
            &mut source,
            options(slot),
            algorithm,
            &point,
            &Typist::new(&[]),
        )
        .unwrap();
        assert_eq!(secret.len(), 32);
        let wrong_options = CryptoOptions {
            algorithm: Some("eccp384".parse().unwrap()),
            ..options(slot)
        };
        let wrong = ecdh_with_source(
            &arena,
            &mut source,
            wrong_options,
            algorithm,
            &point,
            &Typist::new(&[]),
        );
        assert!(matches!(
            wrong,
            Err(Error::InvalidInput("peer and slot use different curves"))
        ));
    }

    #[test]
    fn ecdh_rejects_off_curve_peer_before_opening_the_card() {
        let arena = Arena::new().unwrap();
        let slot = Slot::CARD_AUTHENTICATION;
        let mut blob = identity(&mut source(slot), slot).key_blob;
        *blob.last_mut().unwrap() ^= 1;
        let line = ssh_key::PublicKey::from_bytes(&blob)
            .unwrap()
            .to_openssh()
            .unwrap();
        let result = ecdh_opening(
            &arena,
            || -> Result<SimSource, Error> { panic!("card opened before peer validation") },
            options(slot),
            &line,
            &Typist::new(&[]),
        );
        assert!(matches!(
            result,
            Err(Error::InvalidInput("invalid ECDH peer point"))
        ));
    }

    #[test]
    fn rsa_override_signs_with_selected_modulus_size() {
        let arena = Arena::new().unwrap();
        let slot = Slot::AUTHENTICATION;
        let mut card = SimCard::new();
        card.insert(slot, SimKey::rsa2048());
        let mut source = SimSource::new(card);
        let identity = identity(&mut source, slot);
        let message = b"rsa signing input";
        let signature = sign_with_source(
            &arena,
            &mut source,
            CryptoOptions {
                algorithm: Some(KeyKind::Rsa(piv::RsaSize::Bits2048)),
                ..options(slot)
            },
            message,
            &Typist::new(&[b"123456"]),
        )
        .unwrap();
        assert_eq!(signature.len(), 256);
        ssh::verify_card_auth(&identity, message, &signature, SignatureKind::RsaSha256).unwrap();
    }

    #[test]
    fn auth_requires_matching_key_and_checks_signature() {
        let arena = Arena::new().unwrap();
        let slot = Slot::CARD_AUTHENTICATION;
        let mut source = source(slot);
        let key = identity(&mut source, slot);
        auth_with_source(
            &arena,
            &mut source,
            options(slot),
            &key.key_blob,
            &Typist::new(&[]),
        )
        .unwrap();
        let mut other = SimCard::new();
        other.insert(slot, SimKey::p256(8));
        let other_key = identity(&mut SimSource::new(other), slot);
        let before = source.card.apdu_log().len();
        assert!(matches!(
            auth_with_source(
                &arena,
                &mut source,
                options(slot),
                &other_key.key_blob,
                &Typist::new(&[]),
            ),
            Err(Error::CardState("key authentication failed"))
        ));
        assert!(
            source.card.apdu_log()[before..]
                .iter()
                .any(|&(ins, _, _)| ins == 0x87)
        );
    }

    #[test]
    fn last_pin_attempt_requires_force_before_verify() {
        let arena = Arena::new().unwrap();
        let slot = Slot::AUTHENTICATION;
        let mut source = source(slot);
        let wrong = pin(&arena, b"999999");
        for _ in 0..2 {
            let _ =
                source.with_session(|s| Ok(s.verify_pin(piv::PinCodeRef::Application, &wrong)?));
        }
        assert_eq!(source.card.pin_retries(), 1);
        let correct = pin(&arena, b"123456");
        let before = source.card.apdu_log().len();
        assert!(matches!(
            sign_with_source(
                &arena,
                &mut source,
                CryptoOptions {
                    pin: Some(&correct),
                    ..options(slot)
                },
                b"message",
                &Typist::new(&[])
            ),
            Err(Error::LastAttempt)
        ));
        assert_eq!(
            source.card.apdu_log()[before..]
                .iter()
                .filter(|&&(ins, _, _)| ins == 0x20)
                .count(),
            1,
            "only the non-consuming PIN status query should run"
        );
        assert!(
            sign_with_source(
                &arena,
                &mut source,
                CryptoOptions {
                    pin: Some(&correct),
                    force: true,
                    ..options(slot)
                },
                b"message",
                &Typist::new(&[]),
            )
            .is_ok()
        );
    }

    #[test]
    fn accepted_slot_and_algorithm_scope() {
        assert!(require_ecdh_slot(Slot::CARD_AUTHENTICATION).is_ok());
        let retired: Slot = "82".parse().unwrap();
        assert!(require_signing_slot(retired).is_ok());
        assert!(require_ecdh_slot(retired).is_err());
        assert_eq!("ECCP256".parse::<KeyKind>().unwrap(), KeyKind::P256);
        assert!("x25519".parse::<KeyKind>().is_err());
    }
}
