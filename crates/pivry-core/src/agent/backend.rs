// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Agent card operations over a [`CardSource`]: key pins, signing plans,
//! hashing, RSA sizing and SSH encoding.

use crate::{
    Error, ErrorKind,
    card::{self, CardSource},
    ssh::{self, CardIdentity, KeyKind, SignatureKind},
    tool::Attestation,
};
use agent_proto::SignFlags;
use buffers::SecretBuffer;
use piv::{
    EcdhAlgorithm, Guid, Identity, PinCode, PinCodeRef, PinStatus, RsaDigest, Session,
    SignAlgorithm, Slot, Transport,
};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::time::{Duration, Instant};

const RSA_SHA2_256: u32 = SignFlags::RSA_SHA2_256.bits();
const RSA_SHA2_512: u32 = SignFlags::RSA_SHA2_512.bits();

/// A PIN for one card operation.
#[derive(Clone, Copy)]
pub enum Pin<'a> {
    /// Supplied for this operation.
    Entered(&'a PinCode),
    /// Kept from an earlier unlock: withheld with
    /// [`Error::CachedPinWithheld`] when a fresh session did not
    /// authenticate.
    Cached(&'a PinCode),
}

impl<'a> Pin<'a> {
    fn code(self) -> &'a PinCode {
        match self {
            Self::Entered(pin) | Self::Cached(pin) => pin,
        }
    }
}

/// The agent's card operations. A listing pins each slot's key; later
/// operations use the cached listing and fail with [`Error::CardChanged`]
/// when the slot no longer holds its pinned key. [`Self::identities`]
/// refreshes the cache; losing the card drops it. No verified state
/// survives an operation.
pub struct PivAgentBackend<S> {
    source: S,
    keys: Option<Vec<CardIdentity>>,
    /// Discovery preference, valid only while the pinned keys remain valid.
    pin_reference: Option<PinCodeRef>,
    card_auth: Option<Vec<u8>>,
    card_auth_max_age: Option<Duration>,
    last_card_auth: Option<Instant>,
    unauthenticated: u64,
    /// Serving an enrolled card: read its serial.
    enrolled: bool,
    serial: Option<u32>,
}

impl<S: CardSource> PivAgentBackend<S> {
    pub fn new(source: S) -> Self {
        Self {
            source,
            keys: None,
            pin_reference: None,
            card_auth: None,
            card_auth_max_age: None,
            last_card_auth: None,
            unauthenticated: 0,
            enrolled: false,
            serial: None,
        }
    }

    /// The YubiKey serial, read on fresh sessions of a trusted card.
    pub fn serial(&self) -> Option<u32> {
        self.serial
    }

    fn forget_card(&mut self) {
        self.keys = None;
        self.pin_reference = None;
        self.last_card_auth = None;
        self.serial = None;
    }

    /// Serve an enrolled card: pin its 9E `key`, if it has one, and read
    /// its serial.
    pub(crate) fn serve_enrolled(&mut self, key: Option<Vec<u8>>) {
        self.enrolled = true;
        self.card_auth = key;
    }

    /// See [`CardSource::locate`]; a failure forgets the card.
    pub(crate) fn locate(&mut self, reader: &std::ffi::CStr) -> Result<(), Error> {
        let located = self.source.locate(reader);
        if located.is_err() {
            self.forget_card();
        }
        located
    }

    pub fn source_mut(&mut self) -> &mut S {
        &mut self.source
    }

    /// See [`CardSource::guid`].
    pub fn guid(&self) -> Option<Guid> {
        self.source.guid()
    }

    /// Challenge slot 9E, which must hold `key` (an SSH public key blob), in
    /// every fresh session before anything else; a card failing it is
    /// treated as lost ([`Error::CardChanged`]).
    pub fn set_card_auth(&mut self, key: Vec<u8>) {
        self.card_auth = Some(key);
        self.last_card_auth = None;
    }

    /// Require a fresh 9E challenge when the previous one is this old.
    /// The limit is checked on use, never by an idle timer.
    pub fn set_card_auth_max_age(&mut self, age: Duration) {
        self.card_auth_max_age = Some(age);
    }

    /// Cheap reader check, without selecting PIV or signing. Any uncertainty
    /// invalidates the cached key listing and authentication age.
    pub fn probe_presence(&mut self) -> Result<(), Error> {
        let result = self.source.probe_presence();
        if result.is_err() {
            self.forget_card();
        }
        result
    }

    /// Fresh sessions run without card authentication so far. A change
    /// means a PIN cached before it may not belong to the current card.
    pub fn unauthenticated_sessions(&self) -> u64 {
        self.unauthenticated
    }

    fn run<R>(
        &mut self,
        pin: Option<Pin<'_>>,
        f: impl FnOnce(
            &mut Session<S::Transport<'_>>,
            Option<&PinCode>,
            &mut Option<PinCodeRef>,
        ) -> Result<R, Error>,
    ) -> Result<R, Error> {
        let read_serial = self.enrolled;
        let serial = &mut self.serial;
        let card_auth = self.card_auth.as_deref();
        let card_auth_max_age = self.card_auth_max_age;
        let last_card_auth = &mut self.last_card_auth;
        let unauthenticated = &mut self.unauthenticated;
        let pin_reference = &mut self.pin_reference;
        let result = self.source.with_tracked_session(|session, fresh| {
            if fresh {
                *pin_reference = None;
            }
            match card_auth {
                Some(key)
                    if fresh
                        || pin.is_some()
                            && card_auth_max_age.is_some_and(|age| {
                                last_card_auth.is_none_or(|last| last.elapsed() >= age)
                            }) =>
                {
                    authenticate_card(session, key)?;
                    *last_card_auth = Some(Instant::now());
                }
                None if fresh => {
                    *unauthenticated += 1;
                    if let Some(Pin::Cached(_)) = pin {
                        tracing::info!(
                            "card found or reconnected since unlock; cached PIN withheld"
                        );
                        return Err(Error::CachedPinWithheld);
                    }
                }
                _ => {}
            }
            if fresh && read_serial {
                *serial = session.yubikey().and_then(|mut yk| yk.serial()).ok();
            }
            f(session, pin.map(Pin::code), pin_reference)
        });
        if result
            .as_ref()
            .is_err_and(|e| e.kind() == ErrorKind::CardLost)
        {
            self.forget_card();
        }
        result
    }

    /// Read the card's SSH-capable keys and pin them.
    pub fn identities(&mut self) -> Result<&[CardIdentity], Error> {
        self.keys = None;
        self.pin_reference = None;
        let keys = self.run(None, |session, _, _| {
            let mut keys = Vec::new();
            for identity in session.identities()? {
                match ssh::identity(&identity) {
                    Ok(key) => keys.push(key),
                    // As in pivy, a key with no SSH form leaves its slot out.
                    Err(error) => {
                        tracing::debug!(slot = %identity.slot, %error, "skipping non-SSH key slot");
                    }
                }
            }
            Ok(keys)
        })?;
        Ok(self.keys.insert(keys))
    }

    /// The first allowed slot holding `key`; lists the card if nothing is
    /// cached. A card may contain the same key in several slots, some of
    /// which policy does not expose.
    pub(crate) fn find_where(
        &mut self,
        key: &[u8],
        allowed: impl Fn(Slot) -> bool,
    ) -> Result<Option<Slot>, Error> {
        if self.keys.is_none() {
            self.identities()?;
        }
        Ok(self
            .keys
            .iter()
            .flatten()
            .find(|id| id.key_blob == key && allowed(id.slot))
            .map(|id| id.slot))
    }

    /// Verify `pin` unless the card reports at most one attempt left
    /// ([`Error::LastAttempt`]) or a blocked PIN; then nothing is sent.
    pub fn verify_pin(&mut self, pin: &PinCode) -> Result<(), Error> {
        self.run(Some(Pin::Entered(pin)), |session, _, _| {
            // Unlock can precede any key listing, so its reference is not pinned.
            let mut uncached = None;
            verify(session, Some(pin), &mut uncached)
        })
    }

    /// Run `f` with the pinned key of `slot`, the slot's current identity and
    /// the PIN, once the card confirms the key.
    fn with_key<R>(
        &mut self,
        slot: Slot,
        pin: Option<Pin<'_>>,
        f: impl FnOnce(
            &mut Session<S::Transport<'_>>,
            &CardIdentity,
            Identity,
            Option<&PinCode>,
            &mut Option<PinCodeRef>,
        ) -> Result<R, Error>,
    ) -> Result<R, Error> {
        let pinned = self
            .keys
            .iter()
            .flatten()
            .find(|id| id.slot == slot)
            .cloned()
            .ok_or(Error::CardChanged)?;
        self.run(pin, |session, pin, pin_reference| {
            let current = session.identity(slot)?;
            let key_blob =
                ssh::key_blob_from_spki(&current.public_key).map_err(|_| Error::invalid_data())?;
            if key_blob != pinned.key_blob {
                return Err(Error::CardChanged);
            }
            f(session, &pinned, current, pin, pin_reference)
        })
    }

    /// An SSH signature blob over `data`; `flags` choose the RSA hash.
    pub fn sign(
        &mut self,
        slot: Slot,
        data: &[u8],
        flags: u32,
        pin: Option<Pin<'_>>,
    ) -> Result<Vec<u8>, Error> {
        self.with_key(slot, pin, |session, key, _, pin, pin_reference| {
            let plan = signing_plan(key.kind, flags)?;
            verify(session, pin, pin_reference)?;
            let raw = sign_input(session, slot, plan, data, key.kind)?;
            ssh::signature(plan, &raw).map_err(|_| Error::invalid_data())
        })
    }

    /// A raw card signature over a digest: SHA-256 for P-256, SHA-384 for
    /// P-384, SHA-256 or SHA-512 for RSA.
    pub fn sign_prehash(
        &mut self,
        slot: Slot,
        digest: &[u8],
        pin: Option<Pin<'_>>,
    ) -> Result<Vec<u8>, Error> {
        self.with_key(slot, pin, |session, key, _, pin, pin_reference| {
            let valid = matches!(
                (key.kind, digest.len()),
                (KeyKind::P256, 32) | (KeyKind::P384, 48) | (KeyKind::Rsa(_), 32 | 64)
            );
            if !valid {
                return Err(Error::Unsupported("digest length for this key"));
            }
            verify(session, pin, pin_reference)?;
            let signature = match (key.kind, digest.len()) {
                (KeyKind::Rsa(size), 32) => {
                    session.sign_rsa_digest(slot, size, RsaDigest::Sha256, digest)
                }
                (KeyKind::Rsa(size), 64) => {
                    session.sign_rsa_digest(slot, size, RsaDigest::Sha512, digest)
                }
                (KeyKind::P256, _) => session.sign(slot, SignAlgorithm::EcP256, digest),
                (KeyKind::P384, _) => session.sign(slot, SignAlgorithm::EcP384, digest),
                _ => unreachable!("validated digest length"),
            };
            Ok(signature?)
        })
    }

    /// The raw shared secret with `partner_key`, an SSH public key on the
    /// slot key's curve.
    pub fn ecdh(
        &mut self,
        slot: Slot,
        partner_key: &[u8],
        pin: Option<Pin<'_>>,
    ) -> Result<SecretBuffer, Error> {
        // Reject a malformed or off-curve peer before touching the card.
        let (algorithm, point) =
            ssh::ecdh_peer(partner_key).map_err(|_| Error::InvalidInput("ECDH peer key"))?;
        self.with_key(slot, pin, |session, key, _, pin, pin_reference| {
            if !matches!(
                (key.kind, algorithm),
                (KeyKind::P256, EcdhAlgorithm::EcP256) | (KeyKind::P384, EcdhAlgorithm::EcP384)
            ) {
                return Err(Error::Unsupported("ECDH curve of this key"));
            }
            verify(session, pin, pin_reference)?;
            Ok(session.ecdh(slot, algorithm, &point)?)
        })
    }

    pub fn certificate(&mut self, slot: Slot) -> Result<Vec<u8>, Error> {
        self.with_key(slot, None, |_, _, identity, _, _| {
            Ok(identity.certificate_der)
        })
    }

    /// The YubiKey attestation of `slot` and the attestation (F9) certificate.
    pub fn attest(&mut self, slot: Slot) -> Result<Attestation, Error> {
        self.with_key(slot, None, |session, _, _, _, _| {
            Ok(Attestation {
                slot: session.yubikey()?.attest(slot)?,
                device: session.certificate(Slot::ATTESTATION)?,
            })
        })
    }
}

fn verify<T: Transport>(
    session: &mut Session<T>,
    pin: Option<&PinCode>,
    cached_reference: &mut Option<PinCodeRef>,
) -> Result<(), Error>
where
    T::Error: Into<Error>,
{
    if let Some(pin) = pin {
        let reference = match *cached_reference {
            Some(reference) => reference,
            None => {
                let reference = card::pin_reference(session)?;
                *cached_reference = Some(reference);
                reference
            }
        };
        // Not `tool::spare_last_attempt`: the agent has no `-f`, and it
        // reports a blocked PIN (0 retries) as `LastAttempt` too. Unlike
        // `Blocked`, that keeps a cached PIN (`Error::invalidates_pin`), so
        // the shared helper would change agent policy.
        if let PinStatus::Unverified { retries: ..=1 } = session.pin_status(reference)? {
            return Err(Error::LastAttempt);
        }
        session.verify_pin(reference, pin)?;
    }
    Ok(())
}

/// Any failure, a missing or different 9E key included, is a changed card.
fn authenticate_card<T: Transport>(session: &mut Session<T>, pinned: &[u8]) -> Result<(), Error> {
    if challenge_card(session, pinned).is_some() {
        tracing::debug!("card authenticated");
        Ok(())
    } else {
        tracing::warn!("card failed 9E authentication against the pinned key; it may be a fake");
        Err(Error::CardChanged)
    }
}

/// Have the 9E key, which must be `pinned`, sign fresh random data.
fn challenge_card<T: Transport>(session: &mut Session<T>, pinned: &[u8]) -> Option<()> {
    let identity = session.identity(Slot::CARD_AUTHENTICATION).ok()?;
    let key = ssh::identity(&identity)
        .ok()
        .filter(|key| key.key_blob == pinned)?;
    let flags = if matches!(key.kind, KeyKind::Rsa(_)) {
        RSA_SHA2_256
    } else {
        0
    };
    let kind = signing_plan(key.kind, flags).ok()?;
    let mut challenge = [0; 32];
    getrandom::fill(&mut challenge).ok()?;
    let raw = sign_input(
        session,
        Slot::CARD_AUTHENTICATION,
        kind,
        &challenge,
        key.kind,
    )
    .ok()?;
    ssh::verify_card_auth(&key, &challenge, &raw, kind).ok()
}

fn signing_plan(kind: KeyKind, flags: u32) -> Result<SignatureKind, Error> {
    match (kind, flags) {
        (KeyKind::P256, 0) => Ok(SignatureKind::P256),
        (KeyKind::P384, 0) => Ok(SignatureKind::P384),
        (KeyKind::Ed25519, 0) => Ok(SignatureKind::Ed25519),
        (KeyKind::Rsa(_), flags) if flags & RSA_SHA2_256 != 0 => Ok(SignatureKind::RsaSha256),
        (KeyKind::Rsa(_), flags) if flags & RSA_SHA2_512 != 0 => Ok(SignatureKind::RsaSha512),
        (KeyKind::Rsa(_), _) => Ok(SignatureKind::RsaSha1),
        _ => Err(Error::Unsupported("signature flags for this key")),
    }
}

fn sign_input<T: Transport>(
    session: &mut Session<T>,
    slot: Slot,
    kind: SignatureKind,
    data: &[u8],
    key: KeyKind,
) -> Result<Vec<u8>, piv::Error<T::Error>> {
    let rsa = || match key {
        KeyKind::Rsa(size) => Ok(size),
        _ => Err(piv::Error::Unsupported("RSA key")),
    };
    match kind {
        SignatureKind::P256 => session.sign(slot, SignAlgorithm::EcP256, &Sha256::digest(data)),
        SignatureKind::P384 => session.sign(slot, SignAlgorithm::EcP384, &Sha384::digest(data)),
        SignatureKind::Ed25519 => session.sign(slot, SignAlgorithm::Ed25519, data),
        SignatureKind::RsaSha1 => {
            session.sign_rsa_digest(slot, rsa()?, RsaDigest::Sha1, &Sha1::digest(data))
        }
        SignatureKind::RsaSha256 => {
            session.sign_rsa_digest(slot, rsa()?, RsaDigest::Sha256, &Sha256::digest(data))
        }
        SignatureKind::RsaSha512 => {
            session.sign_rsa_digest(slot, rsa()?, RsaDigest::Sha512, &Sha512::digest(data))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::card::{NoCard, sim::SimSource};
    use buffers::Arena;
    use p256::ecdsa::signature::hazmat::PrehashVerifier;
    use piv::RsaSize;
    use piv::test_support::{Script, SimCard, SimKey};
    use signature::Verifier;

    #[test]
    fn signing_flags_are_key_specific() {
        let plan = |kind, flags| signing_plan(kind, flags).ok();
        assert_eq!(plan(KeyKind::P256, 0), Some(SignatureKind::P256));
        assert_eq!(
            plan(KeyKind::Rsa(RsaSize::Bits2048), RSA_SHA2_256),
            Some(SignatureKind::RsaSha256)
        );
        assert_eq!(
            plan(KeyKind::Rsa(RsaSize::Bits2048), RSA_SHA2_512),
            Some(SignatureKind::RsaSha512)
        );
        assert_eq!(
            plan(KeyKind::Rsa(RsaSize::Bits2048), 0),
            Some(SignatureKind::RsaSha1)
        );
        assert_eq!(
            plan(KeyKind::Rsa(RsaSize::Bits2048), RSA_SHA2_256 | RSA_SHA2_512),
            Some(SignatureKind::RsaSha256)
        );
        assert_eq!(plan(KeyKind::P384, RSA_SHA2_256), None);
    }

    #[test]
    fn card_operations_require_a_listed_key() {
        let mut backend = PivAgentBackend::new(NoCard);
        assert!(matches!(
            backend.sign(Slot::AUTHENTICATION, b"message", 0, None),
            Err(Error::CardChanged)
        ));
        assert!(matches!(
            backend.sign_prehash(Slot::AUTHENTICATION, &[0; 32], None),
            Err(Error::CardChanged)
        ));
        assert!(matches!(
            backend.certificate(Slot::AUTHENTICATION),
            Err(Error::CardChanged)
        ));
        assert!(matches!(
            backend.find_where(b"key", |_| true),
            Err(Error::NoCard)
        ));
    }

    #[test]
    fn simulated_card_operations() {
        let mut card = SimCard::new();
        card.insert(Slot::AUTHENTICATION, SimKey::p256(1));
        let rsa_cert = card.insert(Slot::SIGNATURE, SimKey::rsa2048());
        card.insert(Slot::KEY_MANAGEMENT, SimKey::p256(2));
        card.insert(Slot::CARD_AUTHENTICATION, SimKey::ed25519(3));
        let attestation = card.insert(Slot::ATTESTATION, SimKey::p256(4));
        let mut backend = PivAgentBackend::new(SimSource::new(card));
        let keys = backend.identities().unwrap().to_vec();
        let public = |slot: Slot| {
            let key = keys.iter().find(|key| key.slot == slot).unwrap();
            ssh_key::PublicKey::from_bytes(&key.key_blob).unwrap()
        };
        let pin = piv::yubikey::factory_pin(&Arena::new().unwrap()).unwrap();
        let entered = Some(Pin::Entered(&pin));
        for (slot, flags) in [
            (Slot::AUTHENTICATION, 0),
            (Slot::SIGNATURE, RSA_SHA2_256),
            (Slot::SIGNATURE, RSA_SHA2_512),
            (Slot::CARD_AUTHENTICATION, 0),
        ] {
            let blob = backend.sign(slot, b"message", flags, entered).unwrap();
            let signature = ssh_key::Signature::try_from(blob.as_slice()).unwrap();
            Verifier::verify(&public(slot), b"message", &signature).unwrap();
        }
        let sha1 = backend
            .sign(Slot::SIGNATURE, b"message", 0, entered)
            .unwrap();
        assert_eq!(&sha1[..15], b"\0\0\0\x07ssh-rsa\0\0\x01\0");
        assert!(matches!(
            backend.sign(Slot::AUTHENTICATION, b"message", 0, None),
            Err(Error::AuthRequired)
        ));
        assert!(
            backend
                .sign(Slot::CARD_AUTHENTICATION, b"message", 0, None)
                .is_ok()
        );

        let digest = Sha256::digest(b"message");
        let der = backend
            .sign_prehash(Slot::AUTHENTICATION, &digest, entered)
            .unwrap();
        let ssh_key::public::KeyData::Ecdsa(ecdsa) =
            public(Slot::AUTHENTICATION).key_data().clone()
        else {
            panic!("P-256 key");
        };
        p256::ecdsa::VerifyingKey::try_from(&ecdsa)
            .unwrap()
            .verify_prehash(&digest, &p256::ecdsa::Signature::from_der(&der).unwrap())
            .unwrap();
        let raw = backend
            .sign_prehash(Slot::SIGNATURE, &digest, entered)
            .unwrap();
        let blob = backend.sign(Slot::SIGNATURE, b"message", RSA_SHA2_256, entered);
        assert!(blob.unwrap().ends_with(&raw));
        assert!(
            backend
                .sign_prehash(Slot::AUTHENTICATION, &[0; 48], entered)
                .is_err()
        );

        let blob = |slot: Slot| public(slot).to_bytes().unwrap();
        let ab = backend.ecdh(Slot::AUTHENTICATION, &blob(Slot::KEY_MANAGEMENT), entered);
        let ba = backend.ecdh(Slot::KEY_MANAGEMENT, &blob(Slot::AUTHENTICATION), entered);
        assert_eq!(ab.unwrap().expose(), ba.unwrap().expose());
        assert!(
            backend
                .ecdh(Slot::AUTHENTICATION, &blob(Slot::SIGNATURE), entered)
                .is_err()
        );
        let mut off_curve = blob(Slot::KEY_MANAGEMENT);
        *off_curve.last_mut().unwrap() ^= 1;
        let before = backend.source_mut().card.apdu_log().len();
        assert!(matches!(
            backend.ecdh(Slot::AUTHENTICATION, &off_curve, entered),
            Err(Error::InvalidInput("ECDH peer key"))
        ));
        assert_eq!(backend.source_mut().card.apdu_log().len(), before);

        assert_eq!(backend.certificate(Slot::SIGNATURE).unwrap(), rsa_cert);
        assert_eq!(
            backend.attest(Slot::SIGNATURE).unwrap(),
            Attestation {
                slot: rsa_cert,
                device: attestation,
            }
        );
    }

    #[test]
    fn identities_skip_a_slot_without_an_ssh_key() {
        let mut card = SimCard::new();
        card.insert(Slot::AUTHENTICATION, SimKey::p256(1));
        let mut der = card.insert(Slot::SIGNATURE, SimKey::p256(2));
        // Corrupt the SEC1 point tag; the certificate itself still parses.
        let point = der.windows(4).position(|w| w == [0x03, 0x42, 0, 0x04]);
        der[point.unwrap() + 3] = 0x05;
        card.set_certificate(Slot::SIGNATURE, &der);
        let mut backend = PivAgentBackend::new(SimSource::new(card));
        let keys = backend.identities().unwrap();
        assert_eq!(
            keys.iter().map(|key| key.slot).collect::<Vec<_>>(),
            [Slot::AUTHENTICATION]
        );
    }

    #[test]
    fn discovery_pin_reference_is_cached_with_pinned_keys() {
        let mut card = SimCard::new();
        card.insert(Slot::AUTHENTICATION, SimKey::p256(1));
        let mut backend = PivAgentBackend::new(SimSource::new(card));
        backend.identities().unwrap();
        let pin = piv::yubikey::factory_pin(&Arena::new().unwrap()).unwrap();
        fn get_data(backend: &mut PivAgentBackend<SimSource>, pin: &PinCode) -> usize {
            let before = backend.source_mut().card.apdu_log().len();
            backend
                .sign(Slot::AUTHENTICATION, b"message", 0, Some(Pin::Entered(pin)))
                .unwrap();
            backend.source_mut().card.apdu_log()[before..]
                .iter()
                .filter(|&&(ins, _, _)| ins == 0xcb)
                .count()
        }
        let first = get_data(&mut backend, &pin);
        assert_eq!(first, get_data(&mut backend, &pin) + 1);
        backend.identities().unwrap();
        assert_eq!(get_data(&mut backend, &pin), first);
        backend.source_mut().reconnect = true;
        assert_eq!(get_data(&mut backend, &pin), first);
        backend
            .source_mut()
            .card
            .insert(Slot::AUTHENTICATION, SimKey::p256(2));
        assert!(matches!(
            backend.sign(
                Slot::AUTHENTICATION,
                b"message",
                0,
                Some(Pin::Entered(&pin))
            ),
            Err(Error::CardChanged)
        ));
        assert!(backend.pin_reference.is_none());
    }

    #[test]
    fn fresh_session_without_card_auth_withholds_cached_pin_distinctly() {
        let mut card = SimCard::new();
        card.insert(Slot::AUTHENTICATION, SimKey::p256(1));
        let mut backend = PivAgentBackend::new(SimSource::new(card));
        backend.identities().unwrap();
        let pin = piv::yubikey::factory_pin(&Arena::new().unwrap()).unwrap();
        backend.source_mut().reconnect = true;
        assert!(matches!(
            backend.sign(Slot::AUTHENTICATION, b"message", 0, Some(Pin::Cached(&pin))),
            Err(Error::CachedPinWithheld)
        ));
        assert!(backend.pin_reference.is_none());
        assert!(
            backend
                .sign(
                    Slot::AUTHENTICATION,
                    b"message",
                    0,
                    Some(Pin::Entered(&pin))
                )
                .is_ok()
        );
    }

    #[test]
    fn p256_signing_hashes_message_before_card_operation() {
        let mut sign = vec![0, 0x87, 0x11, 0x9a, 38, 0x7c, 36, 0x82, 0, 0x81, 32];
        sign.extend(Sha256::digest(b"abc"));
        sign.push(0);
        let mut script = Script::selected([(sign, vec![0x7c, 4, 0x82, 2, 0x30, 0, 0x90, 0])]);
        let mut session = Session::select(&mut script, &Arena::new().unwrap()).unwrap();
        assert_eq!(
            sign_input(
                &mut session,
                Slot::AUTHENTICATION,
                SignatureKind::P256,
                b"abc",
                KeyKind::P256
            )
            .unwrap(),
            [0x30, 0]
        );
        session.finish();
        assert!(script.done());
    }

    #[test]
    fn rsa_zero_flags_hashes_sha1_before_card_operation() {
        let mut sign = vec![
            0, 0x87, 0x06, 0x9a, 136, 0x7c, 0x81, 133, 0x82, 0, 0x81, 0x81, 128,
        ];
        sign.extend([0, 1]);
        sign.extend([0xff; 90]);
        sign.push(0);
        sign.extend([
            0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04,
            0x14,
        ]);
        // SHA-1("abc"), independently known test vector.
        sign.extend([
            0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78, 0x50,
            0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d,
        ]);
        sign.push(0);
        let mut response = vec![0x7c, 0x81, 131, 0x82, 0x81, 128];
        response.extend([0x33; 128]);
        response.extend([0x90, 0]);
        let mut script = Script::selected([(sign, response)]);
        let mut session = Session::select(&mut script, &Arena::new().unwrap()).unwrap();
        assert_eq!(
            sign_input(
                &mut session,
                Slot::AUTHENTICATION,
                SignatureKind::RsaSha1,
                b"abc",
                KeyKind::Rsa(RsaSize::Bits1024),
            )
            .unwrap(),
            [0x33; 128]
        );
        session.finish();
        assert!(script.done());
    }
}
