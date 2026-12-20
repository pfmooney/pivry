// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Configure a new YubiKey: identity objects, the four standard keys with
//! self-signed certificates, and new PIN, PUK and management key.

use super::{
    admin::{AES_MANAGEMENT_KEYS, AdminAuth, AdminKeyFailure, require_admin_algorithm, with_admin},
    ask, ask_puk, common_name,
    credential::check_new,
    init::{InitFields, Objects, random, unix_now},
    spare_last_attempt, yubikey,
};
use crate::{
    Error, Step,
    card::{Candidate, CardSource},
    prompt::{PromptProvider, SecretKind},
    ssh,
    x509::{self, CardSigner},
};
use buffers::{Arena, ProtectedSlice, ProtectedView, SecretBuffer};
use piv::{
    Admin, CertificateCompression, GeneratedPublicKey, Guid, KeyAlgorithm, ManagementAlgorithm,
    ManagementKey, PinCode, PinCodeRef, Puk, RsaDigest, RsaSize, Session, SignAlgorithm, Slot,
    Status, Transport, YubiKeyVersion,
    yubikey::{self, ManagementTouchPolicy, PinPolicy, TouchPolicy},
};
use std::{io, time::Duration};

/// Parameters for [`setup`].
#[derive(Debug)]
pub struct SetupParams {
    /// The current management key.
    pub admin: AdminAuth,
    /// Identity objects, written only to a blank card. `lifetime` is also
    /// the certificates' validity.
    pub fields: InitFields,
    /// Certificate common name; `<slot name>@<GUID prefix>` if `None`.
    pub common_name: Option<String>,
    /// New PIN; prompted for if `None`.
    pub pin: Option<PinCode>,
    /// New PUK; prompted for if `None`.
    pub puk: Option<Puk>,
    /// New management key algorithm; AES-192 from firmware 5.4, else 3DES,
    /// if `None`. AES on older firmware is refused before any card change.
    pub admin_algorithm: Option<ManagementAlgorithm>,
    /// Store the new management key in Printed Information, behind the PIN,
    /// instead of returning it.
    pub save_admin_key: bool,
    /// Verify the factory PIN even with one attempt left.
    pub force: bool,
}

/// A configured card.
#[derive(Debug)]
pub struct SetupReport {
    pub guid: Guid,
    /// Public keys for slots 9E, 9A, 9C and 9D, in that order.
    pub keys: Vec<(Slot, ssh_key::PublicKey)>,
    /// The new management key, unless it was saved on the card.
    pub admin_key: Option<ManagementKey>,
    /// Slot 9D got the cached touch policy, and the management key requires
    /// touch.
    pub cached_touch: bool,
}

/// A new PIN or PUK for a YubiKey, if given: [`check_new`], and at least
/// six bytes, since YubiKey PIV rejects shorter ones that other cards accept.
fn check_new_yubikey(new: Option<ProtectedSlice<'_>>) -> Result<(), Error> {
    if new.is_some_and(|new| !(6..=8).contains(&new.protected_bytes().len())) {
        return Err(Error::InvalidInput(
            "new YubiKey PIN or PUK must contain 6 to 8 bytes",
        ));
    }
    check_new(new)
}

const SLOTS: [(Slot, KeyAlgorithm); 4] = [
    (Slot::CARD_AUTHENTICATION, KeyAlgorithm::EcP256),
    (Slot::AUTHENTICATION, KeyAlgorithm::EcP256),
    (Slot::SIGNATURE, KeyAlgorithm::Rsa2048),
    (Slot::KEY_MANAGEMENT, KeyAlgorithm::EcP256),
];

/// Configure a YubiKey with no certificates and factory credentials: write
/// identity objects if blank, generate and certify the four standard keys,
/// then replace PIN, PUK and management key, in pivy's order. Other cards
/// are refused first, so non-numeric PINs and PUKs need no further check.
pub fn setup(
    arena: &Arena,
    mut card: Candidate,
    params: SetupParams,
    prompts: &dyn PromptProvider,
) -> Result<SetupReport, AdminKeyFailure> {
    check_new_yubikey(params.pin.as_ref().map(PinCode::protected))?;
    check_new_yubikey(params.puk.as_ref().map(Puk::protected))?;
    let existing = card.guid();
    setup_card(arena, &mut card, existing, params, prompts)
}

/// [`setup`] on a selected card; `existing` is its GUID, `None` if blank.
fn setup_card(
    arena: &Arena,
    card: &mut impl CardSource,
    existing: Option<Guid>,
    params: SetupParams,
    prompts: &dyn PromptProvider,
) -> Result<SetupReport, AdminKeyFailure> {
    let SetupParams {
        admin,
        fields,
        common_name,
        pin,
        puk,
        admin_algorithm,
        save_admin_key,
        force,
    } = params;
    let pin = pin.map_or_else(|| ask(arena, prompts, SecretKind::NewPin), Ok)?;
    check_new_yubikey(Some(pin.protected()))?;
    let puk = puk.map_or_else(|| ask_puk(arena, prompts, SecretKind::NewPuk), Ok)?;
    check_new_yubikey(Some(puk.protected()))?;
    let now = unix_now()?;
    let objects = Objects::new(&fields, random()?, now)?;
    let guid = existing.unwrap_or(objects.chuid.guid);
    let init = existing.is_none().then_some(objects);
    let mut rotated = None;
    let result = card.with_session(|session| {
        let (version, algorithm) = preflight(session, admin_algorithm, force)?;
        with_admin(session, &admin, |admin| {
            let new_admin = new_management_key(admin.arena(), algorithm)?;
            let mut steps = CardSteps {
                admin,
                guid,
                version,
                now,
                lifetime: fields.lifetime,
                common_name: common_name.as_deref(),
                init,
                pin: &pin,
                puk: &puk,
                prompts,
                cached_touch: false,
            };
            let initialize = steps.init.is_some();
            let (keys, may_have_rotated) =
                perform(&mut steps, initialize, save_admin_key, &new_admin);
            if may_have_rotated {
                rotated = Some(new_admin);
            }
            Ok((keys?, steps.cached_touch))
        })
    });
    match result {
        Ok((keys, cached_touch)) => Ok(SetupReport {
            guid,
            keys,
            admin_key: rotated.filter(|_| !save_admin_key),
            cached_touch,
        }),
        Err(error) => Err(AdminKeyFailure {
            error,
            recovery_key: rotated,
        }),
    }
}

fn new_management_key(
    arena: &Arena,
    algorithm: ManagementAlgorithm,
) -> Result<ManagementKey, Error> {
    let len = algorithm.key_len();
    let mut key = SecretBuffer::new(arena, len)?;
    getrandom::fill(&mut key.spare_mut()[..len])
        .map_err(|e| io::Error::other(format!("random source: {e}")))?;
    key.commit(len).expect("capacity holds the key");
    Ok(ManagementKey::from_buffer(algorithm, key)?)
}

fn factory_pin(arena: &Arena) -> Result<PinCode, Error> {
    Ok(yubikey::factory_pin(arena)?)
}

/// Requires a YubiKey whose firmware can hold the new management key
/// algorithm (`requested`, or the firmware default), without certificates in
/// standard or retired slots, then verifies the factory PIN, sparing a last
/// attempt unless `force`. Returns the version and the new key algorithm.
fn preflight<T: Transport>(
    session: &mut Session<T>,
    requested: Option<ManagementAlgorithm>,
    force: bool,
) -> Result<(YubiKeyVersion, ManagementAlgorithm), Error>
where
    T::Error: Into<Error>,
{
    let version = yubikey(session)?.version();
    let algorithm = requested.unwrap_or(if version >= AES_MANAGEMENT_KEYS {
        ManagementAlgorithm::Aes192
    } else {
        ManagementAlgorithm::TripleDes
    });
    require_admin_algorithm(version, algorithm)?;
    for slot in Slot::STANDARD.into_iter().chain(Slot::retired()) {
        match session.certificate(slot).map_err(Error::from) {
            Ok(_) => return Err(Error::SlotOccupied(slot)),
            Err(Error::NotFound) => {}
            Err(e) => return Err(e.context(Step::ReadSlot(slot))),
        }
    }
    let status = session
        .pin_status(PinCodeRef::Application)
        .map_err(|e| Error::from(e).context(Step::VerifyPin))?;
    spare_last_attempt(status, force)?;
    let pin = factory_pin(session.arena())?;
    session
        .verify_pin(PinCodeRef::Application, &pin)
        .map_err(|e| Error::from(e).context(Step::VerifyPin))?;
    Ok((version, algorithm))
}

trait SetupSteps {
    fn initialize(&mut self) -> Result<(), Error>;
    fn generate(
        &mut self,
        slot: Slot,
        algorithm: KeyAlgorithm,
    ) -> Result<ssh_key::PublicKey, Error>;
    fn change_pin(&mut self) -> Result<(), Error>;
    fn change_puk(&mut self) -> Result<(), Error>;
    fn rotate_admin(&mut self, key: &ManagementKey) -> Result<(), RotationFailure>;
    fn save_admin(&mut self, key: &ManagementKey) -> Result<(), Error>;
}

struct RotationFailure {
    error: Error,
    may_have_applied: bool,
}

/// Only a clear card rejection (or a local unsupported-policy check) proves
/// that the candidate key did not become active. A transport, memory, or
/// response error can occur after the command was sent.
pub(super) fn rotation_may_have_applied<E>(error: &piv::Error<E>) -> bool {
    !matches!(
        error,
        piv::Error::Unsupported(_)
            | piv::Error::Status(
                Status::AUTH_BLOCKED
                    | Status::SECURITY_STATUS_NOT_SATISFIED
                    | Status::WRONG_LENGTH
                    | Status::INCORRECT_DATA
                    | Status::FUNCTION_NOT_SUPPORTED
                    | Status::INCORRECT_P1_P2
                    | Status::REFERENCED_DATA_NOT_FOUND
                    | Status::INS_NOT_SUPPORTED
                    | Status::CLA_NOT_SUPPORTED
            )
    )
}

/// Runs the steps in order up to the first failure. The flag tells whether
/// the card holds `new_admin` or may hold it after an uncertain response.
fn perform(
    steps: &mut impl SetupSteps,
    initialize: bool,
    save_admin: bool,
    new_admin: &ManagementKey,
) -> (Result<Vec<(Slot, ssh_key::PublicKey)>, Error>, bool) {
    let keys = match provision(steps, initialize) {
        Ok(keys) => keys,
        Err(e) => return (Err(e), false),
    };
    if let Err(failure) = steps.rotate_admin(new_admin) {
        return (Err(failure.error), failure.may_have_applied);
    }
    let saved = if save_admin {
        steps.save_admin(new_admin)
    } else {
        Ok(())
    };
    (saved.map(|()| keys), true)
}

/// Every setup step before management key rotation.
fn provision(
    steps: &mut impl SetupSteps,
    initialize: bool,
) -> Result<Vec<(Slot, ssh_key::PublicKey)>, Error> {
    if initialize {
        steps.initialize()?;
    }
    let keys = SLOTS
        .into_iter()
        .map(|(slot, algorithm)| steps.generate(slot, algorithm).map(|key| (slot, key)))
        .collect::<Result<_, _>>()?;
    steps.change_pin()?;
    steps.change_puk()?;
    Ok(keys)
}

struct CardSteps<'a, 's, T: Transport> {
    admin: &'a mut Admin<'s, T>,
    guid: Guid,
    version: YubiKeyVersion,
    now: Duration,
    lifetime: Duration,
    common_name: Option<&'a str>,
    /// Objects for a blank card.
    init: Option<Objects>,
    pin: &'a PinCode,
    puk: &'a Puk,
    prompts: &'a dyn PromptProvider,
    cached_touch: bool,
}

impl<T: Transport> CardSteps<'_, '_, T>
where
    T::Error: Into<Error>,
{
    fn generate_key(
        &mut self,
        slot: Slot,
        algorithm: KeyAlgorithm,
        touch: TouchPolicy,
    ) -> Result<GeneratedPublicKey, piv::Error<T::Error>> {
        if touch == TouchPolicy::Default {
            self.admin.generate_key(slot, algorithm)
        } else {
            self.admin
                .yubikey()?
                .generate_key(slot, algorithm, PinPolicy::Default, touch)
        }
    }

    /// Slot 9D gets the cached touch policy where firmware allows; a card
    /// rejecting it gets the default policy.
    fn generate_with_policy(
        &mut self,
        slot: Slot,
        algorithm: KeyAlgorithm,
    ) -> Result<GeneratedPublicKey, Error> {
        let cached = slot == Slot::KEY_MANAGEMENT && self.version >= YubiKeyVersion(4, 3, 0);
        if !cached {
            return Ok(self.generate_key(slot, algorithm, TouchPolicy::Default)?);
        }
        match self.generate_key(slot, algorithm, TouchPolicy::Cached) {
            Ok(key) => {
                self.cached_touch = true;
                Ok(key)
            }
            Err(e) if Error::is_unsupported_parameter(&e) => {
                tracing::info!("cached touch policy rejected; using the default");
                Ok(self.generate_key(slot, algorithm, TouchPolicy::Default)?)
            }
            Err(e) => Err(e.into()),
        }
    }

    fn certify(&mut self, slot: Slot, key: &GeneratedPublicKey) -> Result<(), Error> {
        if slot == Slot::KEY_MANAGEMENT && self.cached_touch {
            self.prompts.touch(slot);
        }
        let common_name = common_name(self.common_name, slot, self.guid);
        let admin = &mut *self.admin;
        let signer = CardSigner::new(key, |digest: &[u8]| {
            let pin = factory_pin(admin.arena())?;
            admin.verify_pin(PinCodeRef::Application, &pin)?;
            Ok(if slot == Slot::SIGNATURE {
                admin.sign_rsa_digest(slot, RsaSize::Bits2048, RsaDigest::Sha256, digest)?
            } else {
                admin.sign(slot, SignAlgorithm::EcP256, digest)?
            })
        })?;
        let der = x509::self_signed(
            slot,
            &signer,
            &common_name,
            random()?,
            self.now,
            self.lifetime,
        )?;
        drop(signer);
        Ok(self
            .admin
            .write_certificate(slot, &der, CertificateCompression::None)?)
    }

    fn ssh_key(&mut self, slot: Slot) -> Result<ssh_key::PublicKey, Error> {
        let identity = self.admin.identity(slot)?;
        let blob = ssh::identity(&identity).map_err(|_| Error::invalid_data())?;
        ssh_key::PublicKey::from_bytes(&blob.key_blob).map_err(|_| Error::invalid_data())
    }

    fn store_admin_key(&mut self, key: &ManagementKey) -> Result<(), Error> {
        let mut pinfo = match self.admin.printed_information().map_err(Error::from) {
            Err(Error::NotFound) => Default::default(),
            pinfo => pinfo?,
        };
        let key = SecretBuffer::copy_from(self.admin.arena(), key.protected().protected_bytes())?;
        pinfo.set_admin_key(Some(key));
        Ok(self.admin.write_printed_information(&pinfo)?)
    }
}

impl<T: Transport> SetupSteps for CardSteps<'_, '_, T>
where
    T::Error: Into<Error>,
{
    fn initialize(&mut self) -> Result<(), Error> {
        match &mut self.init {
            Some(objects) => objects.write(self.admin),
            None => Ok(()),
        }
    }

    fn generate(
        &mut self,
        slot: Slot,
        algorithm: KeyAlgorithm,
    ) -> Result<ssh_key::PublicKey, Error> {
        let key = self
            .generate_with_policy(slot, algorithm)
            .map_err(|e| e.context(Step::Generate(slot)))?;
        self.certify(slot, &key)
            .map_err(|e| e.context(Step::Certify(slot)))?;
        self.ssh_key(slot)
            .map_err(|e| e.context(Step::ReadSlot(slot)))
    }

    fn change_pin(&mut self) -> Result<(), Error> {
        let factory = factory_pin(self.admin.arena())?;
        self.admin
            .change_pin(PinCodeRef::Application, &factory, self.pin)
            .map_err(|e| Error::from(e).context(Step::ChangePin))
    }

    fn change_puk(&mut self) -> Result<(), Error> {
        let factory = yubikey::factory_puk(self.admin.arena())?;
        self.admin
            .change_puk(&factory, self.puk)
            .map_err(|e| Error::from(e).context(Step::ChangePuk))
    }

    fn rotate_admin(&mut self, key: &ManagementKey) -> Result<(), RotationFailure> {
        let touch = if self.cached_touch {
            ManagementTouchPolicy::Always
        } else {
            ManagementTouchPolicy::Never
        };
        let mut yubikey = self.admin.yubikey().map_err(|e| RotationFailure {
            error: Error::from(e).context(Step::RotateAdminKey),
            may_have_applied: false,
        })?;
        yubikey
            .set_management_key(key, touch)
            .map_err(|e| RotationFailure {
                may_have_applied: rotation_may_have_applied(&e),
                error: Error::from(e).context(Step::RotateAdminKey),
            })
    }

    fn save_admin(&mut self, key: &ManagementKey) -> Result<(), Error> {
        self.admin
            .verify_pin(PinCodeRef::Application, self.pin)
            .map_err(|e| Error::from(e).context(Step::VerifyPin))?;
        self.store_admin_key(key)
            .map_err(|e| e.context(Step::SaveAdminKey))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        card::sim::SimSource,
        prompt::{
            ConfirmRequest, NoPrompts, PromptError, Reply, SecretKind, SecretReply, SecretRequest,
        },
        tool::{
            AdminKeySource,
            tests::{Typist, scripted_admin},
        },
    };
    use piv::test_support::{OK, Script, SimCard, admin_auth, get_data};
    use std::sync::Mutex;

    #[derive(Default)]
    struct TouchRecorder(Mutex<Vec<Slot>>);

    impl PromptProvider for TouchRecorder {
        fn secret(&self, _: SecretRequest, _: SecretReply) {
            panic!("unexpected secret prompt");
        }

        fn confirm(&self, _: ConfirmRequest, _: Reply<Result<(), PromptError>>) {
            panic!("unexpected confirmation prompt");
        }

        fn touch(&self, slot: Slot) {
            self.0.lock().unwrap().push(slot);
        }
    }

    fn secret(bytes: &[u8]) -> PinCode {
        PinCode::from_buffer(SecretBuffer::copy_from(&Arena::new().unwrap(), bytes).unwrap())
            .unwrap()
    }

    fn puk(bytes: &[u8]) -> Puk {
        Puk::from_buffer(SecretBuffer::copy_from(&Arena::new().unwrap(), bytes).unwrap()).unwrap()
    }

    fn params(save_admin_key: bool) -> SetupParams {
        SetupParams {
            admin: AdminAuth {
                key: None,
                algorithm: None,
            },
            fields: InitFields::default(),
            common_name: None,
            pin: Some(secret(b"24681357")),
            puk: Some(puk(b"13572468")),
            admin_algorithm: None,
            save_admin_key,
            force: false,
        }
    }

    #[test]
    fn short_prompted_credentials_fail_before_card_work() {
        let arena = Arena::new().unwrap();
        let mut source = SimSource::new(SimCard::new());
        let mut options = params(false);
        options.pin = None;
        let prompts = Typist::new(&[b"12345"]);
        let error = setup_card(&arena, &mut source, None, options, &prompts).unwrap_err();
        assert!(matches!(error.error, Error::InvalidInput(_)));
        assert_eq!(prompts.asked(), [SecretKind::NewPin]);
        assert!(source.card.apdu_log().is_empty());

        let mut options = params(false);
        options.puk = None;
        let prompts = Typist::new(&[b"12345"]);
        let error = setup_card(&arena, &mut source, None, options, &prompts).unwrap_err();
        assert!(matches!(error.error, Error::InvalidInput(_)));
        assert_eq!(prompts.asked(), [SecretKind::NewPuk]);
        assert!(source.card.apdu_log().is_empty());
    }

    #[test]
    fn sets_up_a_blank_yubikey() {
        let arena = Arena::new().unwrap();
        let mut source = SimSource::new(SimCard::new());
        let prompts = TouchRecorder::default();
        let report = setup_card(&arena, &mut source, None, params(true), &prompts).unwrap();
        assert!(report.admin_key.is_none() && report.cached_touch);
        assert_eq!(*prompts.0.lock().unwrap(), [Slot::KEY_MANAGEMENT]);
        assert_eq!(source.resets, 1);
        let identities = source
            .with_session(|s| {
                assert_eq!(s.chuid()?.guid, report.guid);
                s.verify_pin(PinCodeRef::Application, &secret(b"24681357"))?;
                let serial = s.printed_information()?.serial;
                assert_eq!(serial.as_deref(), Some("12345678"));
                let puk = || puk(b"13572468");
                s.change_puk(&puk(), &puk())?;
                Ok(s.identities()?)
            })
            .unwrap();
        let slots: Vec<_> = identities.iter().map(|id| id.slot.id()).collect();
        assert_eq!(slots, [0x9a, 0x9c, 0x9d, 0x9e]);
        for identity in &identities {
            let key = ssh::identity(identity).unwrap();
            assert!(report.keys.iter().any(|(slot, public)| {
                *slot == identity.slot && public.to_bytes().unwrap() == key.key_blob
            }));
        }
        // The new key is saved: found without a given key, not as `default`.
        let implicit = AdminAuth {
            key: None,
            algorithm: None,
        };
        source
            .with_session(|s| with_admin(s, &implicit, |_| Ok(())))
            .unwrap();
        let factory = AdminAuth {
            key: Some(AdminKeySource::Default),
            algorithm: Some(ManagementAlgorithm::Aes192),
        };
        assert!(
            source
                .with_session(|s| with_admin(s, &factory, |_| Ok(())))
                .is_err()
        );
        let again = setup_card(
            &arena,
            &mut source,
            Some(report.guid),
            params(true),
            &NoPrompts,
        );
        assert!(matches!(
            again,
            Err(AdminKeyFailure {
                error: Error::SlotOccupied(_),
                recovery_key: None
            })
        ));

        let mut source = SimSource::new(SimCard::new());
        let report = setup_card(&arena, &mut source, None, params(false), &NoPrompts).unwrap();
        let key = report.admin_key.unwrap();
        assert_eq!(key.algorithm(), ManagementAlgorithm::Aes192);
        source
            .with_session(|s| Ok(s.authenticate(&key).map(drop)?))
            .unwrap();
    }

    #[derive(Default)]
    struct Fake {
        steps: Vec<String>,
        fail: Option<&'static str>,
        uncertain_rotation: bool,
    }

    impl Fake {
        fn step(&mut self, name: &str) -> Result<(), Error> {
            self.steps.push(name.into());
            match self.fail {
                Some(fail) if fail == name => Err(Error::InvalidInput("failed")),
                _ => Ok(()),
            }
        }
    }

    impl SetupSteps for Fake {
        fn initialize(&mut self) -> Result<(), Error> {
            self.step("init")
        }
        fn generate(&mut self, slot: Slot, _: KeyAlgorithm) -> Result<ssh_key::PublicKey, Error> {
            self.step(&format!("generate {slot}"))?;
            Ok(ssh_key::PublicKey::from(ssh_key::public::Ed25519PublicKey(
                [slot.id(); 32],
            )))
        }
        fn change_pin(&mut self) -> Result<(), Error> {
            self.step("pin")
        }
        fn change_puk(&mut self) -> Result<(), Error> {
            self.step("puk")
        }
        fn rotate_admin(&mut self, _: &ManagementKey) -> Result<(), RotationFailure> {
            self.step("rotate").map_err(|error| RotationFailure {
                error,
                may_have_applied: self.uncertain_rotation,
            })
        }
        fn save_admin(&mut self, _: &ManagementKey) -> Result<(), Error> {
            self.step("save")
        }
    }

    fn key() -> ManagementKey {
        yubikey::factory_management_key(&Arena::new().unwrap(), ManagementAlgorithm::TripleDes)
            .unwrap()
    }

    type SetupKeys = Result<Vec<(Slot, ssh_key::PublicKey)>, Error>;

    fn run(fail: Option<&'static str>, initialize: bool) -> (Fake, SetupKeys, bool) {
        let mut fake = Fake {
            fail,
            ..Fake::default()
        };
        let (keys, rotated) = perform(&mut fake, initialize, true, &key());
        (fake, keys, rotated)
    }

    #[test]
    fn sequence_rotates_admin_last_and_stops_after_failure() {
        let (fake, keys, rotated) = run(None, true);
        assert_eq!(
            keys.unwrap()
                .iter()
                .map(|(slot, _)| *slot)
                .collect::<Vec<_>>(),
            [
                Slot::CARD_AUTHENTICATION,
                Slot::AUTHENTICATION,
                Slot::SIGNATURE,
                Slot::KEY_MANAGEMENT,
            ]
        );
        assert!(rotated);
        assert_eq!(
            fake.steps,
            [
                "init",
                "generate 9E",
                "generate 9A",
                "generate 9C",
                "generate 9D",
                "pin",
                "puk",
                "rotate",
                "save"
            ]
        );
        let (fake, keys, rotated) = run(Some("generate 9C"), false);
        assert!(keys.is_err() && !rotated);
        assert_eq!(fake.steps, ["generate 9E", "generate 9A", "generate 9C"]);
        let (_, keys, rotated) = run(Some("rotate"), false);
        assert!(keys.is_err() && !rotated);
    }

    #[test]
    fn failure_after_rotation_reports_new_key() {
        let (fake, keys, rotated) = run(Some("save"), false);
        assert!(keys.is_err() && rotated);
        assert_eq!(fake.steps.last().map(String::as_str), Some("save"));
    }

    #[test]
    fn uncertain_rotation_retains_candidate_key() {
        let mut fake = Fake {
            fail: Some("rotate"),
            uncertain_rotation: true,
            ..Fake::default()
        };
        let (result, may_have_rotated) = perform(&mut fake, false, true, &key());
        assert!(result.is_err());
        assert!(may_have_rotated);
        assert_eq!(fake.steps.last().map(String::as_str), Some("rotate"));
    }

    #[test]
    fn only_definitive_rotation_rejections_discard_candidate() {
        type Error = piv::Error<std::io::Error>;
        assert!(!rotation_may_have_applied(&Error::Status(
            Status::INCORRECT_DATA
        )));
        assert!(!rotation_may_have_applied(&Error::Unsupported(
            "touch policy"
        )));
        assert!(rotation_may_have_applied(&Error::Status(
            Status::NO_DIAGNOSIS
        )));
        assert!(rotation_may_have_applied(&Error::MalformedResponse));
        assert!(rotation_may_have_applied(&Error::Transport(
            io::ErrorKind::TimedOut.into()
        )));
    }

    const VERSION: [u8; 5] = [0, 0xfd, 0, 0, 0];
    const PIN_STATUS: [u8; 4] = [0, 0x20, 0, 0x80];

    fn verify_factory_pin() -> Vec<u8> {
        [&[0, 0x20, 0, 0x80, 8][..], b"123456", &[0xff, 0xff]].concat()
    }

    fn slot_reads(occupied: Option<u8>) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut steps = Vec::new();
        for slot in [0x9a, 0x9c, 0x9d, 0x9e].into_iter().chain(0x82..=0x95) {
            let id = match slot {
                0x9a => 0x05,
                0x9c => 0x0a,
                0x9d => 0x0b,
                0x9e => 0x01,
                retired => retired - 0x82 + 0x0d,
            };
            let get = get_data(&[0x5f, 0xc1, id]);
            if occupied == Some(slot) {
                steps.push((get, vec![0x53, 4, 0x70, 2, 0x30, 0, 0x90, 0]));
                return steps;
            }
            steps.push((get, vec![0x6a, 0x82]));
        }
        steps
    }

    type Preflight = Result<(YubiKeyVersion, ManagementAlgorithm), Error>;

    fn preflight_with(
        steps: Vec<(Vec<u8>, Vec<u8>)>,
        requested: Option<ManagementAlgorithm>,
        force: bool,
    ) -> (Preflight, bool) {
        let mut script = Script::selected(steps);
        let mut session = Session::select(&mut script, &Arena::new().unwrap()).unwrap();
        let result = preflight(&mut session, requested, force);
        session.finish();
        assert!(script.done());
        (result, script.reset())
    }

    #[test]
    fn preflight_rejects_occupied_card_before_pin_verification() {
        let mut steps = vec![(VERSION.to_vec(), vec![5, 7, 1, 0x90, 0])];
        steps.extend(slot_reads(Some(0x9d)));
        let (result, reset) = preflight_with(steps, None, false);
        assert!(matches!(
            result,
            Err(Error::SlotOccupied(Slot::KEY_MANAGEMENT))
        ));
        assert!(!reset);
        let (result, _) = preflight_with(vec![(VERSION.to_vec(), vec![0x6d, 0])], None, false);
        assert!(matches!(result, Err(Error::NotYubiKey)));
    }

    #[test]
    fn preflight_spares_last_pin_attempt_unless_forced() {
        let steps = |retries: u8, verify: bool| {
            let mut steps = vec![(VERSION.to_vec(), vec![5, 7, 1, 0x90, 0])];
            steps.extend(slot_reads(None));
            steps.push((PIN_STATUS.to_vec(), vec![0x63, 0xc0 | retries]));
            if verify {
                steps.push((verify_factory_pin(), OK.to_vec()));
            }
            steps
        };
        let (result, reset) = preflight_with(steps(1, false), None, false);
        assert!(matches!(result, Err(Error::LastAttempt)) && !reset);
        let (result, _) = preflight_with(steps(0, false), None, true);
        assert!(matches!(result, Err(Error::Blocked)));
        let (result, reset) = preflight_with(steps(1, true), None, true);
        assert_eq!(
            result.unwrap(),
            (YubiKeyVersion(5, 7, 1), ManagementAlgorithm::Aes192)
        );
        assert!(reset);
    }

    #[test]
    fn preflight_gates_aes_management_key_on_firmware() {
        let full = |version: [u8; 3]| {
            let mut steps = vec![(VERSION.to_vec(), [&version[..], &OK].concat())];
            steps.extend(slot_reads(None));
            steps.push((PIN_STATUS.to_vec(), vec![0x63, 0xc3]));
            steps.push((verify_factory_pin(), OK.to_vec()));
            steps
        };
        // The default follows the firmware.
        for (version, expected) in [
            ([5, 3, 9], ManagementAlgorithm::TripleDes),
            ([5, 4, 0], ManagementAlgorithm::Aes192),
        ] {
            let (result, _) = preflight_with(full(version), None, false);
            assert_eq!(result.unwrap().1, expected);
        }
        let (result, _) = preflight_with(full([5, 4, 0]), Some(ManagementAlgorithm::Aes256), false);
        assert_eq!(result.unwrap().1, ManagementAlgorithm::Aes256);
        let (result, _) =
            preflight_with(full([5, 3, 9]), Some(ManagementAlgorithm::TripleDes), false);
        assert_eq!(result.unwrap().1, ManagementAlgorithm::TripleDes);
        // A requested AES key on older firmware stops after the version read:
        // no slot read and no PIN VERIFY (the script holds nothing more).
        let old = vec![(VERSION.to_vec(), vec![5, 3, 9, 0x90, 0])];
        let (result, reset) = preflight_with(old, Some(ManagementAlgorithm::Aes128), false);
        assert!(matches!(result, Err(Error::Unsupported(_))) && !reset);
    }

    #[test]
    fn aes_request_on_old_firmware_fails_before_card_changes() {
        let arena = Arena::new().unwrap();
        let mut card = SimCard::new();
        card.set_version(5, 3, 0);
        let mut source = SimSource::new(card);
        let mut options = params(false);
        options.admin_algorithm = Some(ManagementAlgorithm::Aes192);
        let failure = setup_card(&arena, &mut source, None, options, &NoPrompts).unwrap_err();
        assert!(matches!(failure.error, Error::Unsupported(_)));
        assert!(failure.recovery_key.is_none());
        // Only reads: no VERIFY, GENERATE, PUT DATA, CHANGE/RESET or SET MGMT.
        assert!(
            source
                .card
                .apdu_log()
                .iter()
                .all(|&(ins, _, _)| matches!(ins, 0xa4 | 0xcb | 0xfd))
        );
        assert_eq!(source.card.pin_retries(), 3);

        // The same card then sets up with the firmware default, 3DES.
        let report = setup_card(&arena, &mut source, None, params(false), &NoPrompts).unwrap();
        let key = report.admin_key.unwrap();
        assert_eq!(key.algorithm(), ManagementAlgorithm::TripleDes);
        source
            .with_session(|s| Ok(s.authenticate(&key).map(drop)?))
            .unwrap();
    }

    #[test]
    fn cached_touch_falls_back_to_default_policy() {
        let mut point = vec![4];
        point.extend([0x22; 64]);
        let generated = [&[0x7f, 0x49, 67, 0x86, 65][..], &point, &OK].concat();
        for (reply, cached) in [(vec![0x6a, 0x80], false), (generated.clone(), true)] {
            let mut steps = admin_auth().to_vec();
            steps.push((VERSION.to_vec(), vec![5, 7, 1, 0x90, 0]));
            steps.push((
                vec![0, 0x47, 0, 0x9d, 8, 0xac, 6, 0x80, 1, 0x11, 0xab, 1, 3, 0],
                reply,
            ));
            if !cached {
                steps.push((
                    vec![0, 0x47, 0, 0x9d, 5, 0xac, 3, 0x80, 1, 0x11, 0],
                    generated.clone(),
                ));
            }
            let mut script = Script::selected(steps);
            let arena = Arena::new().unwrap();
            let mut session = Session::select(&mut script, &arena).unwrap();
            let (pin, puk) = (
                factory_pin(&arena).unwrap(),
                yubikey::factory_puk(&arena).unwrap(),
            );
            let result = with_admin(&mut session, &scripted_admin(), |admin| {
                let mut steps = CardSteps {
                    admin,
                    guid: Guid([1; 16]),
                    version: YubiKeyVersion(5, 7, 1),
                    now: Duration::ZERO,
                    lifetime: Duration::ZERO,
                    common_name: None,
                    init: None,
                    pin: &pin,
                    puk: &puk,
                    prompts: &NoPrompts,
                    cached_touch: false,
                };
                let key = steps.generate_with_policy(Slot::KEY_MANAGEMENT, KeyAlgorithm::EcP256)?;
                Ok((key, steps.cached_touch))
            });
            session.finish();
            assert!(script.done());
            assert_eq!(
                result.unwrap(),
                (GeneratedPublicKey::EcPoint(point.clone()), cached)
            );
        }
    }
}
