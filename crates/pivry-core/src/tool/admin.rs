// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Management-key resolution and authentication.

use super::{spare_last_attempt, yubikey};
use crate::{
    Error, Step,
    card::{Candidate, CardSource, Selector, pin_reference},
    prompt::{PromptProvider, SecretKind},
};
use buffers::{Arena, ProtectedView, SecretBuffer};
use piv::{
    Admin, ManagementAlgorithm, ManagementKey, PinCode, Session, Transport, YubiKeyVersion,
    yubikey::{self, ManagementTouchPolicy},
};
use std::{fmt, fs::File, io, io::Read, path::PathBuf};

/// Where the current management key comes from.
#[derive(Debug)]
pub enum AdminKeySource {
    /// The factory key.
    Default,
    /// A file holding the key as binary or hex text, at most 1024 bytes.
    File(PathBuf),
    /// Raw key bytes.
    Key(SecretBuffer),
}

/// How to authenticate as card administrator.
#[derive(Debug)]
pub struct AdminAuth {
    /// With `None`, try the factory key first. If the card rejects it,
    /// fall back to the key saved in Printed Information. [`init`](super::init())
    /// skips this fallback.
    pub key: Option<AdminKeySource>,
    /// Algorithm of the current key; read from YubiKey metadata if `None`,
    /// else 3DES.
    pub algorithm: Option<ManagementAlgorithm>,
}

/// The first YubiKey firmware with AES management keys; pivy's `setup`
/// also switches its default to AES-192 here.
pub(super) const AES_MANAGEMENT_KEYS: YubiKeyVersion = YubiKeyVersion(5, 4, 0);

/// Refuse a management key algorithm the firmware cannot hold.
pub(super) fn require_admin_algorithm(
    version: YubiKeyVersion,
    algorithm: ManagementAlgorithm,
) -> Result<(), Error> {
    if algorithm != ManagementAlgorithm::TripleDes && version < AES_MANAGEMENT_KEYS {
        return Err(Error::Unsupported(
            "AES management keys require YubiKey 5.4",
        ));
    }
    Ok(())
}

const HEX_SEPARATORS: &[u8] = b": \t\n\r";
const FILE_MAX: usize = 1024;
const KEY_MAX: usize = 32;

impl AdminKeySource {
    /// `default`, `@path`, or hex digits (`:` and whitespace ignored), decoded
    /// into `arena`.
    pub fn parse(arena: &Arena, value: &str) -> Result<Self, Error> {
        if value == "default" {
            return Ok(Self::Default);
        }
        if let Some(path) = value.strip_prefix('@') {
            return Ok(Self::File(path.into()));
        }
        let mut key = SecretBuffer::new(arena, KEY_MAX)?;
        decode_hex_into(value.as_bytes(), &mut key)?;
        Ok(Self::Key(key))
    }

    fn resolve(
        &self,
        arena: &Arena,
        algorithm: ManagementAlgorithm,
    ) -> Result<ManagementKey, Error> {
        match self {
            Self::Default => Ok(yubikey::factory_management_key(arena, algorithm)?),
            Self::File(path) => {
                let file = read_file(arena, path)
                    .map_err(|e| io::Error::new(e.kind(), format!("admin key file: {e}")))?;
                let file = file.expose();
                if file.len() > FILE_MAX {
                    return Err(Error::InvalidInput("admin key file exceeds 1024 bytes"));
                }
                let mut key = SecretBuffer::new(arena, KEY_MAX)?;
                if file.len() > algorithm.key_len() && sniff_hex(file) {
                    decode_hex_into(file, &mut key)?;
                } else {
                    key.replace(file)
                        .map_err(|_| Error::InvalidInput("admin key file is too long"))?;
                }
                Ok(ManagementKey::from_buffer(algorithm, key)?)
            }
            Self::Key(key) => Ok(ManagementKey::from_protected(arena, algorithm, key)?),
        }
    }
}

/// New key material for `set-admin`; `random` is deliberately invalid for
/// authenticating with an existing key.
#[derive(Debug)]
pub enum NewAdminKeySource {
    Default,
    Random,
    Supplied(AdminKeySource),
}

impl NewAdminKeySource {
    /// Parse `default`, `random`, hex, or `@file` for a replacement key.
    pub fn parse(arena: &Arena, value: &str) -> Result<Self, Error> {
        Ok(match value {
            "default" => Self::Default,
            "random" => Self::Random,
            _ => Self::Supplied(AdminKeySource::parse(arena, value)?),
        })
    }

    fn resolve(
        &self,
        arena: &Arena,
        algorithm: ManagementAlgorithm,
    ) -> Result<ManagementKey, Error> {
        match self {
            Self::Default => Ok(yubikey::factory_management_key(arena, algorithm)?),
            Self::Random => {
                let mut key = SecretBuffer::new(arena, algorithm.key_len())?;
                getrandom::fill(&mut key.spare_mut()[..algorithm.key_len()])
                    .map_err(|e| io::Error::other(format!("random source: {e}")))?;
                key.commit(algorithm.key_len()).expect("key capacity");
                Ok(ManagementKey::from_buffer(algorithm, key)?)
            }
            Self::Supplied(source) => source.resolve(arena, algorithm),
        }
    }
}

/// Parameters for replacing the YubiKey management key.
#[derive(Debug)]
pub struct SetAdminParams {
    /// Card selection policy.
    pub card: Selector,
    /// Current management key and algorithm.
    pub auth: AdminAuth,
    /// Replacement key source.
    pub new_key: NewAdminKeySource,
    /// Replacement algorithm; omitted uses the current algorithm for supplied
    /// or random keys, and the firmware default for `Default`.
    pub new_algorithm: Option<ManagementAlgorithm>,
    /// Management key touch policy.
    pub touch: ManagementTouchPolicy,
    /// Store the replacement key in Printed Information.
    pub save: bool,
    /// PIN to read protected Printed Information, if required.
    pub pin: Option<PinCode>,
}

/// A failed `set-admin` or `setup`. A rotation may have reached the card
/// even when its response was lost.
#[derive(Debug)]
pub struct AdminKeyFailure {
    /// The operation failure.
    pub error: Error,
    /// Generated key that may be active after an uncertain or partial
    /// rotation; keep it until the card's key is verified.
    pub recovery_key: Option<ManagementKey>,
}

impl fmt::Display for AdminKeyFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.error, f)
    }
}
impl std::error::Error for AdminKeyFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}
impl From<Error> for AdminKeyFailure {
    fn from(error: Error) -> Self {
        Self {
            error,
            recovery_key: None,
        }
    }
}

/// Authenticate with the old key and replace it. A requested PINFO save
/// reads PINFO before rotating and verifies the PIN if the read requires it.
/// On post-rotation failure, return a generated key for recovery. Random keys
/// are returned on success as well when they are not saved on the card.
pub fn set_admin(
    arena: &Arena,
    params: SetAdminParams,
    prompts: &dyn PromptProvider,
) -> Result<Option<ManagementKey>, AdminKeyFailure> {
    let mut card = params.card.unique(arena)?;
    set_admin_on_card(&mut card, params, prompts)
}

fn set_admin_on_card(
    card: &mut impl CardSource,
    params: SetAdminParams,
    prompts: &dyn PromptProvider,
) -> Result<Option<ManagementKey>, AdminKeyFailure> {
    let SetAdminParams {
        card: _,
        auth,
        new_key: source,
        new_algorithm: requested,
        touch,
        save,
        pin,
    } = params;
    let random = matches!(source, NewAdminKeySource::Random);
    let mut key = None;
    let mut may_have_applied = false;
    let result = card.with_session(|session| {
        let version = yubikey(session)?.version();
        // A default key uses the firmware's factory algorithm. Other keys
        // retain the active algorithm unless -N overrides it.
        let new_algorithm = match &source {
            NewAdminKeySource::Default if version >= YubiKeyVersion(5, 7, 0) => {
                ManagementAlgorithm::Aes192
            }
            NewAdminKeySource::Default => ManagementAlgorithm::TripleDes,
            _ => requested.unwrap_or(algorithm(session, auth.algorithm)?),
        };
        if matches!(source, NewAdminKeySource::Default)
            && requested.is_some_and(|a| a != new_algorithm)
        {
            return Err(Error::InvalidInput(
                "default key algorithm does not match firmware",
            ));
        }
        require_admin_algorithm(version, new_algorithm)?;
        key = Some(source.resolve(session.arena(), new_algorithm)?);
        let pinfo = if save {
            let read = session.printed_information().map_err(Error::from);
            Some(match read {
                Ok(pinfo) => pinfo,
                Err(Error::NotFound) => Default::default(),
                Err(Error::AuthRequired) => {
                    verify_for_pinfo(session, pin.as_ref(), prompts)?;
                    match session.printed_information().map_err(Error::from) {
                        Ok(pinfo) => pinfo,
                        Err(Error::NotFound) => Default::default(),
                        Err(error) => return Err(error.context(Step::PrintedInformation)),
                    }
                }
                Err(error) => return Err(error.context(Step::PrintedInformation)),
            })
        } else {
            None
        };
        with_admin_pin(session, &auth, pin.as_ref(), Some(prompts), |admin| {
            let mut pinfo = pinfo;
            let candidate = key
                .as_ref()
                .expect("candidate created before authentication");
            match admin
                .yubikey()
                .and_then(|mut yk| yk.set_management_key(candidate, touch))
            {
                Ok(()) => may_have_applied = true,
                Err(error) => {
                    may_have_applied = super::setup::rotation_may_have_applied(&error);
                    return Err(Error::from(error).context(Step::RotateAdminKey));
                }
            }
            if let Some(pinfo) = pinfo.as_mut() {
                let saved = SecretBuffer::copy_from(
                    admin.arena(),
                    candidate.protected().protected_bytes(),
                )?;
                pinfo.set_admin_key(Some(saved));
                admin
                    .write_printed_information(pinfo)
                    .map_err(|e| Error::from(e).context(Step::SaveAdminKey))?;
            }
            Ok(())
        })
    });
    match result {
        Ok(()) => Ok(if random && !save { key } else { None }),
        Err(error) => Err(AdminKeyFailure {
            error,
            recovery_key: (random && may_have_applied).then_some(key).flatten(),
        }),
    }
}

fn verify_for_pinfo<T: Transport>(
    session: &mut Session<T>,
    pin: Option<&PinCode>,
    prompts: &dyn PromptProvider,
) -> Result<(), Error>
where
    T::Error: Into<Error>,
{
    let reference = pin_reference(session)?;
    spare_last_attempt(session.pin_status(reference).map_err(Error::from)?, false)?;
    let prompted = if pin.is_none() {
        Some(super::ask(session.arena(), prompts, SecretKind::Pin)?)
    } else {
        None
    };
    let pin = pin.or(prompted.as_ref()).expect("supplied or prompted PIN");
    session
        .verify_pin(reference, pin)
        .map_err(|e| Error::from(e).context(Step::VerifyPin))
}

/// Erase a YubiKey PIV applet. Firmware permits this only when both PIN and
/// PUK are blocked. The caller is responsible for obtaining explicit consent.
pub fn factory_reset(arena: &Arena, selector: &Selector) -> Result<(), Error> {
    let mut card = selector.unique(arena)?;
    factory_reset_on_card(&mut card)
}

/// Reset the already selected card, preserving the target across user consent.
pub fn factory_reset_selected(card: &mut Candidate) -> Result<(), Error> {
    factory_reset_on_card(card)
}

fn factory_reset_on_card(card: &mut impl CardSource) -> Result<(), Error> {
    card.with_session(|session| Ok(yubikey(session)?.reset_application()?))
}

/// Reads up to one byte past [`FILE_MAX`] straight into guarded storage.
fn read_file(arena: &Arena, path: &std::path::Path) -> io::Result<SecretBuffer> {
    let mut file = File::open(path)?;
    let mut source = SecretBuffer::new(arena, FILE_MAX + 1)?;
    while source.len() <= FILE_MAX {
        let count = file.read(source.spare_mut())?;
        if count == 0 {
            break;
        }
        source.commit(count).expect("read fits in spare");
    }
    Ok(source)
}

fn sniff_hex(bytes: &[u8]) -> bool {
    let prefix = &bytes[..bytes.len().min(16)];
    prefix.len() >= 8
        && prefix
            .iter()
            .all(|byte| byte.is_ascii_hexdigit() || HEX_SEPARATORS.contains(byte))
}

fn decode_hex_into(bytes: &[u8], key: &mut SecretBuffer) -> Result<(), Error> {
    let mut high = None;
    for &byte in bytes.iter().filter(|byte| !HEX_SEPARATORS.contains(byte)) {
        let digit = (byte as char)
            .to_digit(16)
            .ok_or(Error::InvalidInput("invalid admin key hex"))? as u8;
        let Some(first) = high.take() else {
            high = Some(digit);
            continue;
        };
        let Some(slot) = key.spare_mut().first_mut() else {
            return Err(Error::InvalidInput("admin key hex is too long"));
        };
        *slot = first << 4 | digit;
        key.commit(1).expect("one spare byte");
    }
    if high.is_some() {
        return Err(Error::InvalidInput("odd number of admin key hex digits"));
    }
    Ok(())
}

/// The current key's algorithm: requested, else from YubiKey metadata, else
/// 3DES (pivy's default) when the card lacks the extension or metadata.
/// Other failures propagate rather than guessing an algorithm.
fn algorithm<T: Transport>(
    session: &mut Session<T>,
    requested: Option<ManagementAlgorithm>,
) -> Result<ManagementAlgorithm, Error>
where
    T::Error: Into<Error>,
{
    if let Some(algorithm) = requested {
        return Ok(algorithm);
    }
    let meta = session
        .yubikey()
        .and_then(|mut yk| yk.metadata(piv::yubikey::MetadataTarget::ManagementKey))
        .and_then(|meta| {
            meta.algorithm
                .ok_or(piv::Error::InvalidData("management key metadata algorithm"))
        })
        .map_err(Error::from);
    match meta {
        Ok(piv::yubikey::MetadataAlgorithm::Management(algorithm)) => Ok(algorithm),
        Ok(_) => Err(Error::Unsupported("management key algorithm")),
        // Not a YubiKey, firmware before 5.3, or no admin key metadata.
        Err(Error::Unsupported(_) | Error::NotFound) => Ok(ManagementAlgorithm::TripleDes),
        Err(error) => Err(error),
    }
}

/// Authenticate with `auth`, then run `f` as administrator. Without a given
/// key, a rejected factory key is retried with the key saved in Printed
/// Information.
pub(crate) fn with_admin<T: Transport, R>(
    session: &mut Session<T>,
    auth: &AdminAuth,
    f: impl FnOnce(&mut Admin<'_, T>) -> Result<R, Error>,
) -> Result<R, Error>
where
    T::Error: Into<Error>,
{
    with_admin_pin(session, auth, None, None, f)
}

/// [`with_admin`]; if Printed Information needs the PIN, `pin` or else a
/// prompt verifies it. `pin` is unused without `prompts`.
pub(super) fn with_admin_pin<T: Transport, R>(
    session: &mut Session<T>,
    auth: &AdminAuth,
    pin: Option<&PinCode>,
    prompts: Option<&dyn PromptProvider>,
    f: impl FnOnce(&mut Admin<'_, T>) -> Result<R, Error>,
) -> Result<R, Error>
where
    T::Error: Into<Error>,
{
    let algorithm = algorithm(session, auth.algorithm)?;
    let arena = session.arena().clone();
    let source = auth.key.as_ref().unwrap_or(&AdminKeySource::Default);
    let rejected = match session.authenticate(&source.resolve(&arena, algorithm)?) {
        Ok(mut admin) => return f(&mut admin),
        Err(e) => Error::admin_auth(e).context(Step::AuthenticateAdmin),
    };
    if auth.key.is_some() {
        return Err(rejected);
    }
    let pinfo = match (session.printed_information().map_err(Error::from), prompts) {
        (Ok(pinfo), _) => pinfo,
        (Err(Error::AuthRequired), Some(prompts)) => {
            verify_for_pinfo(session, pin, prompts)?;
            session.printed_information().map_err(Error::from)?
        }
        (Err(_), _) => return Err(rejected),
    };
    let saved = match pinfo.admin_key() {
        Some(saved) => ManagementKey::from_protected(&arena, algorithm, &saved)?,
        None => return Err(rejected),
    };
    tracing::debug!("default management key rejected; trying the saved key");
    let mut admin = session
        .authenticate(&saved)
        .map_err(|e| Error::admin_auth(e).context(Step::AuthenticateAdmin))?;
    f(&mut admin)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        card::sim::SimSource,
        prompt::{NoPrompts, SecretKind},
        tool::tests::Typist,
    };
    use buffers::ProtectedView;
    use piv::PinCodeRef;
    use piv::test_support::{
        ADMIN_CHALLENGE, OK, Script, SimCard, SimKey, admin_auth, admin_key, get_data, object,
    };
    use std::io::Write;

    const KEY: [u8; 24] = [
        1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8,
    ];

    fn parse(value: &str) -> Result<AdminKeySource, Error> {
        AdminKeySource::parse(&Arena::new().unwrap(), value)
    }

    fn resolve(source: &AdminKeySource) -> Result<ManagementKey, Error> {
        source.resolve(&Arena::new().unwrap(), ManagementAlgorithm::TripleDes)
    }

    fn params(
        new_key: NewAdminKeySource,
        new_algorithm: Option<ManagementAlgorithm>,
        touch: ManagementTouchPolicy,
        save: bool,
    ) -> SetAdminParams {
        SetAdminParams {
            card: Selector::default(),
            auth: AdminAuth {
                key: None,
                algorithm: None,
            },
            new_key,
            new_algorithm,
            touch,
            save,
            pin: None,
        }
    }

    #[test]
    fn key_file_accepts_binary_and_delimited_hex() {
        let check = |source: &AdminKeySource| {
            assert_eq!(resolve(source).unwrap().protected().protected_bytes(), KEY);
        };
        check(&AdminKeySource::Default);
        check(&parse("default").unwrap());
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(&KEY).unwrap();
        check(&parse(&format!("@{}", file.path().display())).unwrap());
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(
            b"01:02:03:04:05:06:07:08\n01:02:03:04:05:06:07:08\n01:02:03:04:05:06:07:08\n",
        )
        .unwrap();
        check(&AdminKeySource::File(file.path().into()));
        check(&parse("010203040506070801020304050607080102030405060708").unwrap());
    }

    #[test]
    fn rejects_malformed_and_wrong_length_keys() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(b"01020304050607080102030405060708010203040506070G")
            .unwrap();
        let error = resolve(&AdminKeySource::File(file.path().into())).unwrap_err();
        assert!(
            error.to_string().contains("invalid admin key hex"),
            "{error}"
        );
        let error = resolve(&parse("aa:bb:cc").unwrap()).unwrap_err();
        assert!(error.to_string().contains("length"), "{error}");
        assert!(parse("abc").is_err());
        assert!(parse(&"00".repeat(33)).is_err());
        let missing = resolve(&AdminKeySource::File("/nonexistent/key".into())).unwrap_err();
        assert!(
            missing.to_string().starts_with("admin key file:"),
            "{missing}"
        );
    }

    const REJECTED: [u8; 2] = [0x69, 0x82];

    #[test]
    fn only_an_implicit_key_falls_back_to_saved_key() {
        let arena = Arena::new().unwrap();
        let mut pinfo = piv::PrintedInformation::default();
        pinfo.set_admin_key(Some(SecretBuffer::copy_from(&arena, &admin_key()).unwrap()));
        let pinfo = pinfo.encode(&arena).unwrap();
        let mut steps = vec![
            (ADMIN_CHALLENGE.to_vec(), REJECTED.to_vec()),
            (get_data(&[0x5f, 0xc1, 0x09]), object(pinfo.expose())),
        ];
        steps.extend(admin_auth());
        let mut script = Script::selected(steps);
        let mut session = Session::select(&mut script, &arena).unwrap();
        let auth = AdminAuth {
            key: None,
            algorithm: Some(ManagementAlgorithm::Aes192),
        };
        assert_eq!(with_admin(&mut session, &auth, |_| Ok(7)).unwrap(), 7);
        session.finish();
        assert!(script.done() && script.reset());

        for key in [
            AdminKeySource::Default,
            AdminKeySource::Key(SecretBuffer::copy_from(&arena, &KEY).unwrap()),
        ] {
            let mut script = Script::selected([(ADMIN_CHALLENGE.to_vec(), REJECTED.to_vec())]);
            let mut session = Session::select(&mut script, &arena).unwrap();
            let explicit = AdminAuth {
                key: Some(key),
                algorithm: Some(ManagementAlgorithm::Aes192),
            };
            let error = with_admin(&mut session, &explicit, |_| Ok(())).unwrap_err();
            assert!(
                matches!(&error, Error::Step(Step::AuthenticateAdmin, e) if matches!(**e, Error::WrongManagementKey)),
                "{error}"
            );
            session.finish();
            assert!(script.done() && !script.reset());
        }
    }

    #[test]
    fn pinfo_verify_uses_discovery_preferred_global_pin() {
        let arena = Arena::new().unwrap();
        let pin = piv::yubikey::factory_pin(&arena).unwrap();
        // Discovery: application and global PIN, global preferred.
        let discovery = [0x7e, 5, 0x5f, 0x2f, 2, 0x60, 0x20];
        let mut script = Script::selected([
            (
                vec![0, 0xcb, 0x3f, 0xff, 3, 0x5c, 1, 0x7e, 0],
                object(&discovery),
            ),
            (vec![0, 0x20, 0, 0], vec![0x63, 0xc3]),
            (
                [&[0, 0x20, 0, 0, 8][..], b"123456", &[0xff, 0xff]].concat(),
                OK.to_vec(),
            ),
        ]);
        let mut session = Session::select(&mut script, &arena).unwrap();
        verify_for_pinfo(&mut session, Some(&pin), &NoPrompts).unwrap();
        session.finish();
        assert!(script.done());
    }

    #[test]
    fn algorithm_falls_back_to_3des_only_without_metadata() {
        const VERSION: [u8; 5] = [0, 0xfd, 0, 0, 0];
        const METADATA: [u8; 5] = [0, 0xf7, 0, 0x9b, 0];
        let run = |steps: Vec<(Vec<u8>, Option<Vec<u8>>)>| {
            let arena = Arena::new().unwrap();
            let mut script = Script::selected([]);
            for (command, response) in steps {
                script.push(command, response);
            }
            let mut session = Session::select(&mut script, &arena).unwrap();
            let result = algorithm(&mut session, None);
            session.finish();
            assert!(script.done());
            result
        };
        let yk = |version: [u8; 3]| (VERSION.to_vec(), Some([&version[..], &OK].concat()));
        // AES metadata is honored.
        let aes = vec![
            yk([5, 7, 1]),
            (METADATA.to_vec(), Some(vec![1, 1, 0x0a, 0x90, 0])),
        ];
        assert_eq!(run(aes).unwrap(), ManagementAlgorithm::Aes192);
        // Not a YubiKey, pre-5.3 firmware, or no admin key metadata: 3DES.
        for steps in [
            vec![(VERSION.to_vec(), Some(vec![0x6d, 0]))],
            vec![(VERSION.to_vec(), Some(vec![0x6e, 0]))],
            vec![yk([4, 3, 7])],
            vec![yk([5, 7, 1]), (METADATA.to_vec(), Some(vec![0x6a, 0x88]))],
        ] {
            assert_eq!(run(steps).unwrap(), ManagementAlgorithm::TripleDes);
        }
        // A transient failure propagates instead of guessing 3DES.
        let failed = vec![yk([5, 7, 1]), (METADATA.to_vec(), None)];
        assert!(matches!(run(failed), Err(Error::Io(_))));
        let failed = vec![yk([5, 7, 1]), (METADATA.to_vec(), Some(vec![0x6f, 0]))];
        assert!(matches!(run(failed), Err(Error::Card(_))));
        // Metadata without an algorithm is malformed, not a reason to guess.
        let incomplete = vec![
            yk([5, 7, 1]),
            (METADATA.to_vec(), Some(vec![0x05, 1, 0, 0x90, 0])),
        ];
        assert!(matches!(run(incomplete), Err(Error::Card(_))));
    }

    #[test]
    fn set_admin_random_rotates_key_and_returns_it_when_not_saved() {
        let mut source = SimSource::new(SimCard::new());
        let key = set_admin_on_card(
            &mut source,
            params(
                NewAdminKeySource::Random,
                Some(ManagementAlgorithm::Aes192),
                ManagementTouchPolicy::Always,
                false,
            ),
            &NoPrompts,
        )
        .unwrap()
        .expect("unsaved random key is returned");
        assert_eq!(key.algorithm(), ManagementAlgorithm::Aes192);
        assert!(
            source
                .card
                .apdu_log()
                .iter()
                .any(|&(ins, p1, p2)| ins == 0xff && p1 == 0xff && p2 == 0xfe)
        );
        let auth = AdminAuth {
            key: Some(AdminKeySource::Key(
                SecretBuffer::copy_from(&source.arena, key.protected().protected_bytes()).unwrap(),
            )),
            algorithm: Some(ManagementAlgorithm::Aes192),
        };
        source
            .with_session(|s| with_admin(s, &auth, |_| Ok(())))
            .unwrap();
    }

    #[test]
    fn set_admin_gates_aes_on_the_shared_firmware_threshold() {
        let rotate = |version: YubiKeyVersion| {
            let mut card = SimCard::new();
            card.set_version(version.0, version.1, version.2);
            let mut source = SimSource::new(card);
            let result = set_admin_on_card(
                &mut source,
                params(
                    NewAdminKeySource::Random,
                    Some(ManagementAlgorithm::Aes128),
                    ManagementTouchPolicy::Never,
                    false,
                ),
                &NoPrompts,
            );
            let sent = source
                .card
                .apdu_log()
                .iter()
                .any(|&(ins, _, _)| ins == 0xff);
            (result, sent)
        };
        let (result, sent) = rotate(YubiKeyVersion(5, 3, 9));
        assert!(matches!(
            result,
            Err(AdminKeyFailure {
                error: Error::Unsupported(_),
                ..
            })
        ));
        assert!(!sent);
        let (result, sent) = rotate(AES_MANAGEMENT_KEYS);
        assert!(result.is_ok() && sent);
    }

    #[test]
    fn failed_post_rotation_save_returns_working_recovery_key() {
        let mut source = SimSource::new(SimCard::new());
        source.card.fail_next_pinfo_write();
        let failure = set_admin_on_card(
            &mut source,
            params(
                NewAdminKeySource::Random,
                Some(ManagementAlgorithm::Aes192),
                ManagementTouchPolicy::Never,
                true,
            ),
            &NoPrompts,
        )
        .unwrap_err();
        assert!(matches!(failure.error, Error::Step(Step::SaveAdminKey, _)));
        let key = failure.recovery_key.expect("rotation may have applied");
        let auth = AdminAuth {
            key: Some(AdminKeySource::Key(
                SecretBuffer::copy_from(&source.arena, key.protected().protected_bytes()).unwrap(),
            )),
            algorithm: Some(ManagementAlgorithm::Aes192),
        };
        source
            .with_session(|s| with_admin(s, &auth, |_| Ok(())))
            .unwrap();
    }

    #[test]
    fn failed_save_does_not_echo_a_supplied_key() {
        let mut source = SimSource::new(SimCard::new());
        source.card.fail_next_pinfo_write();
        let supplied = SecretBuffer::copy_from(&source.arena, &[0x44; 24]).unwrap();
        let failure = set_admin_on_card(
            &mut source,
            params(
                NewAdminKeySource::Supplied(AdminKeySource::Key(supplied)),
                Some(ManagementAlgorithm::Aes192),
                ManagementTouchPolicy::Never,
                true,
            ),
            &NoPrompts,
        )
        .unwrap_err();
        assert!(matches!(failure.error, Error::Step(Step::SaveAdminKey, _)));
        assert!(failure.recovery_key.is_none());
    }

    #[test]
    fn saved_random_key_is_used_by_implicit_admin_auth() {
        let mut source = SimSource::new(SimCard::new());
        let result = set_admin_on_card(
            &mut source,
            params(
                NewAdminKeySource::Random,
                Some(ManagementAlgorithm::Aes192),
                ManagementTouchPolicy::Never,
                true,
            ),
            &NoPrompts,
        )
        .unwrap();
        assert!(result.is_none());
        source
            .with_session(|s| {
                with_admin(
                    s,
                    &AdminAuth {
                        key: None,
                        algorithm: None,
                    },
                    |_| Ok(()),
                )
            })
            .unwrap();
    }

    #[test]
    fn protected_pinfo_prompts_once_before_rotation() {
        let mut source = SimSource::new(SimCard::new());
        source.card.protect_pinfo();
        let prompts = Typist::new(&[b"123456"]);
        set_admin_on_card(
            &mut source,
            params(
                NewAdminKeySource::Random,
                Some(ManagementAlgorithm::Aes192),
                ManagementTouchPolicy::Never,
                true,
            ),
            &prompts,
        )
        .unwrap();
        assert_eq!(prompts.asked(), [SecretKind::Pin]);
        assert!(
            source
                .card
                .apdu_log()
                .iter()
                .any(|&(ins, _, p2)| ins == 0x20 && p2 == 0x80)
        );
    }

    #[test]
    fn protected_saved_key_fallback_prompts_without_saving() {
        let mut source = SimSource::new(SimCard::new());
        set_admin_on_card(
            &mut source,
            params(
                NewAdminKeySource::Random,
                Some(ManagementAlgorithm::Aes192),
                ManagementTouchPolicy::Never,
                true,
            ),
            &NoPrompts,
        )
        .unwrap();
        source.card.protect_pinfo();
        let prompts = Typist::new(&[b"123456"]);
        set_admin_on_card(
            &mut source,
            params(
                NewAdminKeySource::Default,
                None,
                ManagementTouchPolicy::Never,
                false,
            ),
            &prompts,
        )
        .unwrap();
        assert_eq!(prompts.asked(), [SecretKind::Pin]);
    }

    #[test]
    fn factory_reset_requires_both_blocked_and_erases_keys() {
        let mut source = SimSource::new(SimCard::new());
        source
            .card
            .insert(piv::Slot::AUTHENTICATION, SimKey::p256(1));
        assert!(factory_reset_on_card(&mut source).is_err());
        assert_eq!(source.card.pin_retries(), 3);
        let factory_pin = piv::yubikey::factory_pin(&source.arena).unwrap();
        let wrong_pin =
            piv::PinCode::from_buffer(SecretBuffer::copy_from(&source.arena, b"000000").unwrap())
                .unwrap();
        let wrong_puk =
            piv::Puk::from_buffer(SecretBuffer::copy_from(&source.arena, b"00000000").unwrap())
                .unwrap();
        for _ in 0..3 {
            let _ = source.with_session(|s| {
                Ok(s.change_pin(PinCodeRef::Application, &wrong_pin, &wrong_pin)?)
            });
            let _ = source.with_session(|s| Ok(s.change_puk(&wrong_puk, &wrong_puk)?));
        }
        assert_eq!(
            (source.card.pin_retries(), source.card.puk_retries()),
            (0, 0)
        );
        factory_reset_on_card(&mut source).unwrap();
        assert_eq!(
            (source.card.pin_retries(), source.card.puk_retries()),
            (3, 3)
        );
        assert!(source.resets > 0);
        assert!(
            source
                .with_session(|s| Ok(s.certificate(piv::Slot::AUTHENTICATION)?))
                .is_err()
        );
        source
            .with_session(|s| Ok(s.verify_pin(PinCodeRef::Application, &factory_pin)?))
            .unwrap();
        source
            .with_session(|s| {
                with_admin(
                    s,
                    &AdminAuth {
                        key: None,
                        algorithm: None,
                    },
                    |_| Ok(()),
                )
            })
            .unwrap();
    }
}
