// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Key and certificate lifecycle operations on a selected PIV card.

use super::{
    admin::{AdminAuth, with_admin_pin},
    common_name,
    crypto::with_pin,
    init::{random, unix_now},
    slot_identity,
};
use crate::{
    Error, Hex,
    card::{CardSource, Selector},
    prompt::PromptProvider,
    ssh,
    x509::{self, CardSigner},
};
use buffers::{Arena, ProtectedSlice, SecretBuffer};
use piv::{
    Admin, CertificateCompression, GeneratedPublicKey, Guid, ImportedPrivateKey, KeyAlgorithm,
    KeyHistory, PinCode, RsaDigest, RsaSize, SignAlgorithm, Slot, Transport, YubiKeyVersion,
    yubikey::{PinPolicy, TouchPolicy},
};
use x509_cert::der::pem::{self, LineEnding};
use x509_cert::{
    Certificate,
    der::{Decode, DecodePem, Encode},
};
use zeroize::Zeroizing;

/// Raise the key history's on-card count if the retired slot's index
/// (1 to 20) exceeds the current upper bound.
///
/// pivy's `list` reads retired slots 82 up to index `on_card`
/// (`piv_read_all_certs` in `piv.c`), treating it as an upper bound.
/// pivy-tool's `selfsign_slot` (generate, import) and `cmd_update_keyhist`
/// record the highest slot. Its `cmd_write_cert` increments `on_card` by
/// one when below the index, which can leave the new slot unlisted.
/// Using the index here keeps sparse slots visible to both tools.
fn after_write(on_card: u8, slot: Slot) -> Option<u8> {
    slot.retired_index().filter(|&index| on_card < index)
}

/// The on-card count after `slot`'s certificate is deleted, if it changes:
/// lowered below the slot only when it was the highest one listed. pivy's
/// `cmd_delete_cert` subtracts one whenever `on_card` is at least the index
/// minus one, so deleting a lower slot could hide the highest.
fn after_delete(on_card: u8, slot: Slot) -> Option<u8> {
    let index = slot.retired_index()?;
    (on_card == index).then(|| index - 1)
}

/// Write `history` with the new on-card count, if any, after a certificate
/// change. Best effort, as in pivy: the change has already succeeded.
fn record_history<T: Transport>(
    admin: &mut Admin<'_, T>,
    on_card: Option<u8>,
    mut history: KeyHistory,
) where
    T::Error: Into<Error>,
{
    let Some(on_card) = on_card else { return };
    history.on_card = on_card;
    if let Err(error) = admin.write_key_history(&history).map_err(Error::from) {
        tracing::warn!(%error, "certificate changed but key history update failed");
    }
}

fn history<T: Transport>(session: &mut piv::Session<T>) -> Result<KeyHistory, Error>
where
    T::Error: Into<Error>,
{
    match session.key_history().map_err(Error::from) {
        Ok(value) => Ok(value),
        Err(Error::NotFound) => Ok(KeyHistory {
            on_card: 0,
            off_card: 0,
            off_card_url: None,
        }),
        Err(error) => Err(error),
    }
}

/// Card policy and certificate parameters for a new key, generated or
/// imported.
pub struct KeyParams<'a> {
    pub selector: &'a Selector,
    pub auth: &'a AdminAuth,
    pub slot: Slot,
    pub pin: Option<&'a PinCode>,
    pub force: bool,
    pub pin_policy: PinPolicy,
    pub touch_policy: TouchPolicy,
    pub common_name: Option<&'a str>,
    pub lifetime: std::time::Duration,
}

#[expect(
    clippy::large_enum_variant,
    reason = "short-lived, built once per import; RSA holds five arena handles, not the secrets"
)]
enum ImportMaterial {
    P256(SecretBuffer),
    P384(SecretBuffer),
    Ed25519(SecretBuffer),
    Rsa {
        size: RsaSize,
        p: SecretBuffer,
        q: SecretBuffer,
        dp: SecretBuffer,
        dq: SecretBuffer,
        qinv: SecretBuffer,
    },
}

fn positive(value: &ssh_key::Mpint) -> Result<&[u8], Error> {
    value
        .as_positive_bytes()
        .ok_or(Error::InvalidInput("invalid RSA key"))
}

fn guarded_bigint(arena: &Arena, value: &rsa::BigUint) -> Result<SecretBuffer, Error> {
    let bytes = Zeroizing::new(value.to_bytes_be());
    Ok(SecretBuffer::copy_from(arena, &bytes)?)
}

impl ImportMaterial {
    fn borrowed(&self) -> ImportedPrivateKey<'_> {
        match self {
            Self::P256(key) => ImportedPrivateKey::EcP256(ProtectedSlice::full(key)),
            Self::P384(key) => ImportedPrivateKey::EcP384(ProtectedSlice::full(key)),
            Self::Ed25519(key) => ImportedPrivateKey::Ed25519(ProtectedSlice::full(key)),
            Self::Rsa {
                size,
                p,
                q,
                dp,
                dq,
                qinv,
            } => ImportedPrivateKey::Rsa {
                size: *size,
                p: ProtectedSlice::full(p),
                q: ProtectedSlice::full(q),
                dp: ProtectedSlice::full(dp),
                dq: ProtectedSlice::full(dq),
                qinv: ProtectedSlice::full(qinv),
            },
        }
    }
}

fn parse_private(
    arena: &Arena,
    input: &SecretBuffer,
    passphrase: Option<&SecretBuffer>,
) -> Result<(ImportMaterial, GeneratedPublicKey, KeyAlgorithm), Error> {
    if input.is_empty() || input.len() > 16_384 {
        return Err(Error::InvalidInput(
            "SSH private key must contain 1 to 16384 bytes",
        ));
    }
    let key = ssh_key::PrivateKey::from_openssh(input.expose())
        .map_err(|_| Error::InvalidInput("invalid OpenSSH private key"))?;
    let key = if key.is_encrypted() {
        let passphrase =
            passphrase.ok_or(Error::InvalidInput("SSH private key passphrase required"))?;
        key.decrypt(passphrase.expose())
            .map_err(|_| Error::InvalidInput("incorrect SSH private key passphrase"))?
    } else {
        key
    };
    match key.key_data() {
        ssh_key::private::KeypairData::Ecdsa(ssh_key::private::EcdsaKeypair::NistP256 {
            public,
            private,
        }) => {
            let material =
                ImportMaterial::P256(SecretBuffer::copy_from(arena, private.as_slice())?);
            Ok((
                material,
                GeneratedPublicKey::EcPoint(public.as_bytes().to_vec()),
                KeyAlgorithm::EcP256,
            ))
        }
        ssh_key::private::KeypairData::Ecdsa(ssh_key::private::EcdsaKeypair::NistP384 {
            public,
            private,
        }) => {
            let material =
                ImportMaterial::P384(SecretBuffer::copy_from(arena, private.as_slice())?);
            Ok((
                material,
                GeneratedPublicKey::EcPoint(public.as_bytes().to_vec()),
                KeyAlgorithm::EcP384,
            ))
        }
        ssh_key::private::KeypairData::Ed25519(pair) => {
            let material =
                ImportMaterial::Ed25519(SecretBuffer::copy_from(arena, pair.private.as_ref())?);
            Ok((
                material,
                GeneratedPublicKey::Ed25519(pair.public.0),
                KeyAlgorithm::Ed25519,
            ))
        }
        ssh_key::private::KeypairData::Rsa(pair) => {
            use rsa::traits::PrivateKeyParts;
            let n = pair
                .public
                .n
                .as_positive_bytes()
                .ok_or(Error::InvalidInput("invalid RSA key"))?;
            let e = pair
                .public
                .e
                .as_positive_bytes()
                .ok_or(Error::InvalidInput("invalid RSA key"))?;
            let size = RsaSize::from_modulus_bytes(n.len())
                .filter(|size| *size != RsaSize::Bits1024)
                .ok_or(Error::Unsupported("import certificate key algorithm"))?;
            let mut rsa = rsa::RsaPrivateKey::from_components(
                rsa::BigUint::from_bytes_be(n),
                rsa::BigUint::from_bytes_be(e),
                rsa::BigUint::from_bytes_be(positive(&pair.private.d)?),
                vec![
                    rsa::BigUint::from_bytes_be(positive(&pair.private.p)?),
                    rsa::BigUint::from_bytes_be(positive(&pair.private.q)?),
                ],
            )
            .map_err(|_| Error::InvalidInput("invalid RSA key components"))?;
            rsa.precompute()
                .map_err(|_| Error::InvalidInput("invalid RSA CRT components"))?;
            let parts = rsa.primes();
            let p = guarded_bigint(arena, &parts[0])?;
            let q = guarded_bigint(arena, &parts[1])?;
            let dp = guarded_bigint(
                arena,
                rsa.dp()
                    .ok_or(Error::InvalidInput("missing RSA CRT component"))?,
            )?;
            let dq = guarded_bigint(
                arena,
                rsa.dq()
                    .ok_or(Error::InvalidInput("missing RSA CRT component"))?,
            )?;
            let qinv_value = Zeroizing::new(
                rsa.crt_coefficient()
                    .ok_or(Error::InvalidInput("missing RSA CRT coefficient"))?,
            );
            let qinv = guarded_bigint(arena, &qinv_value)?;
            let material = ImportMaterial::Rsa {
                size,
                p,
                q,
                dp,
                dq,
                qinv,
            };
            Ok((
                material,
                GeneratedPublicKey::Rsa {
                    modulus: n.to_vec(),
                    exponent: e.to_vec(),
                },
                size.algorithm(),
            ))
        }
        _ => Err(Error::Unsupported("import certificate key algorithm")),
    }
}

/// Whether an OpenSSH private key needs a passphrase before import.
pub fn import_needs_passphrase(input: &SecretBuffer) -> Result<bool, Error> {
    let key = ssh_key::PrivateKey::from_openssh(input.expose())
        .map_err(|_| Error::InvalidInput("invalid OpenSSH private key"))?;
    Ok(key.is_encrypted())
}

/// Import a private key and create its self-signed certificate. Input and
/// passphrase owners remain guarded. The decoded SSH and RSA private-key
/// types zeroize on drop; short-lived RSA serialization buffers also wipe.
pub fn import(
    arena: &Arena,
    params: KeyParams<'_>,
    input: &SecretBuffer,
    passphrase: Option<&SecretBuffer>,
    prompts: &dyn PromptProvider,
) -> Result<(), Error> {
    let key = parse_private(arena, input, passphrase)?;
    check_pair(params.slot, key.2)?;
    let mut card = params.selector.unique(arena)?;
    import_on(arena, &mut card, &params, key, prompts)
}

fn import_on<S: CardSource>(
    arena: &Arena,
    card: &mut S,
    params: &KeyParams<'_>,
    (material, public, algorithm): (ImportMaterial, GeneratedPublicKey, KeyAlgorithm),
    prompts: &dyn PromptProvider,
) -> Result<(), Error> {
    let place = |admin: &mut Admin<'_, S::Transport<'_>>| {
        admin.yubikey()?.import_key_with_policy(
            params.slot,
            material.borrowed(),
            params.pin_policy,
            params.touch_policy,
        )?;
        Ok(public)
    };
    install(
        arena,
        card,
        params,
        algorithm,
        prompts,
        place,
        |_, _| Ok(()),
    )
}

/// Put a key in `params.slot` with `place`, which returns its public key;
/// then, in the same transaction, write its self-signed certificate,
/// update key history and run `then` with the card's GUID. Callers check
/// [`check_pair`] first, before finding a card.
fn install<S: CardSource, R>(
    arena: &Arena,
    card: &mut S,
    params: &KeyParams<'_>,
    algorithm: KeyAlgorithm,
    prompts: &dyn PromptProvider,
    place: impl FnOnce(&mut Admin<'_, S::Transport<'_>>) -> Result<GeneratedPublicKey, Error>,
    then: impl FnOnce(&mut Admin<'_, S::Transport<'_>>, Guid) -> Result<R, Error>,
) -> Result<R, Error> {
    let guid = card.guid().unwrap_or_default();
    let name = common_name(params.common_name, params.slot, guid);
    let now = unix_now()?;
    let serial = random()?;
    card.with_session(|session| {
        let old_history = history(session)?;
        with_admin_pin(session, params.auth, params.pin, Some(prompts), |admin| {
            let key = place(admin)?;
            let signer = CardSigner::new(&key, |digest: &[u8]| {
                with_pin(arena, admin, params.pin, params.force, prompts, |session| {
                    sign_digest(session, params.slot, algorithm, digest)
                })
            })?;
            let der = x509::self_signed(params.slot, &signer, &name, serial, now, params.lifetime)?;
            drop(signer);
            admin.write_certificate(params.slot, &der, CertificateCompression::None)?;
            let on_card = after_write(old_history.on_card, params.slot);
            record_history(admin, on_card, old_history);
            then(admin, guid)
        })
    })
}

/// Reject a slot and algorithm that cannot hold a self-signed key.
fn check_pair(slot: Slot, algorithm: KeyAlgorithm) -> Result<(), Error> {
    match certificate_pair(slot, algorithm) {
        true => Ok(()),
        false => Err(Error::Unsupported("certificate slot and key algorithm")),
    }
}

fn certificate_pair(slot: Slot, algorithm: KeyAlgorithm) -> bool {
    slot.is_signing()
        && matches!(
            algorithm,
            KeyAlgorithm::EcP256
                | KeyAlgorithm::EcP384
                | KeyAlgorithm::Ed25519
                | KeyAlgorithm::Rsa2048
                | KeyAlgorithm::Rsa3072
                | KeyAlgorithm::Rsa4096
        )
}

fn rsa_size(algorithm: KeyAlgorithm) -> Option<RsaSize> {
    match algorithm {
        KeyAlgorithm::Rsa2048 => Some(RsaSize::Bits2048),
        KeyAlgorithm::Rsa3072 => Some(RsaSize::Bits3072),
        KeyAlgorithm::Rsa4096 => Some(RsaSize::Bits4096),
        _ => None,
    }
}

fn sign_digest<T: Transport>(
    session: &mut piv::Session<T>,
    slot: Slot,
    algorithm: KeyAlgorithm,
    digest: &[u8],
) -> Result<Vec<u8>, Error>
where
    T::Error: Into<Error>,
{
    Ok(match algorithm {
        KeyAlgorithm::EcP256 => session.sign(slot, SignAlgorithm::EcP256, digest)?,
        KeyAlgorithm::EcP384 => session.sign(slot, SignAlgorithm::EcP384, digest)?,
        KeyAlgorithm::Ed25519 => session.sign(slot, SignAlgorithm::Ed25519, digest)?,
        _ => session.sign_rsa_digest(
            slot,
            rsa_size(algorithm).ok_or(Error::Unsupported("certificate key algorithm"))?,
            RsaDigest::Sha256,
            digest,
        )?,
    })
}

/// Generate a key and a self-signed certificate, then return a pivy-style
/// OpenSSH public key line. Reject unsupported algorithms before card mutation.
pub fn generate(
    arena: &Arena,
    params: KeyParams<'_>,
    algorithm: KeyAlgorithm,
    prompts: &dyn PromptProvider,
) -> Result<String, Error> {
    if params.slot == Slot::ATTESTATION {
        return Err(Error::Unsupported("attestation slot generation"));
    }
    check_pair(params.slot, algorithm)?;
    let mut card = params.selector.unique(arena)?;
    generate_on(arena, &mut card, &params, algorithm, prompts)
}

fn generate_on<S: CardSource>(
    arena: &Arena,
    card: &mut S,
    params: &KeyParams<'_>,
    algorithm: KeyAlgorithm,
    prompts: &dyn PromptProvider,
) -> Result<String, Error> {
    let slot = params.slot;
    let place = |admin: &mut Admin<'_, S::Transport<'_>>| {
        Ok(match (params.pin_policy, params.touch_policy) {
            (PinPolicy::Default, TouchPolicy::Default) => admin.generate_key(slot, algorithm)?,
            (pin, touch) => admin.yubikey()?.generate_key(slot, algorithm, pin, touch)?,
        })
    };
    let then = |admin: &mut Admin<'_, S::Transport<'_>>, guid: Guid| {
        let unrenderable = || Error::CardState("generated key cannot be rendered as SSH");
        let key = ssh::identity(&admin.identity(slot)?).map_err(|_| unrenderable())?;
        let public = ssh_key::PublicKey::from_bytes(&key.key_blob).map_err(|_| unrenderable())?;
        let line = public.to_openssh().map_err(|_| unrenderable())?;
        Ok(format!(
            "{line} PIV_slot_{:02X}@{}\n",
            slot.id(),
            Hex(&guid.0)
        ))
    };
    install(arena, card, params, algorithm, prompts, place, then)
}

/// Public key from a certificate-bearing slot in a format supported by the
/// current certificate signer.
fn signer_key(identity: &piv::Identity) -> Result<(GeneratedPublicKey, KeyAlgorithm), Error> {
    let blob = ssh::identity(identity)
        .map_err(|_| Error::CardState("unsupported certificate public key"))?;
    let public = ssh_key::PublicKey::from_bytes(&blob.key_blob)
        .map_err(|_| Error::CardState("invalid certificate public key"))?;
    match public.key_data() {
        ssh_key::public::KeyData::Ecdsa(key @ ssh_key::public::EcdsaPublicKey::NistP256(_)) => {
            Ok((
                GeneratedPublicKey::EcPoint(key.as_sec1_bytes().to_vec()),
                KeyAlgorithm::EcP256,
            ))
        }
        ssh_key::public::KeyData::Ecdsa(key @ ssh_key::public::EcdsaPublicKey::NistP384(_)) => {
            Ok((
                GeneratedPublicKey::EcPoint(key.as_sec1_bytes().to_vec()),
                KeyAlgorithm::EcP384,
            ))
        }
        ssh_key::public::KeyData::Ed25519(key) => {
            Ok((GeneratedPublicKey::Ed25519(key.0), KeyAlgorithm::Ed25519))
        }
        ssh_key::public::KeyData::Rsa(key) => {
            let modulus = key
                .n
                .as_positive_bytes()
                .ok_or(Error::CardState("invalid RSA public key"))?;
            let exponent = key
                .e
                .as_positive_bytes()
                .ok_or(Error::CardState("invalid RSA public key"))?;
            let size = RsaSize::from_modulus_bytes(modulus.len())
                .filter(|size| *size != RsaSize::Bits1024)
                .ok_or(Error::Unsupported("CSR key algorithm"))?;
            Ok((
                GeneratedPublicKey::Rsa {
                    modulus: modulus.to_vec(),
                    exponent: exponent.to_vec(),
                },
                size.algorithm(),
            ))
        }
        _ => Err(Error::Unsupported("CSR key algorithm")),
    }
}

/// Sign a PKCS#10 request with a certificate-bearing signing slot.
pub fn req_cert(
    arena: &Arena,
    selector: &Selector,
    slot: Slot,
    pin: Option<&PinCode>,
    force: bool,
    common_name: Option<&str>,
    prompts: &dyn PromptProvider,
) -> Result<String, Error> {
    let mut card = selector.unique(arena)?;
    req_cert_with_source(arena, &mut card, slot, pin, force, common_name, prompts)
}

fn req_cert_with_source<S: CardSource>(
    arena: &Arena,
    card: &mut S,
    slot: Slot,
    pin: Option<&PinCode>,
    force: bool,
    common_name: Option<&str>,
    prompts: &dyn PromptProvider,
) -> Result<String, Error> {
    let guid = card.guid().unwrap_or_default();
    let name = super::common_name(common_name, slot, guid);
    card.with_session(|session| {
        let identity = slot_identity(session, slot)?;
        let (key, algorithm) = signer_key(&identity)?;
        let signer = CardSigner::new(&key, |digest: &[u8]| {
            with_pin(arena, session, pin, force, prompts, |session| {
                sign_digest(session, slot, algorithm, digest)
            })
        })?;
        let der = x509::request(slot, &signer, &name)?;
        pem::encode_string("CERTIFICATE REQUEST", LineEnding::LF, &der)
            .map_err(|_| Error::InvalidInput("cannot encode CSR"))
    })
}

/// Validate DER or PEM input and return canonical DER. Pivy accepts at most
/// 16 KiB from stdin for this operation.
pub fn certificate_der(input: &[u8]) -> Result<Vec<u8>, Error> {
    if input.is_empty() || input.len() > 16_384 {
        return Err(Error::InvalidInput(
            "certificate input must contain 1 to 16384 bytes",
        ));
    }
    let certificate = Certificate::from_der(input)
        .or_else(|_| {
            std::str::from_utf8(input)
                .map_err(|_| {
                    x509_cert::der::Error::new(
                        x509_cert::der::ErrorKind::Failed,
                        x509_cert::der::Length::ZERO,
                    )
                })
                .and_then(Certificate::from_pem)
        })
        .map_err(|_| Error::InvalidInput("expected a DER or PEM X.509 certificate"))?;
    certificate
        .to_der()
        .map_err(|_| Error::InvalidInput("invalid X.509 certificate"))
}

/// Replace a certificate, then update key history: best effort, as in pivy.
pub fn write_cert(
    arena: &Arena,
    selector: &Selector,
    auth: &AdminAuth,
    pin: Option<&PinCode>,
    slot: Slot,
    input: &[u8],
    prompts: &dyn PromptProvider,
) -> Result<(), Error> {
    let der = certificate_der(input)?;
    let mut card = selector.unique(arena)?;
    write_cert_on(&mut card, auth, pin, slot, &der, prompts)
}

fn write_cert_on(
    card: &mut impl CardSource,
    auth: &AdminAuth,
    pin: Option<&PinCode>,
    slot: Slot,
    der: &[u8],
    prompts: &dyn PromptProvider,
) -> Result<(), Error> {
    card.with_session(|session| {
        let existing = history(session)?;
        with_admin_pin(session, auth, pin, Some(prompts), |admin| {
            admin.write_certificate(slot, der, CertificateCompression::None)?;
            record_history(admin, after_write(existing.on_card, slot), existing);
            Ok(())
        })
    })
}

/// Delete a certificate, and on YubiKey 5.7+ try to delete its private key.
/// Pivy clears the certificate even when key deletion fails. Key history is
/// then updated, best effort.
pub fn delete_cert(
    arena: &Arena,
    selector: &Selector,
    auth: &AdminAuth,
    pin: Option<&PinCode>,
    slot: Slot,
    prompts: &dyn PromptProvider,
) -> Result<(), Error> {
    let mut card = selector.unique(arena)?;
    card.with_session(|session| {
        let existing = history(session)?;
        with_admin_pin(session, auth, pin, Some(prompts), |admin| {
            if let Ok(mut yk) = admin.yubikey()
                && yk.version() >= YubiKeyVersion(5, 7, 0)
                && let Err(error) = yk.delete_key(slot)
            {
                tracing::warn!(%error, "private key deletion failed; clearing certificate");
            }
            admin.delete_certificate(slot)?;
            record_history(admin, after_delete(existing.on_card, slot), existing);
            Ok(())
        })
    })
}

/// Scan all twenty retired slots and rewrite the on-card count as if each
/// occupied one were written in turn, preserving the off-card count and URL.
pub fn update_keyhist(
    arena: &Arena,
    selector: &Selector,
    auth: &AdminAuth,
    pin: Option<&PinCode>,
    prompts: &dyn PromptProvider,
) -> Result<KeyHistory, Error> {
    let mut card = selector.unique(arena)?;
    card.with_session(|session| {
        let mut next = history(session)?;
        next.on_card = 0;
        for slot in Slot::retired() {
            match session.certificate(slot).map_err(Error::from) {
                Ok(_) => next.on_card = after_write(next.on_card, slot).unwrap_or(next.on_card),
                Err(Error::NotFound) => {}
                Err(error) => return Err(error),
            }
        }
        with_admin_pin(session, auth, pin, Some(prompts), |admin| {
            admin.write_key_history(&next)?;
            Ok(next)
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_history_records_the_highest_retired_slot_case_by_case() {
        let r = |index: usize| Slot::retired().nth(index - 1).unwrap();
        // Only retired slots count.
        assert_eq!(after_write(0, Slot::AUTHENTICATION), None);
        assert_eq!(after_delete(1, Slot::AUTHENTICATION), None);
        // Writing raises the count to the slot's index, never lowers it.
        assert_eq!(after_write(0, r(1)), Some(1));
        assert_eq!(after_write(3, r(4)), Some(4));
        assert_eq!(after_write(4, r(4)), None);
        assert_eq!(after_write(5, r(2)), None);
        // A first write to slot 95 must cover all 20 retired slots.
        assert_eq!(after_write(0, r(20)), Some(20));
        // Deleting lowers the count only below the highest listed slot.
        assert_eq!(after_delete(4, r(4)), Some(3));
        assert_eq!(after_delete(1, r(1)), Some(0));
        assert_eq!(after_delete(5, r(2)), None);
        assert_eq!(after_delete(5, r(6)), None);
        assert_eq!(after_delete(0, r(1)), None);
    }

    #[test]
    fn list_shows_a_certificate_written_to_the_last_retired_slot() {
        use crate::{card::sim::SimSource, prompt::NoPrompts};
        let mut source = SimSource::new(piv::test_support::SimCard::new());
        let auth = AdminAuth {
            key: None,
            algorithm: None,
        };
        let der = include_bytes!("../../tests/fixtures/p256.der");
        let r95 = Slot::retired().last().unwrap();
        write_cert_on(&mut source, &auth, None, r95, der, &NoPrompts).unwrap();
        let mut card = super::super::read::CardSummary::default();
        source
            .with_session(|s| super::super::read::summarize(s, false, &mut card))
            .unwrap();
        assert!(card.errors.is_empty(), "{:?}", card.errors);
        let slots: Vec<Slot> = card.slots.iter().map(|s| s.slot).collect();
        assert_eq!(slots, [r95]);
    }

    #[test]
    fn req_cert_reports_empty_slot() {
        use crate::{card::sim::SimSource, prompt::NoPrompts};
        let mut source = SimSource::new(piv::test_support::SimCard::new());
        let arena = Arena::new().unwrap();
        let slot = Slot::AUTHENTICATION;
        assert!(matches!(
            req_cert_with_source(&arena, &mut source, slot, None, false, None, &NoPrompts),
            Err(Error::EmptySlot(Slot::AUTHENTICATION))
        ));
    }

    #[test]
    fn certificate_input_accepts_der_and_pem_but_rejects_junk() {
        let der = include_bytes!("../../tests/fixtures/p256.der");
        assert_eq!(certificate_der(der).unwrap(), der);
        let pem = pem::encode_string("CERTIFICATE", LineEnding::LF, der).unwrap();
        assert_eq!(certificate_der(pem.as_bytes()).unwrap(), der);
        assert!(certificate_der(b"not a certificate").is_err());
        assert!(certificate_der(&vec![0; 16_385]).is_err());
    }

    #[test]
    fn parses_openssh_p256_private_key_into_guarded_import_material() {
        let secret = p256::SecretKey::from_slice(&[7; 32]).unwrap();
        let public = secret.public_key();
        let pair = ssh_key::private::EcdsaKeypair::NistP256 {
            public: public.into(),
            private: secret.into(),
        };
        let openssh = ssh_key::PrivateKey::from(pair)
            .to_openssh(ssh_key::LineEnding::LF)
            .unwrap();
        let arena = Arena::new().unwrap();
        let input = SecretBuffer::copy_from(&arena, openssh.as_bytes()).unwrap();
        assert!(!import_needs_passphrase(&input).unwrap());
        let (material, public_key, algorithm) = parse_private(&arena, &input, None).unwrap();
        assert_eq!(algorithm, KeyAlgorithm::EcP256);
        assert!(matches!(material.borrowed(), ImportedPrivateKey::EcP256(_)));
        assert!(matches!(public_key, GeneratedPublicKey::EcPoint(point) if point.len() == 65));
    }

    #[test]
    fn parses_openssh_rsa_private_key_and_validates_crt() {
        use rsa::pkcs1::DecodeRsaPrivateKey;
        let rsa = rsa::RsaPrivateKey::from_pkcs1_pem(include_str!(
            "../../../piv/src/test_support/rsa2048.pem"
        ))
        .unwrap();
        let pair = ssh_key::private::RsaKeypair::try_from(&rsa).unwrap();
        let openssh = ssh_key::PrivateKey::from(pair)
            .to_openssh(ssh_key::LineEnding::LF)
            .unwrap();
        let arena = Arena::new().unwrap();
        let input = SecretBuffer::copy_from(&arena, openssh.as_bytes()).unwrap();
        let (material, public_key, algorithm) = parse_private(&arena, &input, None).unwrap();
        assert_eq!(algorithm, KeyAlgorithm::Rsa2048);
        assert!(matches!(
            material.borrowed(),
            ImportedPrivateKey::Rsa {
                size: RsaSize::Bits2048,
                ..
            }
        ));
        assert!(
            matches!(public_key, GeneratedPublicKey::Rsa { modulus, .. } if modulus.len() == 256)
        );
    }

    mod install {
        use super::*;
        use crate::{card::sim::SimSource, prompt::NoPrompts, tool::AdminKeySource};
        use piv::test_support::SimCard;
        use ssh_key::{PrivateKey, public::KeyData};

        fn r(index: usize) -> Slot {
            Slot::retired().nth(index - 1).unwrap()
        }

        /// Runs `op` with parameters for `slot`: default policies, the
        /// factory PIN and management key, and no PC/SC selector use.
        fn with_params<R>(slot: Slot, op: impl FnOnce(KeyParams<'_>) -> R) -> R {
            let arena = Arena::new().unwrap();
            let pin = piv::yubikey::factory_pin(&arena).unwrap();
            let auth = AdminAuth {
                key: None,
                algorithm: None,
            };
            op(KeyParams {
                selector: &Selector::default(),
                auth: &auth,
                slot,
                pin: Some(&pin),
                force: false,
                pin_policy: PinPolicy::Default,
                touch_policy: TouchPolicy::Default,
                common_name: None,
                lifetime: std::time::Duration::from_secs(86_400),
            })
        }

        fn openssh(arena: &Arena, key: &PrivateKey) -> SecretBuffer {
            let text = key.to_openssh(ssh_key::LineEnding::LF).unwrap();
            SecretBuffer::copy_from(arena, text.as_bytes()).unwrap()
        }

        #[derive(Debug, Clone, Copy)]
        enum Op<'a> {
            Generate(KeyAlgorithm),
            Import(&'a PrivateKey),
        }

        impl Op<'_> {
            fn run(self, source: &mut SimSource, params: &KeyParams<'_>) -> Result<(), Error> {
                let arena = Arena::new().unwrap();
                match self {
                    Self::Generate(algorithm) => {
                        generate_on(&arena, source, params, algorithm, &NoPrompts).map(drop)
                    }
                    Self::Import(key) => {
                        let key = parse_private(&arena, &openssh(&arena, key), None).unwrap();
                        import_on(&arena, source, params, key, &NoPrompts)
                    }
                }
            }
        }

        fn certificate(source: &mut SimSource, slot: Slot) -> Result<Certificate, Error> {
            let der = source.with_session(|s| Ok(s.certificate(slot)?))?;
            Ok(Certificate::from_der(&der).unwrap())
        }

        fn on_card(source: &mut SimSource) -> Option<u8> {
            let read = source.with_session(|s| Ok(s.key_history().map_err(Error::from)));
            match read.unwrap() {
                Ok(history) => Some(history.on_card),
                Err(Error::NotFound) => None,
                Err(error) => panic!("key history: {error}"),
            }
        }

        /// Check that `slot`'s certificate holds `expected` and verifies
        /// under it: the card signed it, so the card's key is `expected`.
        fn assert_card_key(source: &mut SimSource, slot: Slot, expected: &KeyData) -> Certificate {
            use p256::pkcs8::DecodePublicKey;
            use signature::Verifier;
            let cert = certificate(source, slot).unwrap();
            let tbs = cert.tbs_certificate.to_der().unwrap();
            let sig = cert.signature.raw_bytes();
            let spki = &cert.tbs_certificate.subject_public_key_info;
            let raw = spki.subject_public_key.raw_bytes();
            let spki = spki.to_der().unwrap();
            let verified = match expected {
                KeyData::Ecdsa(key) if key.as_sec1_bytes() == raw => match key.curve() {
                    ssh_key::EcdsaCurve::NistP256 => {
                        let key = p256::ecdsa::VerifyingKey::from_public_key_der(&spki).unwrap();
                        let sig = p256::ecdsa::DerSignature::try_from(sig).unwrap();
                        key.verify(&tbs, &sig).is_ok()
                    }
                    _ => {
                        let key = p384::ecdsa::VerifyingKey::from_public_key_der(&spki).unwrap();
                        let sig = p384::ecdsa::DerSignature::try_from(sig).unwrap();
                        key.verify(&tbs, &sig).is_ok()
                    }
                },
                KeyData::Ed25519(key) if key.0 == raw => {
                    let key = ed25519_dalek::VerifyingKey::from_bytes(&key.0).unwrap();
                    let sig = ed25519_dalek::Signature::from_slice(sig).unwrap();
                    key.verify(&tbs, &sig).is_ok()
                }
                KeyData::Rsa(key) => {
                    let key = rsa::RsaPublicKey::try_from(key).unwrap();
                    assert_eq!(key, rsa::RsaPublicKey::from_public_key_der(&spki).unwrap());
                    let key = rsa::pkcs1v15::VerifyingKey::<sha2::Sha256>::new(key);
                    key.verify(&tbs, &sig.try_into().unwrap()).is_ok()
                }
                _ => panic!("slot {slot:?} certificate does not hold {expected:?}"),
            };
            assert!(
                verified,
                "slot {slot:?} certificate is not signed by its key"
            );
            cert
        }

        #[test]
        fn generate_returns_the_key_the_card_signs_its_certificate_with() {
            for (algorithm, slot) in [
                (KeyAlgorithm::EcP256, Slot::AUTHENTICATION),
                (KeyAlgorithm::EcP384, Slot::SIGNATURE),
                (KeyAlgorithm::Ed25519, Slot::CARD_AUTHENTICATION),
                (KeyAlgorithm::Rsa2048, Slot::KEY_MANAGEMENT),
            ] {
                let mut source = SimSource::new(SimCard::new());
                source.guid = Some(Guid([0xab; 16]));
                let arena = Arena::new().unwrap();
                let line = with_params(slot, |p| {
                    generate_on(&arena, &mut source, &p, algorithm, &NoPrompts)
                })
                .unwrap();
                let suffix = format!(" PIV_slot_{:02X}@{}\n", slot.id(), "ab".repeat(16));
                assert!(line.ends_with(&suffix), "{line}");
                let public = ssh_key::PublicKey::from_openssh(&line).unwrap();
                let cert = assert_card_key(&mut source, slot, public.key_data());
                let name = common_name(None, slot, Guid([0xab; 16]));
                let subject = cert.tbs_certificate.subject.to_string();
                assert_eq!(subject, format!("CN={name}"));
                assert_eq!(on_card(&mut source), None, "{slot:?} is not retired");
            }
        }

        fn import_keys() -> [(PrivateKey, Slot); 4] {
            use rsa::pkcs1::DecodeRsaPrivateKey;
            let p256 = p256::SecretKey::from_slice(&[7; 32]).unwrap();
            let p384 = p384::SecretKey::from_slice(&[8; 48]).unwrap();
            let rsa = rsa::RsaPrivateKey::from_pkcs1_pem(include_str!(
                "../../../piv/src/test_support/rsa2048.pem"
            ))
            .unwrap();
            let ecdsa = |pair: ssh_key::private::EcdsaKeypair| PrivateKey::from(pair);
            [
                (
                    ecdsa(ssh_key::private::EcdsaKeypair::NistP256 {
                        public: p256.public_key().into(),
                        private: p256.into(),
                    }),
                    Slot::AUTHENTICATION,
                ),
                (
                    ecdsa(ssh_key::private::EcdsaKeypair::NistP384 {
                        public: p384.public_key().into(),
                        private: p384.into(),
                    }),
                    Slot::SIGNATURE,
                ),
                (
                    ssh_key::private::Ed25519Keypair::from_seed(&[9; 32]).into(),
                    Slot::CARD_AUTHENTICATION,
                ),
                (
                    ssh_key::private::RsaKeypair::try_from(&rsa).unwrap().into(),
                    r(2),
                ),
            ]
        }

        #[test]
        fn import_puts_the_given_key_on_the_card() {
            for (key, slot) in import_keys() {
                let mut source = SimSource::new(SimCard::new());
                with_params(slot, |p| Op::Import(&key).run(&mut source, &p)).unwrap();
                assert_card_key(&mut source, slot, key.public_key().key_data());
                assert_eq!(on_card(&mut source), slot.retired_index());
            }
        }

        #[test]
        fn import_decrypts_a_passphrase_protected_key() {
            let arena = Arena::new().unwrap();
            let fixture = include_bytes!("../../tests/fixtures/p384-encrypted.key");
            let input = SecretBuffer::copy_from(&arena, fixture).unwrap();
            let secret = |text: &[u8]| SecretBuffer::copy_from(&arena, text).unwrap();
            assert!(import_needs_passphrase(&input).unwrap());
            for (passphrase, message) in [
                (None, "SSH private key passphrase required"),
                (
                    Some(secret(b"wrong")),
                    "incorrect SSH private key passphrase",
                ),
            ] {
                let result = parse_private(&arena, &input, passphrase.as_ref());
                assert!(matches!(result, Err(Error::InvalidInput(m)) if m == message));
            }
            let key = parse_private(&arena, &input, Some(&secret(b"pivry"))).unwrap();
            let mut source = SimSource::new(SimCard::new());
            let slot = Slot::AUTHENTICATION;
            with_params(slot, |p| {
                import_on(&arena, &mut source, &p, key, &NoPrompts)
            })
            .unwrap();
            let public = PrivateKey::from_openssh(fixture)
                .unwrap()
                .public_key()
                .clone();
            assert_card_key(&mut source, slot, public.key_data());
        }

        #[test]
        fn pin_and_touch_policies_reach_the_card() {
            use {PinPolicy as P, Slot as S, TouchPolicy as T};
            let p256 = &import_keys()[0].0;
            let (generate, import) = (Op::Generate(KeyAlgorithm::EcP256), Op::Import(p256));
            for (op, slot, pin, touch, ids) in [
                (generate, S::AUTHENTICATION, P::Default, T::Default, [2, 1]),
                (generate, S::AUTHENTICATION, P::Never, T::Always, [1, 2]),
                (generate, S::SIGNATURE, P::Always, T::Cached, [3, 3]),
                (import, S::AUTHENTICATION, P::Default, T::Default, [2, 1]),
                (import, S::SIGNATURE, P::Never, T::Cached, [1, 3]),
                (import, S::CARD_AUTHENTICATION, P::Once, T::Never, [2, 1]),
            ] {
                let mut source = SimSource::new(SimCard::new());
                with_params(slot, |p| {
                    // A key that needs no PIN signs its certificate without one.
                    let p = KeyParams {
                        pin: p.pin.filter(|_| pin != P::Never),
                        pin_policy: pin,
                        touch_policy: touch,
                        ..p
                    };
                    op.run(&mut source, &p)
                })
                .unwrap();
                assert_eq!(source.card.policy(slot), Some(ids), "{pin:?} {touch:?}");
            }
        }

        #[test]
        fn install_raises_key_history_to_the_highest_retired_slot() {
            let mut source = SimSource::new(SimCard::new());
            for (slot, expected) in [
                (Slot::AUTHENTICATION, None),
                (r(3), Some(3)),
                (r(1), Some(3)),
                (r(20), Some(20)),
            ] {
                with_params(slot, |p| {
                    Op::Generate(KeyAlgorithm::EcP256).run(&mut source, &p)
                })
                .unwrap();
                assert_eq!(on_card(&mut source), expected, "after {slot:?}");
            }
        }

        #[test]
        fn nothing_is_installed_without_admin_auth_or_card_support() {
            let arena = Arena::new().unwrap();
            let slot = Slot::AUTHENTICATION;
            let wrong = AdminAuth {
                key: Some(AdminKeySource::Key(
                    SecretBuffer::copy_from(&arena, &[1; 24]).unwrap(),
                )),
                algorithm: Some(piv::ManagementAlgorithm::TripleDes),
            };
            let old = || {
                let mut card = SimCard::new();
                card.set_version(5, 6, 0);
                card
            };
            let keys = import_keys();
            let (p256, ed25519) = (&keys[0].0, &keys[2].0);
            use {KeyAlgorithm::*, Op::*, PinPolicy as P};
            let (new, plain) = (SimCard::new, SimCard::plain);
            // (card, wrong management key, PIN policy, operation, error)
            let cases: [(SimCard, bool, P, Op<'_>, &str); 6] = [
                (
                    new(),
                    true,
                    P::Default,
                    Generate(EcP256),
                    "WrongManagementKey",
                ),
                (new(), true, P::Default, Import(p256), "WrongManagementKey"),
                (old(), false, P::Default, Generate(Ed25519), "Status(27264)"),
                (
                    old(),
                    false,
                    P::Default,
                    Import(ed25519),
                    "firmware version",
                ),
                (plain(), false, P::Never, Generate(EcP256), "card function"),
                (plain(), false, P::Default, Import(p256), "card function"),
            ];
            for (card, wrong_key, pin_policy, op, error) in cases {
                let mut source = SimSource::new(card);
                let result = with_params(slot, |p| {
                    let auth = if wrong_key { &wrong } else { p.auth };
                    let p = KeyParams {
                        auth,
                        pin_policy,
                        ..p
                    };
                    op.run(&mut source, &p)
                });
                let case = format!("{op:?} on {pin_policy:?}: {result:?}");
                assert!(case.contains(error), "{case}");
                assert_eq!(source.card.policy(slot), None, "{case} stored a key");
                let cert = certificate(&mut source, slot);
                assert!(
                    matches!(cert, Err(Error::NotFound)),
                    "{case} wrote a certificate"
                );
            }
            // Standard GENERATE needs no YubiKey extensions.
            let mut source = SimSource::new(SimCard::plain());
            with_params(slot, |p| {
                Op::Generate(KeyAlgorithm::EcP256).run(&mut source, &p)
            })
            .unwrap();
        }

        #[test]
        fn unsupported_slots_and_algorithms_fail_before_finding_a_card() {
            let arena = Arena::new().unwrap();
            let unsupported = |result| matches!(result, Err(Error::Unsupported(_)));
            for (slot, algorithm) in [
                (Slot::ATTESTATION, KeyAlgorithm::EcP256),
                (Slot::AUTHENTICATION, KeyAlgorithm::X25519),
            ] {
                let result = with_params(slot, |p| {
                    crate::tool::generate(&arena, p, algorithm, &NoPrompts)
                });
                assert!(unsupported(result.map(drop)), "{algorithm:?} in {slot:?}");
            }
            let input = openssh(&arena, &import_keys()[0].0);
            let result = with_params(Slot::ATTESTATION, |p| {
                crate::tool::import(&arena, p, &input, None, &NoPrompts)
            });
            assert!(unsupported(result), "import into the attestation slot");
        }
    }
}
