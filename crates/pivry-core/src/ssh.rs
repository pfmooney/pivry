// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Convert certificate keys and card signatures to SSH agent wire values.
//! Certificate parsing is structural; callers still decide whether to trust the card.

use rsa::traits::PublicKeyParts;
use signature::Verifier;
use ssh_key::{Algorithm, HashAlg, Signature, public::KeyData};
use std::str::FromStr;
use x509_cert::{Certificate, der::Decode};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    P256,
    P384,
    Ed25519,
    Rsa(piv::RsaSize),
}

impl FromStr for KeyKind {
    type Err = Error;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        match name.to_ascii_lowercase().as_str() {
            "eccp256" => Ok(Self::P256),
            "eccp384" => Ok(Self::P384),
            "ed25519" => Ok(Self::Ed25519),
            "rsa1024" => Ok(Self::Rsa(piv::RsaSize::Bits1024)),
            "rsa2048" => Ok(Self::Rsa(piv::RsaSize::Bits2048)),
            "rsa3072" => Ok(Self::Rsa(piv::RsaSize::Bits3072)),
            "rsa4096" => Ok(Self::Rsa(piv::RsaSize::Bits4096)),
            _ => Err(Error::UnsupportedKey),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureKind {
    P256,
    P384,
    Ed25519,
    RsaSha1,
    RsaSha256,
    RsaSha512,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardIdentity {
    pub slot: piv::Slot,
    pub subject: String,
    pub key_blob: Vec<u8>,
    pub kind: KeyKind,
}

/// One comment format for keys rendered by setup and the agent.
#[must_use]
pub fn key_comment(slot: piv::Slot, detail: &str) -> String {
    format!("PIV_slot_{slot} {}", crate::TerminalText(detail))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    Certificate,
    UnsupportedKey,
    InvalidKey,
    InvalidSignature,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Certificate => "invalid PIV certificate",
            Self::UnsupportedKey => "unsupported SSH key type",
            Self::InvalidKey => "invalid SSH public key",
            Self::InvalidSignature => "invalid SSH signature",
        })
    }
}

impl std::error::Error for Error {}

/// Extract an SSH identity from a PIV certificate. No chain or certificate
/// validity check is implied by this conversion.
pub fn identity(identity: &piv::Identity) -> Result<CardIdentity, Error> {
    let certificate =
        Certificate::from_der(&identity.certificate_der).map_err(|_| Error::Certificate)?;
    let spki = &certificate.tbs_certificate.subject_public_key_info;
    let (kind, ssh_key) = parse_spki(spki)?;
    Ok(CardIdentity {
        slot: identity.slot,
        subject: certificate.tbs_certificate.subject.to_string(),
        key_blob: ssh_key.to_bytes().map_err(|_| Error::InvalidKey)?,
        kind,
    })
}

/// Recheck a listed key without decoding its whole certificate again.
pub(crate) fn key_blob_from_spki(public_key: &piv::PublicKey) -> Result<Vec<u8>, Error> {
    let spki = x509_cert::spki::SubjectPublicKeyInfoOwned::from_der(&public_key.spki_der)
        .map_err(|_| Error::InvalidKey)?;
    let (_, key) = parse_spki(&spki)?;
    key.to_bytes().map_err(|_| Error::InvalidKey)
}

fn parse_spki(
    spki: &x509_cert::spki::SubjectPublicKeyInfoOwned,
) -> Result<(KeyKind, ssh_key::PublicKey), Error> {
    let key = spki
        .subject_public_key
        .as_bytes()
        .ok_or(Error::InvalidKey)?;
    use x509_cert::der::asn1::ObjectIdentifier;
    const EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
    const P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
    const P384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
    const ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
    const RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
    let (kind, ssh_key) = match spki.algorithm.oid {
        EC_PUBLIC_KEY => {
            let curve = spki
                .algorithm
                .parameters
                .as_ref()
                .ok_or(Error::InvalidKey)?;
            let curve = curve
                .decode_as::<x509_cert::der::asn1::ObjectIdentifier>()
                .map_err(|_| Error::InvalidKey)?;
            match curve {
                P256 => {
                    let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(key)
                        .map_err(|_| Error::InvalidKey)?;
                    (
                        KeyKind::P256,
                        ssh_key::PublicKey::from(ssh_key::public::EcdsaPublicKey::from(&key)),
                    )
                }
                P384 => {
                    let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(key)
                        .map_err(|_| Error::InvalidKey)?;
                    (
                        KeyKind::P384,
                        ssh_key::PublicKey::from(ssh_key::public::EcdsaPublicKey::from(&key)),
                    )
                }
                _ => return Err(Error::UnsupportedKey),
            }
        }
        ED25519 => {
            if spki.algorithm.parameters.is_some() {
                return Err(Error::InvalidKey);
            }
            let bytes: [u8; 32] = key.try_into().map_err(|_| Error::InvalidKey)?;
            ed25519_dalek::VerifyingKey::from_bytes(&bytes).map_err(|_| Error::InvalidKey)?;
            (
                KeyKind::Ed25519,
                ssh_key::PublicKey::from(ssh_key::public::Ed25519PublicKey(bytes)),
            )
        }
        RSA => {
            use rsa::pkcs1::DecodeRsaPublicKey;
            let key = rsa::RsaPublicKey::from_pkcs1_der(key).map_err(|_| Error::InvalidKey)?;
            let size = piv::RsaSize::from_modulus_bytes(key.size()).ok_or(Error::UnsupportedKey)?;
            let ssh =
                ssh_key::public::RsaPublicKey::try_from(key).map_err(|_| Error::InvalidKey)?;
            (KeyKind::Rsa(size), ssh_key::PublicKey::from(ssh))
        }
        _ => return Err(Error::UnsupportedKey),
    };
    Ok((kind, ssh_key))
}

/// Wrap a card result in the inner SSH signature blob used by agent response 14.
/// ECDSA card results are ASN.1 DER; Ed25519 and RSA card results are raw bytes.
pub fn signature(kind: SignatureKind, card_signature: &[u8]) -> Result<Vec<u8>, Error> {
    if card_signature.is_empty() {
        return Err(Error::InvalidSignature);
    }
    if kind == SignatureKind::RsaSha1 {
        // ssh-key intentionally refuses SHA-1 RSA signatures. The agent wire
        // format remains two SSH strings: algorithm name and raw RSA result.
        let size = u32::try_from(card_signature.len()).map_err(|_| Error::InvalidSignature)?;
        let mut blob = Vec::with_capacity(4 + 7 + 4 + card_signature.len());
        blob.extend_from_slice(&7u32.to_be_bytes());
        blob.extend_from_slice(b"ssh-rsa");
        blob.extend_from_slice(&size.to_be_bytes());
        blob.extend_from_slice(card_signature);
        return Ok(blob);
    }
    let signature = match kind {
        SignatureKind::P256 => {
            let parsed = p256::ecdsa::Signature::from_der(card_signature)
                .map_err(|_| Error::InvalidSignature)?;
            Signature::try_from(parsed).map_err(|_| Error::InvalidSignature)?
        }
        SignatureKind::P384 => {
            let parsed = p384::ecdsa::Signature::from_der(card_signature)
                .map_err(|_| Error::InvalidSignature)?;
            Signature::try_from(parsed).map_err(|_| Error::InvalidSignature)?
        }
        SignatureKind::Ed25519 => Signature::new(Algorithm::Ed25519, card_signature)
            .map_err(|_| Error::InvalidSignature)?,
        SignatureKind::RsaSha1 => unreachable!(),
        SignatureKind::RsaSha256 => Signature::new(
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha256),
            },
            card_signature,
        )
        .map_err(|_| Error::InvalidSignature)?,
        SignatureKind::RsaSha512 => Signature::new(
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha512),
            },
            card_signature,
        )
        .map_err(|_| Error::InvalidSignature)?,
    };
    Vec::<u8>::try_from(signature).map_err(|_| Error::InvalidSignature)
}

pub(crate) fn key_kind(key_blob: &[u8]) -> Result<KeyKind, Error> {
    let key = ssh_key::PublicKey::from_bytes(key_blob).map_err(|_| Error::InvalidKey)?;
    match key.key_data() {
        KeyData::Ecdsa(key) => match key.curve() {
            ssh_key::EcdsaCurve::NistP256 => Ok(KeyKind::P256),
            ssh_key::EcdsaCurve::NistP384 => Ok(KeyKind::P384),
            _ => Err(Error::UnsupportedKey),
        },
        KeyData::Ed25519(_) => Ok(KeyKind::Ed25519),
        KeyData::Rsa(key) => {
            let key = rsa::RsaPublicKey::try_from(key).map_err(|_| Error::InvalidKey)?;
            let size = piv::RsaSize::from_modulus_bytes(key.size()).ok_or(Error::UnsupportedKey)?;
            Ok(KeyKind::Rsa(size))
        }
        _ => Err(Error::UnsupportedKey),
    }
}

/// The wire blob of a supported OpenSSH public key line
/// (`type base64 [comment]`).
pub fn public_key_blob(openssh: &str) -> Result<Vec<u8>, Error> {
    let blob = ssh_key::PublicKey::from_openssh(openssh.trim())
        .and_then(|key| key.to_bytes())
        .map_err(|_| Error::InvalidKey)?;
    key_kind(&blob)?;
    Ok(blob)
}

/// The SHA-256 fingerprint of a wire blob, as `ssh-keygen -l` prints it.
pub fn fingerprint(key_blob: &[u8]) -> Result<String, Error> {
    let key = ssh_key::PublicKey::from_bytes(key_blob).map_err(|_| Error::InvalidKey)?;
    Ok(key.fingerprint(ssh_key::HashAlg::Sha256).to_string())
}

/// Parse the peer key from an agent ECDH request into a PIV curve and SEC1
/// point. The card agreement command accepts only uncompressed P-256/P-384.
/// The point must lie on the curve (ssh-key does not check): an off-curve
/// point would let the peer probe the card's private key.
pub fn ecdh_peer(key_blob: &[u8]) -> Result<(piv::EcdhAlgorithm, Vec<u8>), Error> {
    let key = ssh_key::PublicKey::from_bytes(key_blob).map_err(|_| Error::InvalidKey)?;
    let KeyData::Ecdsa(key) = key.key_data() else {
        return Err(Error::UnsupportedKey);
    };
    let (algorithm, on_curve): (_, fn(&[u8]) -> bool) = match key.curve() {
        ssh_key::EcdsaCurve::NistP256 => (piv::EcdhAlgorithm::EcP256, |point| {
            p256::PublicKey::from_sec1_bytes(point).is_ok()
        }),
        ssh_key::EcdsaCurve::NistP384 => (piv::EcdhAlgorithm::EcP384, |point| {
            p384::PublicKey::from_sec1_bytes(point).is_ok()
        }),
        _ => return Err(Error::UnsupportedKey),
    };
    let point = key.as_sec1_bytes();
    let expected = algorithm
        .key_algorithm()
        .public_key_len()
        .expect("EC public key length");
    if point.len() != expected || point.first() != Some(&4) || !on_curve(point) {
        return Err(Error::InvalidKey);
    }
    Ok((algorithm, point.to_vec()))
}

/// Verify a card-auth challenge result against the certificate's public key.
/// The caller must generate a fresh unpredictable challenge and pin the intended
/// card-auth key independently of this format conversion.
pub fn verify_card_auth(
    identity: &CardIdentity,
    challenge: &[u8],
    card_signature: &[u8],
    kind: SignatureKind,
) -> Result<(), Error> {
    let matches = matches!(
        (identity.kind, kind),
        (KeyKind::P256, SignatureKind::P256)
            | (KeyKind::P384, SignatureKind::P384)
            | (KeyKind::Ed25519, SignatureKind::Ed25519)
            | (
                KeyKind::Rsa(_),
                SignatureKind::RsaSha256 | SignatureKind::RsaSha512
            )
    );
    if !matches {
        return Err(Error::InvalidSignature);
    }
    let key = ssh_key::PublicKey::from_bytes(&identity.key_blob).map_err(|_| Error::InvalidKey)?;
    let signature = signature(kind, card_signature)?;
    let signature =
        Signature::try_from(signature.as_slice()).map_err(|_| Error::InvalidSignature)?;
    Verifier::verify(&key, challenge, &signature).map_err(|_| Error::InvalidSignature)
}
