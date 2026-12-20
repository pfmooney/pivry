// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! X.509 certificates signed with a card key.

use crate::Error;
use piv::{GeneratedPublicKey, RsaSize, Slot};
use rsa::{BigUint, RsaPublicKey};
use sha2::{Digest, Sha256, Sha384};
use signature::{Keypair, Signer};
use std::{cell::RefCell, time::Duration};
use x509_cert::{
    attr::AttributeTypeAndValue,
    builder::{Builder, CertificateBuilder, Profile, RequestBuilder},
    der::{
        self, Any, Encode,
        asn1::{BitString, GeneralizedTime, OctetString, SetOfVec, Utf8StringRef},
        oid::{
            AssociatedOid, ObjectIdentifier,
            db::{rfc4519, rfc5280, rfc5912},
        },
    },
    ext::{
        AsExtension, Extension,
        pkix::{AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages},
    },
    name::{Name, RdnSequence, RelativeDistinguishedName},
    serial_number::SerialNumber,
    spki::{
        self, AlgorithmIdentifierOwned, Document, DynSignatureAlgorithmIdentifier, EncodePublicKey,
        SignatureBitStringEncoding, SubjectPublicKeyInfoOwned,
    },
    time::{Time, Validity},
};

/// Card keys a [`CardSigner`] supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardKey {
    EcP256,
    EcP384,
    Ed25519,
    Rsa(RsaSize),
}

/// A card key as a [`Signer`]. `sign` receives a SHA-256 or SHA-384 digest
/// and returns the card's DER ECDSA or PKCS#1 v1.5 signature.
pub struct CardSigner<F> {
    public: CardPublicKey,
    key: CardKey,
    sign: RefCell<F>,
    error: RefCell<Option<Error>>,
}

/// The public key of a [`CardSigner`].
#[derive(Debug, Clone)]
pub struct CardPublicKey(SubjectPublicKeyInfoOwned);

/// A signature made by a [`CardSigner`].
#[derive(Debug, Clone)]
pub struct CardSignature(Vec<u8>);

impl<F: FnMut(&[u8]) -> Result<Vec<u8>, Error>> CardSigner<F> {
    /// A signer for a NIST P-curve or RSA key the card generated.
    pub fn new(key: &GeneratedPublicKey, sign: F) -> Result<Self, Error> {
        let (key, public) = match key {
            GeneratedPublicKey::EcPoint(point) if point.len() == 65 => {
                let public =
                    p256::PublicKey::from_sec1_bytes(point).map_err(|_| Error::invalid_data())?;
                (CardKey::EcP256, SubjectPublicKeyInfoOwned::from_key(public))
            }
            GeneratedPublicKey::EcPoint(point) if point.len() == 97 => {
                let public =
                    p384::PublicKey::from_sec1_bytes(point).map_err(|_| Error::invalid_data())?;
                (CardKey::EcP384, SubjectPublicKeyInfoOwned::from_key(public))
            }
            GeneratedPublicKey::Ed25519(bytes) => (
                CardKey::Ed25519,
                Ok(SubjectPublicKeyInfoOwned {
                    algorithm: AlgorithmIdentifierOwned {
                        oid: x509_cert::der::oid::db::rfc8410::ID_ED_25519,
                        parameters: None,
                    },
                    subject_public_key: BitString::from_bytes(bytes)
                        .map_err(|_| Error::invalid_data())?,
                }),
            ),
            GeneratedPublicKey::Rsa { modulus, exponent }
                if RsaSize::from_modulus_bytes(modulus.len()).is_some() =>
            {
                let public = RsaPublicKey::new(
                    BigUint::from_bytes_be(modulus),
                    BigUint::from_bytes_be(exponent),
                )
                .map_err(|_| Error::invalid_data())?;
                (
                    CardKey::Rsa(RsaSize::from_modulus_bytes(modulus.len()).expect("checked size")),
                    SubjectPublicKeyInfoOwned::from_key(public),
                )
            }
            _ => return Err(Error::Unsupported("certificate key algorithm")),
        };
        Ok(Self {
            public: CardPublicKey(public.map_err(|_| Error::invalid_data())?),
            key,
            sign: RefCell::new(sign),
            error: RefCell::new(None),
        })
    }
}

impl<F> Keypair for CardSigner<F> {
    type VerifyingKey = CardPublicKey;
    fn verifying_key(&self) -> CardPublicKey {
        self.public.clone()
    }
}

impl<F> DynSignatureAlgorithmIdentifier for CardSigner<F> {
    fn signature_algorithm_identifier(&self) -> spki::Result<AlgorithmIdentifierOwned> {
        Ok(match self.key {
            CardKey::EcP256 => AlgorithmIdentifierOwned {
                oid: rfc5912::ECDSA_WITH_SHA_256,
                parameters: None,
            },
            CardKey::EcP384 => AlgorithmIdentifierOwned {
                oid: rfc5912::ECDSA_WITH_SHA_384,
                parameters: None,
            },
            CardKey::Ed25519 => AlgorithmIdentifierOwned {
                oid: x509_cert::der::oid::db::rfc8410::ID_ED_25519,
                parameters: None,
            },
            CardKey::Rsa(_) => AlgorithmIdentifierOwned {
                oid: rfc5912::SHA_256_WITH_RSA_ENCRYPTION,
                parameters: Some(Any::null()),
            },
        })
    }
}

/// A card failure is kept for the caller; the builder sees an opaque error.
impl<F: FnMut(&[u8]) -> Result<Vec<u8>, Error>> Signer<CardSignature> for CardSigner<F> {
    fn try_sign(&self, message: &[u8]) -> Result<CardSignature, signature::Error> {
        let digest = match self.key {
            CardKey::EcP384 => Sha384::digest(message).to_vec(),
            CardKey::Ed25519 => message.to_vec(),
            _ => Sha256::digest(message).to_vec(),
        };
        (self.sign.borrow_mut())(&digest)
            .map(CardSignature)
            .map_err(|e| {
                *self.error.borrow_mut() = Some(e);
                signature::Error::new()
            })
    }
}

impl EncodePublicKey for CardPublicKey {
    fn to_public_key_der(&self) -> spki::Result<Document> {
        Ok(Document::encode_msg(&self.0)?)
    }
}

impl SignatureBitStringEncoding for CardSignature {
    fn to_bitstring(&self) -> der::Result<BitString> {
        BitString::from_bytes(&self.0)
    }
}

/// Extension `E`, marked non-critical.
struct NonCritical<E>(E);

impl<E: AssociatedOid> AssociatedOid for NonCritical<E> {
    const OID: ObjectIdentifier = E::OID;
}

impl<E: Encode> Encode for NonCritical<E> {
    fn encoded_len(&self) -> der::Result<der::Length> {
        self.0.encoded_len()
    }
    fn encode(&self, writer: &mut impl der::Writer) -> der::Result<()> {
        self.0.encode(writer)
    }
}

impl<E: AssociatedOid + Encode> AsExtension for NonCritical<E> {
    fn critical(&self, _: &Name, _: &[Extension]) -> bool {
        false
    }
}

/// pivy's document-signing purposes (Microsoft, Adobe) for 9C.
const DOC_SIGNING: [ObjectIdentifier; 2] = [
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.311.3.10.3.12"),
    ObjectIdentifier::new_unwrap("1.2.840.113583.1.1.5"),
];

/// Which of pivy's templates [`usage`] follows.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Template {
    Certificate,
    Request,
}

/// Key usage and extended key usage (EKU) for a template.
struct Usage {
    key: KeyUsage,
    /// EKU purposes; none omits the extension.
    purposes: Vec<ObjectIdentifier>,
    purposes_critical: bool,
}

/// pivy's template extensions for `slot` and `key`: critical
/// `basicConstraints CA:FALSE`, critical key usage, and extended key usage
/// (critical only in the 9C request). The certificate and request differ
/// only for 9C (`user-email`); all other slots use `user-auth`, or
/// `user-key-mgmt` for 9D.
fn usage(slot: Slot, key: CardKey, template: Template) -> Result<Usage, Error> {
    use KeyUsages::*;
    let [ms, adobe] = DOC_SIGNING;
    let of = |key, purposes| Usage {
        key: KeyUsage(key),
        purposes,
        purposes_critical: false,
    };
    Ok(match slot {
        Slot::KEY_MANAGEMENT => of(KeyAgreement | KeyEncipherment | DataEncipherment, vec![]),
        Slot::SIGNATURE if template == Template::Request => Usage {
            purposes_critical: true,
            ..of(
                DigitalSignature
                    | KeyAgreement
                    | KeyEncipherment
                    | DataEncipherment
                    | NonRepudiation,
                vec![rfc5280::ID_KP_EMAIL_PROTECTION, ms, adobe],
            )
        },
        Slot::SIGNATURE => of(
            DigitalSignature | KeyAgreement | KeyEncipherment,
            vec![
                rfc5280::ID_KP_CLIENT_AUTH,
                rfc5280::ID_KP_EMAIL_PROTECTION,
                ms,
                adobe,
            ],
        ),
        Slot::AUTHENTICATION | Slot::CARD_AUTHENTICATION => of(
            match key {
                CardKey::Rsa(_) => DigitalSignature | KeyEncipherment,
                _ => DigitalSignature.into(),
            },
            vec![rfc5280::ID_KP_CLIENT_AUTH],
        ),
        slot if (0x82..=0x95).contains(&slot.id()) => {
            return usage(Slot::AUTHENTICATION, key, template);
        }
        _ => return Err(Error::Unsupported("certificate slot and key algorithm")),
    })
}

/// Add the [`usage`] extensions to a certificate or request builder.
macro_rules! add_usage {
    ($builder:ident, $usage:expr) => {{
        let Usage {
            key,
            purposes,
            purposes_critical,
        } = $usage;
        $builder.add_extension(&BasicConstraints {
            ca: false,
            path_len_constraint: None,
        })?;
        $builder.add_extension(&key)?;
        if purposes.is_empty() {
            // No extended key usage extension.
        } else if purposes_critical {
            $builder.add_extension(&ExtendedKeyUsage(purposes))?
        } else {
            $builder.add_extension(&NonCritical(ExtendedKeyUsage(purposes)))?
        }
    }};
}

/// Self-signed DER certificate for a standard slot, as pivy's setup issues
/// it: subject CN only, valid from `not_before` (since the Unix epoch) for
/// `lifetime`, the [`usage`] extensions by slot, and an authority key ID of
/// SHA-256(public key)[..20].
pub(crate) fn self_signed<F: FnMut(&[u8]) -> Result<Vec<u8>, Error>>(
    slot: Slot,
    signer: &CardSigner<F>,
    common_name: &str,
    serial: [u8; 20],
    not_before: Duration,
    lifetime: Duration,
) -> Result<Vec<u8>, Error> {
    let usage = usage(slot, signer.key, Template::Certificate)?;
    let not_after = not_before
        .checked_add(lifetime)
        .ok_or(Error::InvalidInput("certificate lifetime out of range"))?;
    let time = |since_epoch| {
        GeneralizedTime::from_unix_duration(since_epoch)
            .map(Time::GeneralTime)
            .map_err(|_| Error::InvalidInput("certificate lifetime out of range"))
    };
    let validity = Validity {
        not_before: time(not_before)?,
        not_after: time(not_after)?,
    };
    let public = signer.public.0.clone();
    let key_id = Sha256::digest(public.subject_public_key.raw_bytes());
    let encoded = || {
        let cn = AttributeTypeAndValue {
            oid: rfc4519::CN,
            value: Any::encode_from(&Utf8StringRef::new(common_name)?)?,
        };
        let subject = RdnSequence(vec![RelativeDistinguishedName(SetOfVec::try_from(vec![
            cn,
        ])?)]);
        let mut serial = serial;
        serial[0] &= 0x7f;
        serial[19] |= 1;
        let mut builder = CertificateBuilder::new(
            Profile::Manual { issuer: None },
            SerialNumber::new(&serial)?,
            validity,
            subject,
            public,
            signer,
        )?;
        builder.add_extension(&AuthorityKeyIdentifier {
            key_identifier: Some(OctetString::new(&key_id[..20])?),
            ..Default::default()
        })?;
        add_usage!(builder, usage);
        Ok::<_, x509_cert::builder::Error>(builder.build::<CardSignature>()?.to_der()?)
    };
    encoded().map_err(|_| signer.error.take().unwrap_or_else(Error::invalid_data))
}

/// PKCS#10 DER request signed by a card key in `slot`, requesting the
/// [`usage`] extensions. The subject is the same CN used by the basic
/// self-signed certificate path.
pub(crate) fn request<F: FnMut(&[u8]) -> Result<Vec<u8>, Error>>(
    slot: Slot,
    signer: &CardSigner<F>,
    common_name: &str,
) -> Result<Vec<u8>, Error> {
    let usage = usage(slot, signer.key, Template::Request)?;
    let encoded = || {
        let cn = AttributeTypeAndValue {
            oid: rfc4519::CN,
            value: Any::encode_from(&Utf8StringRef::new(common_name)?)?,
        };
        let subject = RdnSequence(vec![RelativeDistinguishedName(SetOfVec::try_from(vec![
            cn,
        ])?)]);
        let mut builder = RequestBuilder::new(subject, signer)?;
        add_usage!(builder, usage);
        Ok::<_, x509_cert::builder::Error>(builder.build::<CardSignature>()?.to_der()?)
    };
    encoded().map_err(|_| signer.error.take().unwrap_or_else(Error::invalid_data))
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{
        DerSignature, SigningKey,
        signature::hazmat::{PrehashSigner, PrehashVerifier},
    };
    use x509_cert::{Certificate, der::Decode};

    const NOW: Duration = Duration::from_secs(1_700_000_000);
    const DAY: Duration = Duration::from_secs(86_400);

    fn p256() -> (SigningKey, GeneratedPublicKey) {
        let signing = SigningKey::from_bytes((&[7u8; 32]).into()).unwrap();
        let point = signing.verifying_key().to_encoded_point(false);
        (
            signing,
            GeneratedPublicKey::EcPoint(point.as_bytes().to_vec()),
        )
    }

    /// Extensions as (OID, critical, DER value).
    fn extensions(cert: &Certificate) -> Vec<(String, bool, String)> {
        listed(cert.tbs_certificate.extensions.as_deref().unwrap())
    }

    fn listed(extensions: &[Extension]) -> Vec<(String, bool, String)> {
        extensions
            .iter()
            .map(
                |Extension {
                     extn_id,
                     critical,
                     extn_value,
                 }| {
                    (
                        extn_id.to_string(),
                        *critical,
                        crate::Hex(extn_value.as_bytes()).to_string(),
                    )
                },
            )
            .collect()
    }

    const AKI: &str = "2.5.29.35";
    const BC: &str = "2.5.29.19";
    const KU: &str = "2.5.29.15";
    const EKU: &str = "2.5.29.37";

    /// Decoded fields match what rcgen issued for the same template.
    #[test]
    fn software_p256_certificate_matches_rcgen_template() {
        let (signing, key) = p256();
        let signer = CardSigner::new(&key, |digest: &[u8]| {
            let signature: DerSignature = signing.sign_prehash(digest).unwrap();
            Ok(signature.as_bytes().to_vec())
        })
        .unwrap();
        let der = self_signed(
            Slot::AUTHENTICATION,
            &signer,
            "card auth",
            [0x89; 20],
            NOW,
            DAY * 365 * 30,
        )
        .unwrap();
        let cert = Certificate::from_der(&der).unwrap();
        let tbs = &cert.tbs_certificate;
        assert_eq!(tbs.version, x509_cert::Version::V3);
        assert_eq!(
            tbs.serial_number.as_bytes(),
            [&[0x09][..], &[0x89; 19]].concat()
        );
        assert_eq!(tbs.subject.to_string(), "CN=card auth");
        assert_eq!(tbs.issuer, tbs.subject);
        assert!(matches!(tbs.validity.not_before, Time::UtcTime(_)));
        assert!(matches!(tbs.validity.not_after, Time::GeneralTime(_)));
        assert_eq!(tbs.validity.not_before.to_unix_duration(), NOW);
        assert_eq!(
            tbs.validity.not_after.to_unix_duration(),
            NOW + DAY * 365 * 30
        );
        assert_eq!(tbs.signature.oid, rfc5912::ECDSA_WITH_SHA_256);
        assert_eq!(tbs.signature.parameters, None);
        assert_eq!(cert.signature_algorithm, tbs.signature);
        let spki = &tbs.subject_public_key_info;
        assert_eq!(spki.algorithm.oid, rfc5912::ID_EC_PUBLIC_KEY);
        assert_eq!(
            extensions(&cert),
            [
                (
                    AKI.into(),
                    false,
                    "30168014c8f193e678e762f9c4b28fc9e11a6e43d5cd792d".into()
                ),
                (BC.into(), true, "3000".into()),
                (KU.into(), true, "03020780".into()),
                (EKU.into(), false, "300a06082b06010505070302".into()),
            ]
        );
        let digest = Sha256::digest(tbs.to_der().unwrap());
        let signature =
            p256::ecdsa::Signature::from_der(cert.signature.as_bytes().unwrap()).unwrap();
        signing
            .verifying_key()
            .verify_prehash(&digest, &signature)
            .unwrap();
    }

    #[test]
    fn slot_templates_and_rsa() {
        let (_, ec) = p256();
        let rsa = GeneratedPublicKey::Rsa {
            modulus: vec![0x81; 256],
            exponent: vec![1, 0, 1],
        };
        let ed = GeneratedPublicKey::Ed25519([9; 32]);
        const AUTH_EC: &str = "03020780";
        const AUTH_RSA: &str = "030205a0";
        const KEY_MGMT: &str = "03020338";
        const CLIENT: &[&str] = &["1.3.6.1.5.5.7.3.2"];
        let email: &[&str] = &[
            "1.3.6.1.5.5.7.3.4",
            "1.3.6.1.4.1.311.3.10.3.12",
            "1.2.840.113583.1.1.5",
        ];
        let sign_cert = &[CLIENT, email].concat()[..];
        let (auth, card, sign, mgmt) = (
            Slot::AUTHENTICATION,
            Slot::CARD_AUTHENTICATION,
            Slot::SIGNATURE,
            Slot::KEY_MANAGEMENT,
        );
        let (r82, r95) = (Slot::try_from(0x82).unwrap(), Slot::try_from(0x95).unwrap());
        // (slot, key, request?, KU, EKU, EKU critical), as pivy's templates.
        for (slot, key, csr, usage, purposes, critical) in [
            (auth, &ec, false, AUTH_EC, CLIENT, false),
            (auth, &rsa, false, AUTH_RSA, CLIENT, false),
            (auth, &ed, true, AUTH_EC, CLIENT, false),
            (card, &rsa, true, AUTH_RSA, CLIENT, false),
            (card, &ed, false, AUTH_EC, CLIENT, false),
            (r82, &rsa, false, AUTH_RSA, CLIENT, false),
            (r95, &ec, true, AUTH_EC, CLIENT, false),
            (sign, &rsa, false, "030203a8", sign_cert, false),
            (sign, &ec, true, "030203f8", email, true),
            (mgmt, &ec, false, KEY_MGMT, &[], false),
            (mgmt, &rsa, true, KEY_MGMT, &[], false),
            (mgmt, &ed, false, KEY_MGMT, &[], false),
        ] {
            let mut digests = 0;
            let signer = CardSigner::new(key, |digest: &[u8]| {
                if !matches!(key, GeneratedPublicKey::Ed25519(_)) {
                    assert_eq!(digest.len(), 32);
                }
                digests += 1;
                Ok(vec![1, 2, 3])
            })
            .unwrap();
            let found = if csr {
                let der = request(slot, &signer, "req test").unwrap();
                let req = x509_cert::request::CertReq::from_der(&der).unwrap();
                let attribute = req.info.attributes.get(0).unwrap();
                assert_eq!(attribute.oid.to_string(), "1.2.840.113549.1.9.14");
                let requested = x509_cert::request::ExtensionReq::from_der(
                    &attribute.values.get(0).unwrap().to_der().unwrap(),
                )
                .unwrap();
                listed(&requested.0)
            } else {
                let der = self_signed(slot, &signer, "setup test", [1; 20], NOW, DAY).unwrap();
                let cert = Certificate::from_der(&der).unwrap();
                assert_eq!(cert.signature.raw_bytes(), [1, 2, 3]);
                let found = extensions(&cert);
                assert_eq!(found[0].0, AKI);
                found[1..].to_vec()
            };
            drop(signer);
            assert_eq!(digests, 1);
            let context = format!("slot {slot} {key:?} request {csr}");
            assert_eq!(found[0], (BC.into(), true, "3000".into()), "{context}");
            assert_eq!(found[1], (KU.into(), true, usage.into()), "{context}");
            assert_eq!(
                found.len(),
                2 + usize::from(!purposes.is_empty()),
                "{context}"
            );
            if !purposes.is_empty() {
                let oids = purposes.iter().map(|oid| oid.parse().unwrap()).collect();
                let value = crate::Hex(&ExtendedKeyUsage(oids).to_der().unwrap()).to_string();
                assert_eq!(found[2], (EKU.into(), critical, value), "{context}");
            }
        }
        let signer = CardSigner::new(&ec, |_: &[u8]| Ok(vec![0])).unwrap();
        assert!(self_signed(Slot::ATTESTATION, &signer, "x", [1; 20], NOW, DAY).is_err());
        assert!(request(Slot::ATTESTATION, &signer, "x").is_err());
        let tbs = Certificate::from_der(
            &self_signed(
                Slot::SIGNATURE,
                &CardSigner::new(&rsa, |_: &[u8]| Ok(vec![0])).unwrap(),
                "rsa",
                [1; 20],
                NOW,
                DAY,
            )
            .unwrap(),
        )
        .unwrap()
        .tbs_certificate;
        assert_eq!(tbs.signature.oid, rfc5912::SHA_256_WITH_RSA_ENCRYPTION);
        assert_eq!(tbs.signature.parameters, Some(Any::null()));
        assert_eq!(
            tbs.subject_public_key_info.algorithm.oid,
            rfc5912::RSA_ENCRYPTION
        );
    }

    #[test]
    fn keeps_card_error_for_a_supported_slot() {
        let (_, ec) = p256();
        let signer = CardSigner::new(&ec, |_: &[u8]| Err(Error::AuthRequired)).unwrap();
        assert!(matches!(
            self_signed(Slot::SIGNATURE, &signer, "x", [1; 20], NOW, DAY),
            Err(Error::AuthRequired)
        ));
        assert!(matches!(
            self_signed(Slot::AUTHENTICATION, &signer, "x", [1; 20], NOW, DAY),
            Err(Error::AuthRequired)
        ));
        assert!(
            CardSigner::new(&GeneratedPublicKey::EcPoint(vec![4; 65]), |_: &[u8]| Ok(
                vec![]
            ))
            .is_err()
        );
    }

    #[test]
    fn larger_rsa_and_p384_use_matching_signature_algorithms() {
        for size in [384, 512] {
            let mut modulus = vec![0x81; size];
            modulus[size - 1] |= 1;
            let key = GeneratedPublicKey::Rsa {
                modulus,
                exponent: vec![1, 0, 1],
            };
            let signer = CardSigner::new(&key, |digest: &[u8]| {
                assert_eq!(digest.len(), 32);
                Ok(vec![0x5a; size])
            })
            .unwrap();
            let der = self_signed(Slot::AUTHENTICATION, &signer, "rsa", [1; 20], NOW, DAY).unwrap();
            let cert = Certificate::from_der(&der).unwrap();
            assert_eq!(
                cert.signature_algorithm.oid,
                rfc5912::SHA_256_WITH_RSA_ENCRYPTION
            );
            assert_eq!(cert.signature.as_bytes().unwrap().len(), size);
            let request = request(Slot::AUTHENTICATION, &signer, "rsa").unwrap();
            let csr = x509_cert::request::CertReq::from_der(&request).unwrap();
            assert_eq!(csr.algorithm.oid, rfc5912::SHA_256_WITH_RSA_ENCRYPTION);
        }

        use p384::elliptic_curve::sec1::ToEncodedPoint;
        let key = p384::SecretKey::from_slice(&[7; 48]).unwrap();
        let public = GeneratedPublicKey::EcPoint(
            key.public_key().to_encoded_point(false).as_bytes().to_vec(),
        );
        let signer = CardSigner::new(&public, |digest: &[u8]| {
            assert_eq!(digest.len(), 48);
            Ok(vec![0x30, 6, 2, 1, 1, 2, 1, 1])
        })
        .unwrap();
        let der = self_signed(Slot::KEY_MANAGEMENT, &signer, "p384", [2; 20], NOW, DAY).unwrap();
        let cert = Certificate::from_der(&der).unwrap();
        assert_eq!(cert.signature_algorithm.oid, rfc5912::ECDSA_WITH_SHA_384);
    }

    #[test]
    fn ed25519_signs_the_request_message_without_prehashing() {
        let signing = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let public = GeneratedPublicKey::Ed25519(signing.verifying_key().to_bytes());
        let signer = CardSigner::new(&public, |message: &[u8]| {
            assert!(message.len() > 48);
            Ok(signing.sign(message).to_bytes().to_vec())
        })
        .unwrap();
        let der = request(Slot::SIGNATURE, &signer, "ed25519").unwrap();
        let csr = x509_cert::request::CertReq::from_der(&der).unwrap();
        assert_eq!(
            csr.algorithm.oid,
            x509_cert::der::oid::db::rfc8410::ID_ED_25519
        );
    }
}
