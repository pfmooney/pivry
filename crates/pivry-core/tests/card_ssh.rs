// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use piv::{
    Identity, PublicKey, Slot,
    test_support::{Script, certificate, get_data},
};
use pivry::ssh::{self, KeyKind, SignatureKind};
use signature::Verifier;

const MESSAGE: &[u8] = include_bytes!("fixtures/message.bin");

fn check(cert: &[u8], raw_signature: &[u8], key_kind: KeyKind, sig_kind: SignatureKind) {
    let card = Identity {
        slot: Slot::CARD_AUTHENTICATION,
        certificate_der: cert.to_vec(),
        public_key: PublicKey { spki_der: vec![] },
    };
    let id = ssh::identity(&card).unwrap();
    assert_eq!(id.kind, key_kind);
    assert!(id.subject.contains("pivry-"));
    let key = ssh_key::PublicKey::from_bytes(&id.key_blob).unwrap();
    let blob = ssh::signature(sig_kind, raw_signature).unwrap();
    let signature = ssh_key::Signature::try_from(blob.as_slice()).unwrap();
    Verifier::verify(&key, MESSAGE, &signature).unwrap();
    assert!(Verifier::verify(&key, b"different", &signature).is_err());
    ssh::verify_card_auth(&id, MESSAGE, raw_signature, sig_kind).unwrap();
    assert!(ssh::verify_card_auth(&id, b"different", raw_signature, sig_kind).is_err());
}

#[test]
fn certificate_and_signature_vectors() {
    check(
        include_bytes!("fixtures/p256.der"),
        include_bytes!("fixtures/p256.sig"),
        KeyKind::P256,
        SignatureKind::P256,
    );
    check(
        include_bytes!("fixtures/p384.der"),
        include_bytes!("fixtures/p384.sig"),
        KeyKind::P384,
        SignatureKind::P384,
    );
    check(
        include_bytes!("fixtures/ed25519.der"),
        include_bytes!("fixtures/ed25519.sig"),
        KeyKind::Ed25519,
        SignatureKind::Ed25519,
    );
    check(
        include_bytes!("fixtures/rsa.der"),
        include_bytes!("fixtures/rsa256.sig"),
        KeyKind::Rsa(piv::RsaSize::Bits2048),
        SignatureKind::RsaSha256,
    );
    check(
        include_bytes!("fixtures/rsa.der"),
        include_bytes!("fixtures/rsa512.sig"),
        KeyKind::Rsa(piv::RsaSize::Bits2048),
        SignatureKind::RsaSha512,
    );
}

#[test]
fn rejects_mismatched_algorithms_and_bad_der() {
    let card = Identity {
        slot: Slot::CARD_AUTHENTICATION,
        certificate_der: include_bytes!("fixtures/p256.der").to_vec(),
        public_key: PublicKey { spki_der: vec![] },
    };
    let id = ssh::identity(&card).unwrap();
    assert!(
        ssh::verify_card_auth(
            &id,
            MESSAGE,
            include_bytes!("fixtures/ed25519.sig"),
            SignatureKind::Ed25519
        )
        .is_err()
    );
    assert!(ssh::signature(SignatureKind::P256, b"invalid").is_err());
    assert!(ssh::signature(SignatureKind::Ed25519, b"short").is_err());
    assert!(ssh::signature(SignatureKind::RsaSha256, b"").is_err());
    let mut malformed = card;
    malformed.certificate_der.truncate(5);
    assert!(ssh::identity(&malformed).is_err());
}

#[test]
fn openssh_public_key_lines_parse_to_blobs() {
    let card = Identity {
        slot: Slot::CARD_AUTHENTICATION,
        certificate_der: include_bytes!("fixtures/p256.der").to_vec(),
        public_key: PublicKey { spki_der: vec![] },
    };
    let id = ssh::identity(&card).unwrap();
    let line = ssh_key::PublicKey::from_bytes(&id.key_blob)
        .unwrap()
        .to_openssh()
        .unwrap();
    let blob = ssh::public_key_blob(&format!("{line} user@host\n")).unwrap();
    assert_eq!(blob, id.key_blob);
    assert!(ssh::public_key_blob("00").is_err());
}

#[test]
fn rsa_sha1_signature_uses_legacy_ssh_algorithm_name() {
    let blob = ssh::signature(SignatureKind::RsaSha1, &[0x33; 128]).unwrap();
    assert_eq!(&blob[..11], b"\0\0\0\x07ssh-rsa");
    assert_eq!(&blob[11..15], &128u32.to_be_bytes());
    assert_eq!(&blob[15..], &[0x33; 128]);
}

#[test]
fn ecdh_peer_extracts_piv_curve_and_uncompressed_point() {
    for (certificate, expected, length) in [
        (
            include_bytes!("fixtures/p256.der").as_slice(),
            piv::EcdhAlgorithm::EcP256,
            65,
        ),
        (
            include_bytes!("fixtures/p384.der").as_slice(),
            piv::EcdhAlgorithm::EcP384,
            97,
        ),
    ] {
        let identity = Identity {
            slot: Slot::KEY_MANAGEMENT,
            certificate_der: certificate.to_vec(),
            public_key: PublicKey { spki_der: vec![] },
        };
        let card = ssh::identity(&identity).unwrap();
        let (algorithm, point) = ssh::ecdh_peer(&card.key_blob).unwrap();
        assert_eq!(algorithm, expected);
        assert_eq!(point.len(), length);
        assert_eq!(point[0], 4);
        // Same length and prefix, but off the curve.
        let mut off_curve = card.key_blob.clone();
        *off_curve.last_mut().unwrap() ^= 1;
        assert_eq!(ssh::ecdh_peer(&off_curve), Err(ssh::Error::InvalidKey));
    }
    let ed = Identity {
        slot: Slot::KEY_MANAGEMENT,
        certificate_der: include_bytes!("fixtures/ed25519.der").to_vec(),
        public_key: PublicKey { spki_der: vec![] },
    };
    let card = ssh::identity(&ed).unwrap();
    assert_eq!(
        ssh::ecdh_peer(&card.key_blob),
        Err(ssh::Error::UnsupportedKey)
    );
}

#[test]
fn piv_apdu_certificate_to_ssh_identity() {
    for (cert, expected) in [
        (&include_bytes!("fixtures/p256.der")[..], KeyKind::P256),
        (&include_bytes!("fixtures/p384.der")[..], KeyKind::P384),
        (
            &include_bytes!("fixtures/ed25519.der")[..],
            KeyKind::Ed25519,
        ),
        (
            &include_bytes!("fixtures/rsa.der")[..],
            KeyKind::Rsa(piv::RsaSize::Bits2048),
        ),
    ] {
        let mut script = Script::selected([(get_data(&[0x5f, 0xc1, 1]), certificate(cert))]);
        let arena = pivry::Arena::new().unwrap();
        let mut session = piv::Session::select(&mut script, &arena).unwrap();
        let card = session.identity(Slot::CARD_AUTHENTICATION).unwrap();
        let ssh = ssh::identity(&card).unwrap();
        assert_eq!(ssh.kind, expected);
        session.finish();
        assert!(script.done());
    }
}
