// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::collections::VecDeque;
use std::io::Read;

use buffers::{Arena, SecretBuffer};
use piv::{
    ManagementAlgorithm, ManagementKey, PrintedInformation, Session, Slot, Transport,
    YubiKeyMetadata, test_support::Script,
};

const CHALLENGE: &[u8] = &[0, 0x87, 0x08, 0x9b, 4, 0x7c, 2, 0x81, 0, 0];

fn arena() -> Arena {
    Arena::new().unwrap()
}

/// AES-128 key 00..0F, answered by [`admin_auth`].
fn admin_key() -> ManagementKey {
    let key: Vec<u8> = (0..16).collect();
    ManagementKey::from_buffer(
        ManagementAlgorithm::Aes128,
        SecretBuffer::copy_from(&arena(), &key).unwrap(),
    )
    .unwrap()
}

/// Scripted management-key authentication with [`admin_key`].
fn admin_auth() -> [(Vec<u8>, Vec<u8>); 2] {
    let mut challenge = vec![0x7c, 0x12, 0x81, 0x10];
    challenge.extend((0..16).map(|i| i * 0x11));
    challenge.extend([0x90, 0]);
    let mut response = vec![0, 0x87, 0x08, 0x9b, 20, 0x7c, 18, 0x82, 16];
    response.extend([
        0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5,
        0x5a, 0,
    ]);
    [(CHALLENGE.to_vec(), challenge), (response, vec![0x90, 0])]
}

#[test]
fn printed_information_get_and_put_use_correct_object_tag() {
    let [challenge, response] = admin_auth();
    let mut script = Script::selected([
        (
            vec![0, 0xcb, 0x3f, 0xff, 5, 0x5c, 3, 0x5f, 0xc1, 9, 0],
            vec![0x53, 5, 1, 3, b'A', b'd', b'a', 0x90, 0],
        ),
        challenge,
        response,
        (
            vec![
                0, 0xdb, 0x3f, 0xff, 12, 0x5c, 3, 0x5f, 0xc1, 9, 0x53, 5, 1, 3, b'A', b'd', b'a', 0,
            ],
            vec![0x90, 0],
        ),
    ]);
    let mut session = Session::select(&mut script, &arena()).unwrap();
    let info: PrintedInformation = session.printed_information().unwrap();
    assert_eq!(info.name.as_deref(), Some("Ada"));
    let mut admin = session.authenticate(&admin_key()).unwrap();
    admin.write_printed_information(&info).unwrap();
    session.finish();
    assert!(script.done());
    assert!(script.reset());
}

#[test]
fn gzip_write_sets_compression_flag_and_round_trips() {
    let certificate = vec![0x30; 300];
    struct GzipTransport {
        certificate: Vec<u8>,
        auth: VecDeque<(Vec<u8>, Vec<u8>)>,
        wrote: bool,
    }
    impl Transport for GzipTransport {
        type Error = &'static str;
        fn transmit(&mut self, command: &[u8], out: &mut [u8]) -> Result<usize, Self::Error> {
            let reply = match command[1] {
                0xa4 => vec![0x90, 0],
                0x87 => {
                    let (expected, reply) = self.auth.pop_front().unwrap();
                    assert_eq!(command, expected);
                    reply
                }
                _ => Vec::new(),
            };
            if !reply.is_empty() {
                out[..reply.len()].copy_from_slice(&reply);
                return Ok(reply.len());
            }
            assert_eq!(
                &command[..5],
                &[0, 0xdb, 0x3f, 0xff, command.len() as u8 - 6]
            );
            assert_eq!(&command[5..10], &[0x5c, 3, 0x5f, 0xc1, 0x0a]);
            assert_eq!(command[10], 0x53);
            let size = command[11] as usize;
            let object = &command[12..12 + size];
            assert_eq!(object[0], 0x70);
            let compressed_len = object[1] as usize;
            assert_eq!(&object[2 + compressed_len..], &[0x71, 1, 1]);
            let mut decoded = Vec::new();
            flate2::read::GzDecoder::new(&object[2..2 + compressed_len])
                .read_to_end(&mut decoded)
                .unwrap();
            assert_eq!(decoded, self.certificate);
            self.wrote = true;
            out[..2].copy_from_slice(&[0x90, 0]);
            Ok(2)
        }
        fn require_reset(&mut self) {}
    }
    let mut transport = GzipTransport {
        certificate: certificate.clone(),
        auth: admin_auth().into(),
        wrote: false,
    };
    let mut session = Session::select(&mut transport, &arena()).unwrap();
    session
        .authenticate(&admin_key())
        .unwrap()
        .write_certificate(
            Slot::SIGNATURE,
            &certificate,
            piv::CertificateCompression::Gzip,
        )
        .unwrap();
    session.finish();
    assert!(transport.wrote && transport.auth.is_empty());
}

#[test]
fn older_yubikey_metadata_reads_attestation_policy_extension() {
    let certificate = include_bytes!("fixtures/attestation-policy.der");
    let parsed = YubiKeyMetadata::from_attestation_certificate(certificate).unwrap();
    assert_eq!(parsed.pin_policy, Some(piv::yubikey::PinPolicy::Once));
    assert_eq!(parsed.touch_policy, Some(piv::yubikey::TouchPolicy::Cached));
    assert_eq!(parsed.origin, None);
    assert!(
        YubiKeyMetadata::from_attestation_certificate(include_bytes!("fixtures/no-policy.der"))
            .is_err()
    );
    let mut response = certificate.to_vec();
    response.extend([0x90, 0]);
    let mut script = Script::selected([
        (vec![0, 0xfd, 0, 0, 0], vec![5, 2, 0, 0x90, 0]),
        (vec![0, 0xf9, 0x9c, 0, 0], response),
    ]);
    let mut session = Session::select(&mut script, &arena()).unwrap();
    let mut yubikey = session.yubikey().unwrap();
    let metadata = yubikey
        .metadata(piv::yubikey::MetadataTarget::Key(Slot::SIGNATURE))
        .unwrap();
    assert_eq!(metadata.requires_pin(), Some(true));
    assert_eq!(metadata.requires_touch(), Some(true));
    assert_eq!(metadata.origin, None);
    session.finish();
    assert!(script.done());
}
