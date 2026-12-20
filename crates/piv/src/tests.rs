// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use super::*;
use crate::apdu::object_response_len;
use crate::test_support::{OK, SELECT, Script, get_data};
use std::collections::VecDeque;
fn arena() -> Arena {
    Arena::new().unwrap()
}
fn pin(bytes: &[u8]) -> PinCode {
    PinCode::from_buffer(SecretBuffer::copy_from(&arena(), bytes).unwrap()).unwrap()
}
fn guarded(bytes: &[u8]) -> SecretBuffer {
    SecretBuffer::copy_from(&arena(), bytes).unwrap()
}
#[test]
fn select_chains_and_pin_reports_retries() {
    let mut script = Script::new(VecDeque::from([
        (SELECT.to_vec(), vec![0x61, 2]),
        (vec![0, 0xc0, 0, 0, 2], vec![0x61, 0, 0x90, 0]),
        (vec![0, 0x20, 0, 0x80], vec![0x63, 0xc3]),
        (
            vec![
                0, 0x20, 0, 0x80, 8, b'1', b'2', b'3', b'4', 0xff, 0xff, 0xff, 0xff,
            ],
            vec![0x63, 0xc2],
        ),
        (vec![0, 0x20, 0xff, 0x80], vec![0x90, 0]),
    ]));
    let mut session = Session::select(&mut script, &arena()).unwrap();
    assert_eq!(session.select_response(), &[0x61, 0]);
    assert_eq!(
        session.pin_status(PinCodeRef::Application).unwrap(),
        PinStatus::Unverified { retries: 3 }
    );
    assert!(matches!(
        session.verify_pin(PinCodeRef::Application, &pin(b"1234")),
        Err(Error::Status(status)) if status == Status::from_retries(2).unwrap()
    ));
    session.clear_pin(PinCodeRef::Application).unwrap();
    session.finish();
    assert!(script.done());
    assert!(!script.reset());
}

const VERIFY_1234: &[u8] = &[
    0, 0x20, 0, 0x80, 8, b'1', b'2', b'3', b'4', 0xff, 0xff, 0xff, 0xff,
];
const CLEAR: &[u8] = &[0, 0x20, 0xff, 0x80];

fn verify_script(reply: Option<&[u8]>, clear: bool) -> Script {
    let mut script = Script::selected([]);
    script.push(VERIFY_1234.to_vec(), reply.map(<[u8]>::to_vec));
    if clear {
        script.push(CLEAR.to_vec(), Some(OK.to_vec()));
    }
    script
}

#[test]
fn verified_pin_arms_reset_on_finish() {
    let mut script = verify_script(Some(&[0x90, 0]), false);
    let mut session = Session::select(&mut script, &arena()).unwrap();
    session
        .verify_pin(PinCodeRef::Application, &pin(b"1234"))
        .unwrap();
    session.finish();
    assert!(script.done());
    assert!(script.reset());
}

#[test]
fn both_verified_pin_references_arm_reset() {
    let mut global_verify = VERIFY_1234.to_vec();
    global_verify[3] = PinCodeRef::Global.reference();
    let mut script = Script::selected([]);
    script.push(VERIFY_1234.to_vec(), Some(OK.to_vec()));
    script.push(global_verify, Some(OK.to_vec()));
    let mut session = Session::select(&mut script, &arena()).unwrap();
    session
        .verify_pin(PinCodeRef::Application, &pin(b"1234"))
        .unwrap();
    session
        .verify_pin(PinCodeRef::Global, &pin(b"1234"))
        .unwrap();
    session.finish();
    assert!(script.done());
    assert!(script.reset());
}

#[test]
fn unsupported_clear_does_not_affect_session_finish() {
    let mut script = verify_script(Some(&OK), false);
    script.push(CLEAR.to_vec(), Some(vec![0x6a, 0x80]));
    let mut session = Session::select(&mut script, &arena()).unwrap();
    session
        .verify_pin(PinCodeRef::Application, &pin(b"1234"))
        .unwrap();
    assert!(matches!(
        session.clear_pin(PinCodeRef::Application),
        Err(Error::Status(Status(0x6a80)))
    ));
    session.finish();
    assert!(script.done());
    assert!(script.reset());
}

#[test]
fn verified_pin_arms_reset_on_drop() {
    let mut script = verify_script(Some(&[0x90, 0]), false);
    let mut session = Session::select(&mut script, &arena()).unwrap();
    session
        .verify_pin(PinCodeRef::Application, &pin(b"1234"))
        .unwrap();
    drop(session);
    assert!(script.done());
    assert!(script.reset());
}

#[test]
fn explicit_clear_is_not_repeated() {
    let mut script = verify_script(Some(&[0x90, 0]), true);
    let mut session = Session::select(&mut script, &arena()).unwrap();
    session
        .verify_pin(PinCodeRef::Application, &pin(b"1234"))
        .unwrap();
    session.clear_pin(PinCodeRef::Application).unwrap();
    session.finish();
    assert!(script.done());
    assert!(script.reset());
}

#[test]
fn wrong_pin_neither_arms_reset_nor_clears() {
    let mut script = verify_script(Some(&[0x63, 0xc2]), false);
    let mut session = Session::select(&mut script, &arena()).unwrap();
    assert!(matches!(
        session.verify_pin(PinCodeRef::Application, &pin(b"1234")),
        Err(Error::Status(status)) if status.retries() == Some(2)
    ));
    session.finish();
    assert!(script.done());
    assert!(!script.reset());
}

#[derive(Debug, Clone, Copy)]
enum Want {
    Ok,
    Status(u16),
    Transport,
    Malformed,
}

type AuthRun = Box<dyn Fn(&mut Session<&mut Script>) -> Result<(), Error<std::io::Error>>>;

struct AuthOp {
    name: String,
    prefix: Vec<(Vec<u8>, Vec<u8>)>,
    command: Vec<u8>,
    run: AuthRun,
}

fn auth_ops() -> Vec<AuthOp> {
    let verify = |reference| [&[0, 0x20, 0, reference, 8][..], b"1234\xff\xff\xff\xff"].concat();
    let update = |ins, reference| {
        [
            &[0, ins, 0, reference, 16][..],
            b"1234\xff\xff\xff\xff5678\xff\xff\xff\xff",
        ]
        .concat()
    };
    let op = |name: &str, command, run: AuthRun| AuthOp {
        name: name.into(),
        prefix: Vec::new(),
        command,
        run,
    };
    let puk =
        |value: &[u8]| Puk::from_buffer(SecretBuffer::copy_from(&arena(), value).unwrap()).unwrap();
    let mut ops = vec![
        op(
            "verify application",
            verify(0x80),
            Box::new(|s| s.verify_pin(PinCodeRef::Application, &pin(b"1234"))),
        ),
        op(
            "verify global",
            verify(0),
            Box::new(|s| s.verify_pin(PinCodeRef::Global, &pin(b"1234"))),
        ),
        op(
            "change pin",
            update(0x24, 0x80),
            Box::new(|s| s.change_pin(PinCodeRef::Application, &pin(b"1234"), &pin(b"5678"))),
        ),
        op(
            "change puk",
            update(0x24, 0x81),
            Box::new(move |s| s.change_puk(&puk(b"1234"), &puk(b"5678"))),
        ),
        op(
            "reset pin",
            update(0x2c, 0x80),
            Box::new(move |s| s.reset_pin(PinCodeRef::Application, &puk(b"1234"), &pin(b"5678"))),
        ),
        op(
            "occ",
            vec![0, 0x20, 0, 0x96, 3, 1, 2, 3],
            Box::new(|s| s.verify_occ(OccReference::Primary, &guarded(&[1, 2, 3]))),
        ),
    ];
    for algorithm in [
        ManagementAlgorithm::TripleDes,
        ManagementAlgorithm::Aes128,
        ManagementAlgorithm::Aes192,
        ManagementAlgorithm::Aes256,
    ] {
        let (id, key_len) = algorithm.parameters();
        let block = if algorithm == ManagementAlgorithm::TripleDes {
            8
        } else {
            16
        };
        let key: Vec<u8> = (0..key_len as u8).collect();
        let challenge: Vec<u8> = (0..block).map(|i| i * 0x11).collect();
        let answer = admin::encrypt_challenge(&arena(), algorithm, &key, &challenge).unwrap();
        let reply = [&[0x7c, block + 2, 0x81, block][..], &challenge, &OK].concat();
        let command = [
            &[0, 0x87, id, 0x9b, block + 4, 0x7c, block + 2, 0x82, block][..],
            answer.expose(),
            &[0],
        ]
        .concat();
        ops.push(AuthOp {
            name: format!("management {algorithm:?}"),
            prefix: vec![(vec![0, 0x87, id, 0x9b, 4, 0x7c, 2, 0x81, 0, 0], reply)],
            command,
            run: Box::new(move |s| {
                let buffer = SecretBuffer::copy_from(&arena(), &key).unwrap();
                s.authenticate(&ManagementKey::from_buffer(algorithm, buffer).unwrap())
                    .map(drop)
            }),
        });
    }
    ops
}

/// Replies to the authentication command, then to each GET RESPONSE;
/// expected result; whether the reset is armed.
type AuthCase = (Vec<Option<Vec<u8>>>, Want, bool);

fn auth_cases() -> Vec<AuthCase> {
    let sw = |sw: u16| Some(sw.to_be_bytes().to_vec());
    let mut cases = vec![
        (vec![sw(0x9000)], Want::Ok, true),
        (vec![None], Want::Transport, true),
        (vec![Some(vec![0x90])], Want::Malformed, true),
        (vec![sw(0x1234)], Want::Malformed, true),
        (vec![sw(0x6100), sw(0x9000)], Want::Ok, true),
        (vec![sw(0x6100), sw(0x6a80)], Want::Malformed, true),
        (vec![sw(0x6100), sw(0x6f00)], Want::Malformed, true),
        (vec![sw(0x6100), None], Want::Transport, true),
    ];
    let rejected = [
        0x63c2, 0x63c0, 0x6983, 0x6982, 0x6700, 0x6a80, 0x6a81, 0x6a86, 0x6a88, 0x6d00, 0x6e00,
    ];
    let indeterminate = [0x6f00, 0x9001, 0x6300, 0x6281, 0x6581, 0x6985];
    cases.extend(rejected.map(|s| (vec![sw(s)], Want::Status(s), false)));
    cases.extend(indeterminate.map(|s| (vec![sw(s)], Want::Status(s), true)));
    cases
}

#[test]
fn authentication_arms_reset_unless_definitively_rejected() {
    let arena = arena();
    for op in auth_ops() {
        for (replies, want, armed) in auth_cases() {
            let mut script = Script::selected(op.prefix.clone());
            let mut command = op.command.clone();
            for reply in &replies {
                script.push(command, reply.clone());
                command = vec![0, 0xc0, 0, 0, 0];
            }
            let mut session = Session::select(&mut script, &arena).unwrap();
            let result = (op.run)(&mut session);
            let script = session.finish();
            let context = format!("{} {replies:02x?}: {result:?}", op.name);
            assert!(
                match (&result, want) {
                    (Ok(()), Want::Ok)
                    | (Err(Error::Transport(_)), Want::Transport)
                    | (Err(Error::MalformedResponse), Want::Malformed) => true,
                    (Err(Error::Status(status)), Want::Status(sw)) => u16::from(*status) == sw,
                    _ => false,
                },
                "{context}"
            );
            assert_eq!(script.take_reset(), armed, "{context}");
            script.finish();
        }
    }
}

#[test]
fn chained_occ_arms_unless_a_chunk_is_rejected() {
    let first = [&[0x10, 0x20, 0, 0x96, 255][..], &[0x42; 255]].concat();
    for (reply, armed) in [(None, true), (Some(vec![0x6a, 0x80]), false)] {
        let mut script = Script::selected([]);
        script.push(first.clone(), reply);
        let mut session = Session::select(&mut script, &arena()).unwrap();
        assert!(
            session
                .verify_occ(OccReference::Primary, &guarded(&[0x42; 300]))
                .is_err()
        );
        assert_eq!(session.finish().take_reset(), armed);
        script.finish();
    }
}

#[test]
fn chain_broken_by_get_response_is_malformed() {
    let mut script = Script::selected([
        (get_data(&[0x5f, 0xc1, 2]), vec![0x61, 0]),
        (vec![0, 0xc0, 0, 0, 0], vec![0x6a, 0x82]),
    ]);
    let mut session = Session::select(&mut script, &arena()).unwrap();
    assert!(matches!(
        session.read_public_object(PublicObject::Chuid),
        Err(Error::MalformedResponse)
    ));
    assert!(!session.finish().take_reset());
    script.finish();
}

#[test]
fn short_select_response_is_malformed() {
    let mut script = Script::new(VecDeque::from([(SELECT.to_vec(), vec![0x90])]));
    assert!(matches!(
        Session::select(&mut script, &arena()),
        Err(Error::MalformedResponse)
    ));
}

#[test]
fn status_words_are_validated() {
    assert_eq!(Status::try_from(0x9000), Ok(Status::SUCCESS));
    assert_eq!(Status::try_from(0x6a82).map(Status::is_absent), Ok(true));
    assert!(Status::NOT_FOUND.is_no_application());
    assert!(!Status::NO_DIAGNOSIS.is_no_application());
    assert!(!Status::CONDITIONS_NOT_SATISFIED.is_no_application());
    assert!(Status::try_from(0x1234).is_err());
    assert!(Status::try_from(0x6000).is_err());
    assert!(Status::try_from(0xa000).is_err());
    assert_eq!(u16::from(Status::AUTH_BLOCKED), 0x6983);
    assert_eq!(Status::from_retries(2).unwrap().retries(), Some(2));
    assert_eq!(Status::from_retries(16), None);
    assert_eq!(Status::SUCCESS.to_string(), "9000");
    assert_eq!(
        InvalidStatus(0x1234).to_string(),
        "invalid ISO 7816 status 1234"
    );
}

#[test]
fn management_algorithm_ids_are_typed() {
    assert_eq!(
        ManagementAlgorithm::try_from(0x03),
        Ok(ManagementAlgorithm::TripleDes)
    );
    assert_eq!(
        ManagementAlgorithm::try_from(0x0a),
        Ok(ManagementAlgorithm::Aes192)
    );
    assert_eq!(
        ManagementAlgorithm::try_from(0xff),
        Err(UnsupportedManagementAlgorithm(0xff))
    );
}

#[test]
fn object_and_compression_errors_keep_their_causes() {
    assert_eq!(
        Error::<std::io::Error>::InvalidData("certificate input").to_string(),
        "invalid PIV data: certificate input"
    );
    let unsupported = Error::<std::io::Error>::from(ObjectFormatError::UnsupportedVersion);
    assert!(matches!(
        unsupported,
        Error::ObjectFormat(ObjectFormatError::UnsupportedVersion)
    ));
    assert_eq!(
        std::error::Error::source(&unsupported).unwrap().to_string(),
        "unsupported PIV object version"
    );
    let memory = Error::<std::io::Error>::from(ObjectFormatError::Memory(std::io::Error::other(
        "allocation failed",
    )));
    assert_eq!(
        std::error::Error::source(&memory)
            .unwrap()
            .source()
            .unwrap()
            .to_string(),
        "allocation failed"
    );
    let compression = Error::<std::io::Error>::Compression(std::io::Error::other("gzip failed"));
    assert_eq!(
        std::error::Error::source(&compression).unwrap().to_string(),
        "gzip failed"
    );
}

#[test]
fn corrects_le_for_select_and_get_response() {
    let mut select_corrected = SELECT.to_vec();
    *select_corrected.last_mut().unwrap() = 0x10;
    let mut script = Script::new(VecDeque::from([
        (SELECT.to_vec(), vec![0x6c, 0x10]),
        (select_corrected, vec![0x90, 0]),
        (
            vec![0, 0xcb, 0x3f, 0xff, 3, 0x5c, 1, 0x7e, 0],
            vec![0x61, 0],
        ),
        (vec![0, 0xc0, 0, 0, 0], vec![0x6c, 5]),
        (vec![0, 0xc0, 0, 0, 5], vec![0x53, 0, 0x90, 0]),
    ]));
    let mut session = Session::select(&mut script, &arena()).unwrap();
    assert!(
        session
            .read_public_object(PublicObject::Discovery)
            .unwrap()
            .is_empty()
    );
    session.finish();
    assert!(script.done());
}
#[test]
fn reads_guid_certificate_and_signs_digest() {
    let mut chuid = vec![0x53, 18, 0x34, 16];
    chuid.extend(0u8..16);
    chuid.extend([0x90, 0]);
    // Minimal structural fixture: the SPKI is the last required TBS field.
    let cert = vec![
        0x30, 17, 0x30, 15, 0x02, 1, 1, 0x30, 0, 0x30, 0, 0x30, 0, 0x30, 0, 0x30, 2, 0x05, 0,
    ];
    let mut cert_response = vec![0x53, 24, 0x70, 19];
    cert_response.extend_from_slice(&cert);
    cert_response.extend([0x71, 1, 0, 0x90, 0]);
    let mut sign = vec![0, 0x87, 0x11, 0x9a, 38, 0x7c, 36, 0x82, 0, 0x81, 32];
    sign.extend([7; 32]);
    sign.push(0);
    let mut script = Script::new(VecDeque::from([
        (SELECT.to_vec(), vec![0x90, 0]),
        (
            vec![0, 0xcb, 0x3f, 0xff, 5, 0x5c, 3, 0x5f, 0xc1, 2, 0],
            chuid,
        ),
        (
            vec![0, 0xcb, 0x3f, 0xff, 5, 0x5c, 3, 0x5f, 0xc1, 5, 0],
            cert_response,
        ),
        (sign, vec![0x7c, 5, 0x82, 3, 0x30, 1, 0, 0x90, 0]),
    ]));
    let mut session = Session::select(&mut script, &arena()).unwrap();
    assert!(session.chuid().unwrap().guid.0.starts_with(&[0, 1, 2]));
    let identity = session.identity(Slot::AUTHENTICATION).unwrap();
    assert_eq!(identity.certificate_der, cert);
    assert_eq!(identity.public_key.spki_der, [0x30, 2, 0x05, 0]);
    assert_eq!(
        session
            .sign(Slot::AUTHENTICATION, SignAlgorithm::EcP256, &[7; 32])
            .unwrap(),
        [0x30, 1, 0]
    );
    session.finish();
    assert!(script.done());
}

#[test]
fn gzip_certificate_is_bounded_and_rejects_trailing_bytes() {
    // The compression flag is not enough: the payload must be valid gzip.
    {
        let mut script = Script::new(VecDeque::from([
            (SELECT.to_vec(), vec![0x90, 0]),
            (
                vec![0, 0xcb, 0x3f, 0xff, 5, 0x5c, 3, 0x5f, 0xc1, 5, 0],
                vec![0x53, 6, 0x70, 1, 0, 0x71, 1, 1, 0x90, 0],
            ),
        ]));
        let mut session = Session::select(&mut script, &arena()).unwrap();
        assert!(matches!(
            session.certificate(Slot::AUTHENTICATION),
            Err(Error::InvalidData(_))
        ));
        assert!(tlv(&[0x53, 0x80]).is_none());
        assert!(tlv(&[0x53, 3, 1]).is_none());
    }
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(&[0x30, 0]).unwrap();
    let compressed = encoder.finish().unwrap();
    let response_for = |compressed: &[u8]| {
        let mut inner = vec![0x70];
        put_tlv_len(&mut inner, compressed.len());
        inner.extend_from_slice(compressed);
        inner.extend([0x71, 1, 1]);
        let mut response = vec![0x53];
        put_tlv_len(&mut response, inner.len());
        response.extend(inner);
        response.extend([0x90, 0]);
        response
    };
    let mut trailing = compressed.clone();
    trailing.push(0);
    let mut oversized_encoder =
        flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    oversized_encoder.write_all(&vec![0x41; 16_385]).unwrap();
    let oversized = oversized_encoder.finish().unwrap();
    let get_cert = vec![0, 0xcb, 0x3f, 0xff, 5, 0x5c, 3, 0x5f, 0xc1, 5, 0];
    let mut script = Script::new(VecDeque::from([
        (SELECT.to_vec(), vec![0x90, 0]),
        (get_cert.clone(), response_for(&compressed)),
        (get_cert.clone(), response_for(&trailing)),
        (get_cert, response_for(&oversized)),
    ]));
    let mut session = Session::select(&mut script, &arena()).unwrap();
    assert_eq!(
        session.certificate(Slot::AUTHENTICATION).unwrap(),
        [0x30, 0]
    );
    assert!(matches!(
        session.certificate(Slot::AUTHENTICATION),
        Err(Error::InvalidData(_))
    ));
    assert!(matches!(
        session.certificate(Slot::AUTHENTICATION),
        Err(Error::InvalidData(_))
    ));
    session.finish();
    assert!(script.done());
}
#[test]
fn ed25519_signs_original_message_with_apdu_chaining() {
    let message = vec![0x42; 300];
    let mut inner = vec![0x82, 0, 0x81];
    put_tlv_len(&mut inner, message.len());
    inner.extend_from_slice(&message);
    let mut payload = vec![0x7c];
    put_tlv_len(&mut payload, inner.len());
    payload.extend(inner);
    let first = &payload[..255];
    let second = &payload[255..];
    let mut command_first = vec![0x10, 0x87, 0xe0, 0x9e, 255];
    command_first.extend(first);
    let mut command_second = vec![0, 0x87, 0xe0, 0x9e, second.len() as u8];
    command_second.extend(second);
    command_second.push(0);
    let mut response = vec![0x7c, 0x42, 0x82, 0x40];
    response.extend([0x33; 64]);
    response.extend([0x90, 0]);
    let mut script = Script::new(VecDeque::from([
        (SELECT.to_vec(), vec![0x90, 0]),
        (command_first, vec![0x90, 0]),
        (command_second, response),
    ]));
    let mut session = Session::select(&mut script, &arena()).unwrap();
    assert_eq!(
        session
            .sign(Slot::CARD_AUTHENTICATION, SignAlgorithm::Ed25519, &message)
            .unwrap(),
        [0x33; 64]
    );
    session.finish();
    assert!(script.done());
}

#[test]
fn arbitrary_objects_and_chained_write() {
    let contents = vec![0x45; 260];
    let mut payload = vec![0x5c, 3, 0x5f, 0xc1, 2, 0x53, 0x82, 1, 4];
    payload.extend(&contents);
    let mut first = vec![0x10, 0xdb, 0x3f, 0xff, 255];
    first.extend(&payload[..255]);
    let mut last = vec![0, 0xdb, 0x3f, 0xff, (payload.len() - 255) as u8];
    last.extend(&payload[255..]);
    last.push(0);
    let mut script = Script::new(VecDeque::from([
        (SELECT.to_vec(), vec![0x90, 0]),
        (
            vec![0, 0xcb, 0x3f, 0xff, 3, 0x5c, 1, 0x7e, 0],
            vec![0x53, 2, 0x80, 0, 0x90, 0],
        ),
        (first, vec![0x90, 0]),
        (last, vec![0x90, 0]),
    ]));
    let mut session = Session::select(&mut script, &arena()).unwrap();
    assert_eq!(
        session.read_public_object(PublicObject::Discovery).unwrap(),
        [0x80, 0]
    );
    session
        .assume_admin()
        .write_object(0x5f_c1_02, &contents)
        .unwrap();
    session.finish();
    assert!(script.done());
}

#[test]
fn object_read_uses_guarded_destination() {
    let mut script = Script::new(VecDeque::from([
        (SELECT.to_vec(), vec![0x90, 0]),
        (
            vec![0, 0xcb, 0x3f, 0xff, 5, 0x5c, 3, 0x5f, 0xc1, 0x09, 0],
            vec![0x53, 2, 0xaa, 0xbb, 0x90, 0],
        ),
    ]));
    let mut session = Session::select(&mut script, &arena()).unwrap();
    let mut response = SecretBuffer::new(&arena(), 32).unwrap();
    assert_eq!(
        buffers::ProtectedView::protected_bytes(
            &session.read_object_into(0x5fc109, &mut response).unwrap()
        ),
        [0xaa, 0xbb]
    );
    assert_eq!(response.expose(), [0x53, 2, 0xaa, 0xbb]);
    session.finish();
    assert!(script.done());
}

#[test]
fn public_object_read_grows_across_response_chunks() {
    let mut encoded = vec![0x53, 0x82, 0x02, 0x58];
    encoded.extend([0xaa; 600]);
    let mut first = encoded[..256].to_vec();
    first.extend([0x61, 0]);
    let mut second = encoded[256..512].to_vec();
    second.extend([0x61, 92]);
    let mut last = encoded[512..].to_vec();
    last.extend([0x90, 0]);
    let mut script = Script::new(VecDeque::from([
        (SELECT.to_vec(), vec![0x90, 0]),
        (
            vec![0, 0xcb, 0x3f, 0xff, 5, 0x5c, 3, 0x5f, 0xc1, 2, 0],
            first,
        ),
        (vec![0, 0xc0, 0, 0, 0], second),
        (vec![0, 0xc0, 0, 0, 92], last),
    ]));
    let mut session = Session::select(&mut script, &arena()).unwrap();
    assert_eq!(
        session.read_public_object(PublicObject::Chuid).unwrap(),
        vec![0xaa; 600]
    );
    session.finish();
    assert!(script.done());
}

#[test]
fn object_response_length_waits_for_header_and_rejects_oversize() {
    type E = std::convert::Infallible;
    assert!(matches!(object_response_len::<E>(&[0x53]), Ok(None)));
    assert!(matches!(
        object_response_len::<E>(&[0x53, 0x82, 0x02]),
        Ok(None)
    ));
    assert!(matches!(
        object_response_len::<E>(&[0x53, 0x82, 0x02, 0x58]),
        Ok(Some(604))
    ));
    assert!(matches!(
        object_response_len::<E>(&[0x53, 0x82, 0xff, 0xff]),
        Err(Error::MalformedResponse)
    ));
}

#[test]
fn chuid_and_cardcap_use_get_and_put_data() {
    let mut chuid_bytes = vec![0x34, 16];
    chuid_bytes.extend([0x11; 16]);
    chuid_bytes.extend([0x3e, 0]);
    let cardcap_bytes = [
        0xf0, 7, 0xa0, 0, 0, 1, 0x16, 0xff, 2, 0xf1, 1, 0x21, 0xf2, 1, 0x21, 0xf5, 1, 0x10,
    ];
    let mut chuid_response = vec![0x53, 20];
    chuid_response.extend(&chuid_bytes);
    chuid_response.extend([0x90, 0]);
    let mut cardcap_response = vec![0x53, 18];
    cardcap_response.extend(cardcap_bytes);
    cardcap_response.extend([0x90, 0]);
    let mut chuid_write = vec![0, 0xdb, 0x3f, 0xff, 27, 0x5c, 3, 0x5f, 0xc1, 2, 0x53, 20];
    chuid_write.extend(&chuid_bytes);
    chuid_write.push(0);
    let mut cardcap_write = vec![0, 0xdb, 0x3f, 0xff, 25, 0x5c, 3, 0x5f, 0xc1, 7, 0x53, 18];
    cardcap_write.extend(cardcap_bytes);
    cardcap_write.push(0);
    let mut script = Script::new(VecDeque::from([
        (SELECT.to_vec(), vec![0x90, 0]),
        (
            vec![0, 0xcb, 0x3f, 0xff, 5, 0x5c, 3, 0x5f, 0xc1, 2, 0],
            chuid_response,
        ),
        (chuid_write, vec![0x90, 0]),
        (
            vec![0, 0xcb, 0x3f, 0xff, 5, 0x5c, 3, 0x5f, 0xc1, 7, 0],
            cardcap_response,
        ),
        (cardcap_write, vec![0x90, 0]),
    ]));
    let mut session = Session::select(&mut script, &arena()).unwrap();
    let mut admin = session.assume_admin();
    let chuid = admin.chuid().unwrap();
    assert_eq!(chuid.guid, Guid([0x11; 16]));
    admin.write_chuid(&chuid).unwrap();
    let capability = admin.card_capability().unwrap();
    assert_eq!(capability, CardCapability::default());
    admin.write_card_capability(&capability).unwrap();
    session.finish();
    assert!(script.done());
}

#[test]
fn discovery_and_key_history_objects() {
    let mut script = Script::new(VecDeque::from([
        (SELECT.to_vec(), vec![0x90, 0]),
        (
            vec![0, 0xcb, 0x3f, 0xff, 3, 0x5c, 1, 0x7e, 0],
            vec![0x53, 7, 0x7e, 5, 0x5f, 0x2f, 2, 0x60, 0x10, 0x90, 0],
        ),
        (
            vec![0, 0xcb, 0x3f, 0xff, 5, 0x5c, 3, 0x5f, 0xc1, 0x0c, 0],
            vec![
                0x53, 11, 0xc1, 1, 2, 0xc2, 1, 1, 0xf3, 3, b'a', b':', b'/', 0x90, 0,
            ],
        ),
    ]));
    let mut session = Session::select(&mut script, &arena()).unwrap();
    let discovery = session.discovery().unwrap();
    assert!(discovery.application_pin);
    assert!(discovery.global_pin);
    assert_eq!(
        discovery.preferred,
        Some(AuthenticationMethod::ApplicationPin)
    );
    assert_eq!(
        session.key_history().unwrap(),
        KeyHistory {
            on_card: 2,
            off_card: 1,
            off_card_url: Some("a:/".into()),
        }
    );
    assert_eq!(Slot::ATTESTATION.object(), Some(0x5f_ff_01));
    session.finish();
    assert!(script.done());
}

#[test]
fn discovery_accepts_bare_yubikey_object() {
    let mut script = Script::selected([(
        vec![0, 0xcb, 0x3f, 0xff, 3, 0x5c, 1, 0x7e, 0],
        vec![
            0x7e, 0x12, 0x4f, 0x0b, 0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 1, 0, 0x5f, 0x2f, 2, 0x40, 0,
            0x90, 0,
        ],
    )]);
    let mut session = Session::select(&mut script, &arena()).unwrap();
    let discovery = session.discovery().unwrap();
    assert_eq!(
        discovery.preferred,
        Some(AuthenticationMethod::ApplicationPin)
    );
    session.finish();
    assert!(script.done());
}

fn certificate_read(slot: u8) -> Vec<u8> {
    let object = object_id(Slot(slot).object().unwrap()).unwrap();
    get_data(&object.try_into().unwrap())
}

#[test]
fn unreadable_certificate_slots_are_skipped() {
    let cert = [
        0x30, 17, 0x30, 15, 0x02, 1, 1, 0x30, 0, 0x30, 0, 0x30, 0, 0x30, 0, 0x30, 2, 0x05, 0,
    ];
    let response = |slot| match slot {
        0x9a | 0x95 => test_support::certificate(&cert),
        // Not a certificate, and an unknown compression type.
        0x9c => test_support::certificate(&[0x05, 0]),
        0x9d => test_support::object(&[0x70, 2, 0x30, 0, 0x71, 1, 2]),
        0x9e => vec![0x6a, 0x80],
        0x82 => vec![0x6a, 0x81],
        0x83 => vec![0x69, 0x82],
        0x84 => vec![0x6a, 0x88],
        _ => vec![0x6a, 0x82],
    };
    let mut responses = VecDeque::from([(SELECT.to_vec(), OK.to_vec())]);
    for slot in [0x9a, 0x9c, 0x9d, 0x9e].into_iter().chain(0x82..=0x95) {
        responses.push_back((certificate_read(slot), response(slot)));
    }
    let mut script = Script::new(responses);
    let mut session = Session::select(&mut script, &arena()).unwrap();
    let slots: Vec<_> = session
        .identities()
        .unwrap()
        .iter()
        .map(|identity| identity.slot)
        .collect();
    assert_eq!(slots, [Slot(0x9a), Slot(0x95)]);
    session.finish();
    assert!(script.done());

    // Any other status still aborts the listing.
    let mut script = Script::new(VecDeque::from([
        (SELECT.to_vec(), OK.to_vec()),
        (certificate_read(0x9a), vec![0x6f, 0]),
    ]));
    let mut session = Session::select(&mut script, &arena()).unwrap();
    assert!(matches!(
        session.identities(),
        Err(Error::Status(Status::NO_DIAGNOSIS))
    ));
    session.finish();
    assert!(script.done());
}

#[test]
fn certificate_and_key_history_writes() {
    let history = KeyHistory {
        on_card: 2,
        off_card: 1,
        off_card_url: Some("a:/".into()),
    };
    let mut script = Script::new(VecDeque::from([
        (SELECT.to_vec(), vec![0x90, 0]),
        (
            vec![
                0, 0xdb, 0x3f, 0xff, 18, 0x5c, 3, 0x5f, 0xc1, 0x0c, 0x53, 11, 0xc1, 1, 2, 0xc2, 1,
                1, 0xf3, 3, b'a', b':', b'/', 0,
            ],
            vec![0x90, 0],
        ),
        (
            vec![
                0, 0xdb, 0x3f, 0xff, 14, 0x5c, 3, 0x5f, 0xc1, 0x0a, 0x53, 7, 0x70, 2, 0x30, 0,
                0x71, 1, 0, 0,
            ],
            vec![0x90, 0],
        ),
        (
            vec![
                0, 0xdb, 0x3f, 0xff, 7, 0x5c, 3, 0x5f, 0xc1, 0x0a, 0x53, 0, 0,
            ],
            vec![0x90, 0],
        ),
    ]));
    let mut session = Session::select(&mut script, &arena()).unwrap();
    let mut admin = session.assume_admin();
    admin.write_key_history(&history).unwrap();
    admin
        .write_certificate(Slot::SIGNATURE, &[0x30, 0], CertificateCompression::None)
        .unwrap();
    admin.delete_certificate(Slot::SIGNATURE).unwrap();
    assert!(admin.delete_certificate(Slot::ATTESTATION).is_err());
    session.finish();
    assert!(script.done());
}

#[test]
fn pin_change_and_reset_wire() {
    let mut change = vec![0, 0x24, 0, 0x80, 16];
    change.extend([b'1', b'2', b'3', b'4', 0xff, 0xff, 0xff, 0xff]);
    change.extend([b'5', b'6', b'7', b'8', 0xff, 0xff, 0xff, 0xff]);
    let mut reset = change.clone();
    reset[1] = 0x2c;
    let mut puk_change = change.clone();
    puk_change[3] = 0x81;
    let mut script = Script::new(VecDeque::from([
        (SELECT.to_vec(), vec![0x90, 0]),
        (change, vec![0x63, 0xc2]),
        (reset, vec![0x90, 0]),
        (puk_change, vec![0x90, 0]),
    ]));
    let mut session = Session::select(&mut script, &arena()).unwrap();
    assert!(matches!(
        session.change_pin(PinCodeRef::Application, &pin(b"1234"), &pin(b"5678")),
        Err(Error::Status(status)) if status == Status::from_retries(2).unwrap()
    ));
    let puk = || Puk::from_buffer(SecretBuffer::copy_from(&arena(), b"1234").unwrap()).unwrap();
    session
        .reset_pin(PinCodeRef::Application, &puk(), &pin(b"5678"))
        .unwrap();
    session
        .change_puk(
            &puk(),
            &Puk::from_buffer(SecretBuffer::copy_from(&arena(), b"5678").unwrap()).unwrap(),
        )
        .unwrap();
    session.finish();
    assert!(script.done());
}

#[test]
fn ecdh_p256_wire() {
    let mut point = vec![0x04];
    point.extend([0x11; 64]);
    let mut ecdh = vec![0, 0x87, 0x11, 0x9d, 71, 0x7c, 69, 0x82, 0, 0x85, 65];
    ecdh.extend(&point);
    ecdh.push(0);
    let mut response = vec![0x7c, 34, 0x82, 32];
    response.extend([0x77; 32]);
    response.extend([0x90, 0]);
    let mut script = Script::new(VecDeque::from([
        (SELECT.to_vec(), vec![0x90, 0]),
        (ecdh, response),
    ]));
    let mut session = Session::select(&mut script, &arena()).unwrap();
    assert_eq!(
        session
            .ecdh(Slot::KEY_MANAGEMENT, EcdhAlgorithm::EcP256, &point)
            .unwrap()
            .expose(),
        [0x77; 32]
    );
    session.finish();
    assert!(script.done());
}

#[test]
fn occ_verify_uses_biometric_references_without_pin_padding_or_le() {
    let mut first_chunk = vec![0x10, 0x20, 0, 0x97, 255];
    first_chunk.extend([0x42; 255]);
    let mut last_chunk = vec![0, 0x20, 0, 0x97, 45];
    last_chunk.extend([0x42; 45]);
    let mut script = Script::new(VecDeque::from([
        (SELECT.to_vec(), vec![0x90, 0]),
        (vec![0, 0x20, 0, 0x96, 3, 1, 2, 3], vec![0x90, 0]),
        (first_chunk, vec![0x90, 0]),
        (last_chunk, vec![0x63, 0xc2]),
    ]));
    let mut session = Session::select(&mut script, &arena()).unwrap();
    assert!(matches!(
        session.verify_occ(
            OccReference::Primary,
            &SecretBuffer::new(&arena(), 1).unwrap()
        ),
        Err(Error::Unsupported("OCC template length"))
    ));
    session
        .verify_occ(OccReference::Primary, &guarded(&[1, 2, 3]))
        .unwrap();
    assert!(matches!(
        session.verify_occ(OccReference::Secondary, &guarded(&[0x42; 300])),
        Err(Error::Status(status)) if status == Status::from_retries(2).unwrap()
    ));
    session.finish();
    assert!(script.done());
}

#[test]
fn x25519_agreement_uses_raw_peer_key_and_rejects_zero_secret() {
    let peer = [0x42; 32];
    let mut command = vec![0, 0x87, 0xe1, 0x9d, 38, 0x7c, 36, 0x82, 0, 0x85, 32];
    command.extend(peer);
    command.push(0);
    let mut good = vec![0x7c, 34, 0x82, 32];
    good.extend([0x77; 32]);
    good.extend([0x90, 0]);
    let mut zero = vec![0x7c, 34, 0x82, 32];
    zero.extend([0; 32]);
    zero.extend([0x90, 0]);
    let mut script = Script::new(VecDeque::from([
        (SELECT.to_vec(), vec![0x90, 0]),
        (command.clone(), good),
        (command, zero),
    ]));
    let mut session = Session::select(&mut script, &arena()).unwrap();
    assert!(
        session
            .ecdh(Slot::KEY_MANAGEMENT, EcdhAlgorithm::X25519, &peer[..31])
            .is_err()
    );
    assert_eq!(
        session
            .ecdh(Slot::KEY_MANAGEMENT, EcdhAlgorithm::X25519, &peer)
            .unwrap()
            .expose(),
        [0x77; 32]
    );
    assert!(matches!(
        session.ecdh(Slot::KEY_MANAGEMENT, EcdhAlgorithm::X25519, &peer),
        Err(Error::InvalidData(_))
    ));
    session.finish();
    assert!(script.done());
}

#[test]
fn card_hash_signing_uses_advertised_algorithm_and_original_message() {
    let mut script = Script::new(VecDeque::from([
        (
            SELECT.to_vec(),
            vec![0x61, 5, 0xac, 3, 0x80, 1, 0xf1, 0x90, 0],
        ),
        (
            vec![
                0, 0x87, 0xf1, 0x9c, 9, 0x7c, 7, 0x82, 0, 0x81, 3, b'a', b'b', b'c', 0,
            ],
            vec![0x7c, 5, 0x82, 3, 0x30, 1, 0, 0x90, 0],
        ),
    ]));
    let mut session = Session::select(&mut script, &arena()).unwrap();
    assert!(matches!(
        session.sign_card_hash(Slot::SIGNATURE, CardHashAlgorithm::EcP384Sha384, b"abc"),
        Err(Error::Unsupported("card-hash algorithm"))
    ));
    assert_eq!(
        session
            .sign_card_hash(Slot::SIGNATURE, CardHashAlgorithm::EcP256Sha256, b"abc")
            .unwrap(),
        [0x30, 1, 0]
    );
    session.finish();
    assert!(script.done());
}

#[test]
fn advertised_extended_apdu_uses_t1_and_corrects_two_byte_le() {
    let select_reply = vec![0x61, 0, 0x7f, 0x66, 8, 2, 2, 2, 0, 2, 2, 2, 0, 0x90, 0];
    let contents = vec![0x5a; 300];
    let mut payload = vec![0x5c, 3, 0x5f, 0xc1, 0x02, 0x53, 0x82, 1, 44];
    payload.extend(&contents);
    let mut command = vec![0, 0xdb, 0x3f, 0xff, 0, 1, 53];
    command.extend(payload);
    command.extend([0, 0]);
    let mut corrected = command.clone();
    *corrected.last_mut().unwrap() = 0x20;
    let mut script = Script::new(VecDeque::from([
        (SELECT.to_vec(), select_reply.clone()),
        (command, vec![0x6c, 0x20]),
        (corrected, vec![0x90, 0]),
    ]))
    .extended();
    let mut session = Session::select(&mut script, &arena()).unwrap();
    session
        .assume_admin()
        .write_object(0x5fc102, &contents)
        .unwrap();
    session.finish();
    assert!(script.done());

    let mut t0 = Script::new(VecDeque::from([(SELECT.to_vec(), select_reply)]));
    let session = Session::select(&mut t0, &arena()).unwrap();
    assert_eq!(session.extended_cmd_max, None);
}

#[test]
fn yubikey_metadata_and_attestation_wire() {
    let large_attestation = vec![0x42; 5000];
    let mut script = Script::new(VecDeque::from([
        (SELECT.to_vec(), vec![0x90, 0]),
        (vec![0, 0xfd, 0, 0, 0], vec![5, 7, 1, 0x90, 0]),
        (
            vec![0, 0xf8, 0, 0, 0],
            vec![0x01, 0x02, 0x03, 0x04, 0x90, 0],
        ),
        (
            vec![0, 0xf7, 0, 0x9c, 0],
            vec![1, 1, 0x11, 2, 2, 3, 3, 0x90, 0],
        ),
        (
            vec![0, 0xf9, 0x9c, 0, 0],
            [large_attestation.as_slice(), &OK].concat(),
        ),
    ]));
    let mut session = Session::select(&mut script, &arena()).unwrap();
    let mut admin = session.assume_admin();
    let mut yk = admin.yubikey().unwrap();
    assert_eq!(yk.version(), YubiKeyVersion(5, 7, 1));
    assert_eq!(yk.serial().unwrap(), 0x01020304);
    let metadata = yk
        .metadata(yubikey::MetadataTarget::Key(Slot::SIGNATURE))
        .unwrap();
    assert_eq!(
        metadata.algorithm,
        Some(yubikey::MetadataAlgorithm::Asymmetric(KeyAlgorithm::EcP256))
    );
    assert_eq!(metadata.requires_pin(), Some(true));
    assert_eq!(metadata.requires_touch(), Some(true));
    assert_eq!(yk.attest(Slot::SIGNATURE).unwrap(), large_attestation);
    session.finish();
    assert!(script.done());
}

#[test]
fn yubikey_metadata_types_credentials_and_retry_counts() {
    let mut script = Script::new(VecDeque::from([
        (SELECT.to_vec(), OK.to_vec()),
        (vec![0, 0xfd, 0, 0, 0], vec![5, 7, 1, 0x90, 0]),
        (
            vec![0, 0xf7, 0, 0x80, 0],
            vec![1, 1, 0xff, 5, 1, 1, 6, 2, 5, 3, 0x90, 0],
        ),
    ]));
    let mut session = Session::select(&mut script, &arena()).unwrap();
    let mut yk = session.yubikey().unwrap();
    let metadata = yk.metadata(yubikey::MetadataTarget::Pin).unwrap();
    assert_eq!(
        metadata.algorithm,
        Some(yubikey::MetadataAlgorithm::Credential)
    );
    assert_eq!(metadata.default_value, Some(true));
    assert_eq!(
        metadata.retries,
        Some(yubikey::RetryCounts {
            configured: 5,
            remaining: 3,
        })
    );
    session.finish();
    assert!(script.done());
}

#[test]
fn yubikey_admin_extension_wire() {
    let mut set_management_key = vec![0, 0xff, 0xff, 0xfe, 27, 0x03, 0x9b, 24];
    set_management_key.extend([0x44; 24]);
    set_management_key.push(0);
    let mut script = Script::new(VecDeque::from([
        (SELECT.to_vec(), vec![0x90, 0]),
        (vec![0, 0xfd, 0, 0, 0], vec![5, 7, 1, 0x90, 0]),
        (vec![0, 0xf6, 0x9d, 0x9c, 0], vec![0x90, 0]),
        (vec![0, 0xf6, 0xff, 0x9d, 0], vec![0x90, 0]),
        (vec![0, 0xfa, 5, 3, 0], vec![0x90, 0]),
        (set_management_key, vec![0x90, 0]),
        (vec![0, 0xfb, 0, 0, 0], vec![0x69, 0x85]),
        (vec![0, 0xfb, 0, 0, 0], vec![1, 0x90, 0]),
    ]));
    let mut session = Session::select(&mut script, &arena()).unwrap();
    let mut admin = session.assume_admin();
    let mut yk = admin.yubikey().unwrap();
    yk.move_key(Slot::SIGNATURE, Slot::KEY_MANAGEMENT).unwrap();
    yk.delete_key(Slot::KEY_MANAGEMENT).unwrap();
    yk.set_pin_retries(5.try_into().unwrap(), 3.try_into().unwrap())
        .unwrap();
    let key = ManagementKey::from_buffer(
        ManagementAlgorithm::TripleDes,
        SecretBuffer::copy_from(&arena(), &[0x44; 24]).unwrap(),
    )
    .unwrap();
    yk.set_management_key(&key, yubikey::ManagementTouchPolicy::Always)
        .unwrap();
    assert!(matches!(
        yk.reset_application(),
        Err(Error::Status(Status::CONDITIONS_NOT_SATISFIED))
    ));
    assert!(matches!(
        yk.reset_application(),
        Err(Error::InvalidData("YubiKey extension response"))
    ));
    session.finish();
    assert!(script.done());
    assert!(script.reset());
}

#[test]
fn yubikey_retry_change_and_reset_each_arm_transport_reset() {
    for (command, reply, retry_change) in [
        (vec![0, 0xfa, 5, 3, 0], OK.to_vec(), true),
        (vec![0, 0xfb, 0, 0, 0], vec![0x69, 0x85], false),
    ] {
        let mut script = Script::new(VecDeque::from([
            (SELECT.to_vec(), OK.to_vec()),
            (vec![0, 0xfd, 0, 0, 0], vec![5, 7, 1, 0x90, 0]),
            (command, reply),
        ]));
        let mut session = Session::select(&mut script, &arena()).unwrap();
        let mut admin = session.assume_admin();
        let mut yk = admin.yubikey().unwrap();
        if retry_change {
            yk.set_pin_retries(5.try_into().unwrap(), 3.try_into().unwrap())
                .unwrap();
        } else {
            assert!(matches!(
                yk.reset_application(),
                Err(Error::Status(Status::CONDITIONS_NOT_SATISFIED))
            ));
        }
        session.finish();
        assert!(script.done());
        assert!(script.reset());
    }
}

#[test]
fn key_algorithm_metadata_is_consistent() {
    for (algorithm, id, point, scalar, modulus) in [
        (KeyAlgorithm::Rsa1024, 0x06, None, None, Some(128)),
        (KeyAlgorithm::Rsa2048, 0x07, None, None, Some(256)),
        (KeyAlgorithm::Rsa3072, 0x05, None, None, Some(384)),
        (KeyAlgorithm::Rsa4096, 0x16, None, None, Some(512)),
        (KeyAlgorithm::EcP256, 0x11, Some(65), Some(32), None),
        (KeyAlgorithm::EcP384, 0x14, Some(97), Some(48), None),
        (KeyAlgorithm::Ed25519, 0xe0, Some(32), Some(32), None),
        (KeyAlgorithm::X25519, 0xe1, Some(32), Some(32), None),
    ] {
        assert_eq!(algorithm.id(), id);
        assert_eq!(algorithm.public_key_len(), point);
        assert_eq!(algorithm.private_key_len(), scalar);
        assert_eq!(algorithm.rsa_modulus_len(), modulus);
    }
    for (size, algorithm) in [
        (RsaSize::Bits1024, KeyAlgorithm::Rsa1024),
        (RsaSize::Bits2048, KeyAlgorithm::Rsa2048),
        (RsaSize::Bits3072, KeyAlgorithm::Rsa3072),
        (RsaSize::Bits4096, KeyAlgorithm::Rsa4096),
    ] {
        assert_eq!(size.algorithm(), algorithm);
        assert_eq!(
            size.parameters(),
            (algorithm.id(), algorithm.rsa_modulus_len().unwrap())
        );
    }
}

#[test]
fn older_yubikey_rejects_new_extension_commands() {
    let mut script = Script::new(VecDeque::from([
        (SELECT.to_vec(), vec![0x90, 0]),
        (vec![0, 0xfd, 0, 0, 0], vec![5, 2, 0, 0x90, 0]),
    ]));
    let mut session = Session::select(&mut script, &arena()).unwrap();
    let mut admin = session.assume_admin();
    let mut yk = admin.yubikey().unwrap();
    assert!(matches!(
        yk.metadata(yubikey::MetadataTarget::ManagementKey),
        Err(Error::Unsupported(_))
    ));
    assert!(matches!(
        yk.move_key(Slot::SIGNATURE, Slot::KEY_MANAGEMENT),
        Err(Error::Unsupported(_))
    ));
    let scalar = guarded(&[7; 32]);
    for key in [
        ImportedPrivateKey::Ed25519(ProtectedSlice::full(&scalar)),
        ImportedPrivateKey::X25519(ProtectedSlice::full(&scalar)),
    ] {
        assert!(matches!(
            yk.import_key(Slot::SIGNATURE, key),
            Err(Error::Unsupported("YubiKey firmware version"))
        ));
    }
    session.finish();
    assert!(script.done());
}

#[test]
fn manage_key_rejects_warning_status() {
    for status in [Status(0x6200), Status(0x6300)] {
        let mut script = Script::new(VecDeque::from([
            (SELECT.to_vec(), vec![0x90, 0]),
            (vec![0, 0xfd, 0, 0, 0], vec![5, 7, 1, 0x90, 0]),
            (
                vec![0, 0xf6, 0x9d, 0x9c, 0],
                vec![(status.0 >> 8) as u8, status.0 as u8],
            ),
        ]));
        let mut session = Session::select(&mut script, &arena()).unwrap();
        let mut admin = session.assume_admin();
        let mut yk = admin.yubikey().unwrap();
        assert!(matches!(
            yk.move_key(Slot::SIGNATURE, Slot::KEY_MANAGEMENT),
            Err(Error::Status(actual)) if actual == status
        ));
        session.finish();
        assert!(script.done());
    }
}

#[test]
fn generated_public_keys_and_yubikey_policies() {
    let mut point = vec![0x04];
    point.extend([0x22; 64]);
    let mut ec_response = vec![0x7f, 0x49, 67, 0x86, 65];
    ec_response.extend(&point);
    ec_response.extend([0x90, 0]);
    let mut ed_response = vec![0x7f, 0x49, 34, 0x86, 32];
    ed_response.extend([0x33; 32]);
    ed_response.extend([0x90, 0]);
    let mut script = Script::new(VecDeque::from([
        (SELECT.to_vec(), vec![0x90, 0]),
        (
            vec![0, 0x47, 0, 0x9a, 5, 0xac, 3, 0x80, 1, 0x11, 0],
            ec_response,
        ),
        (vec![0, 0xfd, 0, 0, 0], vec![5, 7, 0, 0x90, 0]),
        (
            vec![
                0, 0x47, 0, 0x9c, 11, 0xac, 9, 0x80, 1, 0xe0, 0xaa, 1, 3, 0xab, 1, 3, 0,
            ],
            ed_response,
        ),
    ]));
    let mut session = Session::select(&mut script, &arena()).unwrap();
    let mut admin = session.assume_admin();
    assert_eq!(
        admin
            .generate_key(Slot::AUTHENTICATION, KeyAlgorithm::EcP256)
            .unwrap(),
        GeneratedPublicKey::EcPoint(point)
    );
    let mut yk = admin.yubikey().unwrap();
    assert_eq!(
        yk.generate_key(
            Slot::SIGNATURE,
            KeyAlgorithm::Ed25519,
            yubikey::PinPolicy::Always,
            yubikey::TouchPolicy::Cached
        )
        .unwrap(),
        GeneratedPublicKey::Ed25519([0x33; 32])
    );
    session.finish();
    assert!(script.done());
}

#[test]
fn x25519_generation_keeps_key_kind_distinct() {
    let mut response = vec![0x7f, 0x49, 34, 0x86, 32];
    response.extend([0x12; 32]);
    response.extend([0x90, 0]);
    let mut script = Script::new(VecDeque::from([
        (SELECT.to_vec(), vec![0x90, 0]),
        (
            vec![0, 0x47, 0, 0x9d, 5, 0xac, 3, 0x80, 1, 0xe1, 0],
            response,
        ),
    ]));
    let mut session = Session::select(&mut script, &arena()).unwrap();
    assert_eq!(
        session
            .assume_admin()
            .generate_key(Slot::KEY_MANAGEMENT, KeyAlgorithm::X25519)
            .unwrap(),
        GeneratedPublicKey::X25519([0x12; 32])
    );
    session.finish();
    assert!(script.done());
}

#[test]
fn rsa_sha256_digestinfo_and_padding_match_card_protocol() {
    let digest = [0x5a; 32];
    let mut command = vec![
        0, 0x87, 0x06, 0x9c, 136, 0x7c, 0x81, 133, 0x82, 0, 0x81, 0x81, 128,
    ];
    command.extend([0, 1]);
    command.extend([0xff; 74]);
    command.push(0);
    command.extend([
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20,
    ]);
    command.extend(digest);
    command.push(0);
    let mut response = vec![0x7c, 0x81, 131, 0x82, 0x81, 128];
    response.extend([0x33; 128]);
    response.extend([0x90, 0]);
    let mut script = Script::new(VecDeque::from([
        (SELECT.to_vec(), vec![0x90, 0]),
        (command, response),
    ]));
    let mut session = Session::select(&mut script, &arena()).unwrap();
    assert_eq!(
        session
            .sign_rsa_digest(
                Slot::SIGNATURE,
                RsaSize::Bits1024,
                RsaDigest::Sha256,
                &digest
            )
            .unwrap(),
        [0x33; 128]
    );
    session.finish();
    assert!(script.done());
}

#[test]
fn rsa_sha1_digestinfo_and_padding_match_card_protocol() {
    let digest = [0x42; 20];
    let mut command = vec![
        0, 0x87, 0x06, 0x9c, 136, 0x7c, 0x81, 133, 0x82, 0, 0x81, 0x81, 128,
    ];
    command.extend([0, 1]);
    command.extend([0xff; 90]);
    command.push(0);
    command.extend([
        0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14,
    ]);
    command.extend(digest);
    command.push(0);
    let mut response = vec![0x7c, 0x81, 131, 0x82, 0x81, 128];
    response.extend([0x33; 128]);
    response.extend([0x90, 0]);
    let mut script = Script::new(VecDeque::from([
        (SELECT.to_vec(), vec![0x90, 0]),
        (command, response),
    ]));
    let mut session = Session::select(&mut script, &arena()).unwrap();
    assert_eq!(
        session
            .sign_rsa_digest(Slot::SIGNATURE, RsaSize::Bits1024, RsaDigest::Sha1, &digest)
            .unwrap(),
        [0x33; 128]
    );
    session.finish();
    assert!(script.done());
}

#[test]
fn select_properties_parse_nested_template_and_extended_lengths() {
    let data = [
        0x61, 16, 0x61, 14, 0x50, 3, b'P', b'I', b'V', 0xac, 7, 0x80, 1, 0x11, 0x80, 2, 0x01, 0x02,
        0x7f, 0x66, 8, 2, 2, 1, 0, 2, 2, 0x04, 0,
    ];
    let mut response = data.to_vec();
    response.extend([0x90, 0]);
    let mut script = Script::new(VecDeque::from([(SELECT.to_vec(), response)]));
    let session = Session::select(&mut script, &arena()).unwrap();
    let properties = session.select_properties().unwrap().unwrap();
    assert_eq!(properties.label.as_deref(), Some("PIV"));
    assert_eq!(properties.algorithms, [0x11, 0x0102]);
    assert_eq!(
        properties.extended_apdu,
        Some(ExtendedApduLimits {
            command: 256,
            response: 1024,
        })
    );
}

#[test]
fn select_properties_skip_unknown_tags() {
    let data = [
        0x61, 14, 0x5f, 0x2f, 1, 0, 0x50, 1, b'P', 0xac, 5, 0x81, 0, 0x80, 1, 0x11, 0x53, 0, 0x7f,
        0x66, 8, 2, 2, 1, 0, 2, 2, 0x04, 0,
    ];
    let mut response = data.to_vec();
    response.extend([0x90, 0]);
    let mut script = Script::new(VecDeque::from([(SELECT.to_vec(), response)]));
    let properties = Session::select(&mut script, &arena())
        .unwrap()
        .select_properties()
        .unwrap()
        .unwrap();
    assert_eq!(properties.label.as_deref(), Some("P"));
    assert_eq!(properties.algorithms, [0x11]);
    assert!(properties.extended_apdu.is_some());
}

#[test]
fn yubikey_import_encodes_crt_and_ec_scalar() {
    let mut script = Script::new(VecDeque::from([
        (SELECT.to_vec(), vec![0x90, 0]),
        (vec![0, 0xfd, 0, 0, 0], vec![5, 7, 0, 0x90, 0]),
        (
            vec![
                0, 0xfe, 0x06, 0x9a, 15, 1, 1, 1, 2, 1, 2, 3, 1, 3, 4, 1, 4, 5, 1, 5, 0,
            ],
            vec![0x90, 0],
        ),
        (
            {
                let mut apdu = vec![0, 0xfe, 0x11, 0x9c, 34, 6, 32];
                apdu.extend([7; 32]);
                apdu.push(0);
                apdu
            },
            vec![0x90, 0],
        ),
        (
            {
                let mut apdu = vec![0, 0xfe, 0xe0, 0x9c, 34, 7, 32];
                apdu.extend([8; 32]);
                apdu.push(0);
                apdu
            },
            vec![0x90, 0],
        ),
        (
            {
                let mut apdu = vec![0, 0xfe, 0xe1, 0x9d, 34, 8, 32];
                apdu.extend([9; 32]);
                apdu.push(0);
                apdu
            },
            vec![0x90, 0],
        ),
    ]));
    let mut session = Session::select(&mut script, &arena()).unwrap();
    let mut admin = session.assume_admin();
    let mut yubikey = admin.yubikey().unwrap();
    let rsa = guarded(&[1, 2, 3, 4, 5]);
    let ec256 = guarded(&[7; 32]);
    let ed25519 = guarded(&[8; 32]);
    let x25519 = guarded(&[9; 32]);
    yubikey
        .import_key(
            Slot::AUTHENTICATION,
            ImportedPrivateKey::Rsa {
                size: RsaSize::Bits1024,
                p: ProtectedSlice::subrange(&rsa, 0..1).unwrap(),
                q: ProtectedSlice::subrange(&rsa, 1..2).unwrap(),
                dp: ProtectedSlice::subrange(&rsa, 2..3).unwrap(),
                dq: ProtectedSlice::subrange(&rsa, 3..4).unwrap(),
                qinv: ProtectedSlice::subrange(&rsa, 4..5).unwrap(),
            },
        )
        .unwrap();
    yubikey
        .import_key(
            Slot::SIGNATURE,
            ImportedPrivateKey::EcP256(ProtectedSlice::full(&ec256)),
        )
        .unwrap();
    yubikey
        .import_key(
            Slot::SIGNATURE,
            ImportedPrivateKey::Ed25519(ProtectedSlice::full(&ed25519)),
        )
        .unwrap();
    yubikey
        .import_key(
            Slot::KEY_MANAGEMENT,
            ImportedPrivateKey::X25519(ProtectedSlice::full(&x25519)),
        )
        .unwrap();
    assert!(matches!(
        yubikey.import_key(
            Slot::SIGNATURE,
            ImportedPrivateKey::EcP384(ProtectedSlice::full(&ec256))
        ),
        Err(Error::InvalidData(_))
    ));
    session.finish();
    assert!(script.done());
}

#[test]
fn yubikey_import_encodes_requested_pin_and_touch_policies() {
    let mut command = vec![0, 0xfe, 0x11, 0x9c, 40, 6, 32];
    command.extend([7; 32]);
    command.extend([0xaa, 1, 3, 0xab, 1, 3, 0]);
    let mut script = Script::new([
        (SELECT.to_vec(), vec![0x90, 0]),
        (vec![0, 0xfd, 0, 0, 0], vec![5, 7, 0, 0x90, 0]),
        (command, vec![0x90, 0]),
    ]);
    let mut session = Session::select(&mut script, &arena()).unwrap();
    let mut admin = session.assume_admin();
    let mut yubikey = admin.yubikey().unwrap();
    let scalar = guarded(&[7; 32]);
    yubikey
        .import_key_with_policy(
            Slot::SIGNATURE,
            ImportedPrivateKey::EcP256(ProtectedSlice::full(&scalar)),
            yubikey::PinPolicy::Always,
            yubikey::TouchPolicy::Cached,
        )
        .unwrap();
    session.finish();
    assert!(script.done());
}
#[test]
fn secure_tlv_len_rejects_lengths_above_u16() {
    let mut out = SecretBuffer::new(&arena(), 8).unwrap();
    assert!(matches!(
        secure_tlv_len::<std::io::Error>(&mut out, 0x1_0000),
        Err(Error::Unsupported("TLV length"))
    ));
    secure_tlv_len::<std::io::Error>(&mut out, 0xFFFF).unwrap();
    assert_eq!(out.expose(), &[0x82, 0xff, 0xff]);
}
#[test]
#[should_panic(expected = "exceeds 0xFFFF")]
fn put_tlv_len_panics_above_u16() {
    put_tlv_len(&mut Vec::new(), 0x1_0000);
}
#[test]
fn authenticate_reply_accepts_exactly_one_inner_tlv() {
    assert_eq!(
        authenticate_reply(&[0x7c, 3, 0x82, 1, 9], 0x82),
        Some(&[9][..])
    );
    for reply in [
        &[0x7d, 3, 0x82, 1, 9][..],
        &[0x7c, 3, 0x82, 1, 9, 0],
        &[0x7c, 3, 0x81, 1, 9],
        &[0x7c, 4, 0x82, 1, 9, 0],
        &[0x7c, 3, 0x82, 2, 9],
        &[0x7c, 4, 0x82, 1, 9],
    ] {
        assert_eq!(authenticate_reply(reply, 0x82), None, "{reply:02x?}");
    }
}
