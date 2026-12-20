// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use agent_proto::{
    Error, ExtensionMode as Mode, ExtensionRequest as Ext, ExtensionResponse as Reply, Request,
    decode_extension, decode_frame, decode_request, encode_extension_response_into,
    encode_secret_extension_response_into, infer_extension_mode,
};
use buffers::{Arena, HeapBuffer, ProtectedView, SecretBuffer};

fn encode_extension_response(
    name: &[u8],
    mode: Mode,
    response: Reply<'_>,
) -> Result<Vec<u8>, Error> {
    if matches!(response, Reply::Ecdh(_) | Reply::Rebox(_)) {
        let arena = Arena::new().unwrap();
        let mut out = SecretBuffer::new(&arena, 1024).unwrap();
        encode_secret_extension_response_into(name, mode, response, &mut out)?;
        return Ok(out.expose().to_vec());
    }
    let mut out = HeapBuffer::with_capacity(0);
    encode_extension_response_into(name, mode, response, &mut out)?;
    Ok(out.into_vec())
}

#[test]
fn secret_replies_require_guarded_output() {
    let mut heap = HeapBuffer::with_capacity(0);
    assert_eq!(
        encode_extension_response_into(
            b"ecdh@joyent.com",
            Mode::Draft00,
            Reply::Ecdh(b"s"),
            &mut heap
        ),
        Err(Error::SensitiveOutput)
    );
    assert_eq!(heap.len(), 0);
    assert_eq!(
        encode_extension_response_into(
            b"ecdh-rebox@joyent.com",
            Mode::Draft00,
            Reply::Rebox(b"s"),
            &mut heap
        ),
        Err(Error::SensitiveOutput)
    );
    assert_eq!(heap.len(), 0);
}

#[test]
fn extension_debug_does_not_expose_payloads() {
    let marker = b"sensitive-marker";
    let request = Ext::Rebox {
        box_data: marker,
        guid: marker,
        slot: 0x9d,
        partner_key: marker,
        flags: 0,
    };
    let responses = [Reply::Ecdh(marker), Reply::Rebox(marker)];
    for debug in std::iter::once(format!("{request:?}"))
        .chain(responses.iter().map(|response| format!("{response:?}")))
    {
        assert!(!debug.contains("sensitive-marker"), "{debug}");
        assert!(!debug.contains("[115, 101, 110"), "{debug}");
    }
}

fn guarded(bytes: &[u8]) -> SecretBuffer {
    SecretBuffer::copy_from(&Arena::new().unwrap(), bytes).unwrap()
}

fn ssh_string(bytes: &[u8]) -> Vec<u8> {
    let mut out = (bytes.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(bytes);
    out
}

fn fields(parts: &[&[u8]], flags: u32) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
        out.extend(ssh_string(part));
    }
    out.extend(flags.to_be_bytes());
    out
}

#[test]
fn extension_envelope_and_mode_negotiation() {
    let query = guarded(&[27, 0, 0, 0, 5, b'q', b'u', b'e', b'r', b'y']);
    let Ok(Request::Extension { name, payload }) = decode_request(&query) else {
        panic!("extension expected");
    };
    assert_eq!((name, payload.protected_bytes()), (&b"query"[..], &b""[..]));
    assert_eq!(
        decode_extension(b"query", b"", Mode::Rfc9987),
        Ok(Ext::Query)
    );
    assert_eq!(
        decode_extension(b"query", &[0, 0, 0, 0], Mode::Legacy),
        Ok(Ext::Query)
    );
    assert_eq!(
        decode_extension(b"query", &[0, 0, 0, 1], Mode::Legacy),
        Err(Error::Malformed)
    );
    assert_eq!(
        decode_extension(b"query", &[0, 0, 0, 0], Mode::Rfc9987),
        Err(Error::Malformed)
    );
    assert_eq!(infer_extension_mode(b"query"), None);
    assert_eq!(infer_extension_mode(b"session-bind@openssh.com"), None);
    assert_eq!(
        infer_extension_mode(b"ecdh@joyent.com"),
        Some(Mode::Draft00)
    );
    assert_eq!(
        infer_extension_mode(b"sign-prehash@arekinath.github.io"),
        Some(Mode::Draft13)
    );
    assert_eq!(
        infer_extension_mode(b"ecdh@arekinath.github.io"),
        Some(Mode::Rfc9987)
    );
    assert_eq!(infer_extension_mode(b"unsupported"), None);
    assert_eq!(
        decode_extension(b"unsupported", b"", Mode::Rfc9987),
        Err(Error::UnknownExtension)
    );

    for body in [
        &[27, 0, 0, 0, 1, 0][..],
        &[27, 0, 0, 0, 3, b'a'],
        &[27, 0, 0, 0, 0],
    ] {
        assert_eq!(decode_request(&guarded(body)).err(), Some(Error::Malformed));
    }
}

#[test]
fn extension_request_fields_cover_each_wire_family() {
    let mut bind = Vec::new();
    bind.extend(ssh_string(b"host"));
    bind.extend(ssh_string(b"session"));
    bind.extend(ssh_string(b"signature"));
    bind.push(1);
    assert_eq!(
        decode_extension(b"session-bind@openssh.com", &bind, Mode::Rfc9987),
        Ok(Ext::SessionBind {
            host_key: b"host",
            session_id: b"session",
            signature: b"signature",
            forwarding: 1,
        })
    );
    assert_eq!(
        decode_extension(
            b"session-bind@openssh.com",
            &bind[..bind.len() - 1],
            Mode::Rfc9987
        ),
        Err(Error::Malformed)
    );

    let ecdh = fields(&[b"card", b"peer"], 0);
    let wrapped = ssh_string(&ecdh);
    assert_eq!(
        decode_extension(b"ecdh@joyent.com", &wrapped, Mode::Legacy),
        Ok(Ext::Ecdh {
            card_key: b"card",
            partner_key: b"peer",
            flags: 0,
        })
    );
    assert_eq!(
        decode_extension(b"ecdh@joyent.com", &ecdh, Mode::Legacy),
        Err(Error::Malformed)
    );
    assert_eq!(
        decode_extension(b"ecdh@joyent.com", &wrapped, Mode::Rfc9987),
        Err(Error::UnknownExtension)
    );
    assert_eq!(
        decode_extension(b"ecdh@arekinath.github.io", &ecdh, Mode::Rfc9987),
        Ok(Ext::Ecdh {
            card_key: b"card",
            partner_key: b"peer",
            flags: 0,
        })
    );

    let mut rebox = Vec::new();
    rebox.extend(ssh_string(b"box"));
    rebox.extend(ssh_string(b"guid"));
    rebox.push(0x9d);
    rebox.extend(ssh_string(b"partner"));
    rebox.extend(0u32.to_be_bytes());
    assert_eq!(
        decode_extension(b"ecdh-rebox@joyent.com", &ssh_string(&rebox), Mode::Draft00),
        Ok(Ext::Rebox {
            box_data: b"box",
            guid: b"guid",
            slot: 0x9d,
            partner_key: b"partner",
            flags: 0,
        })
    );
    assert_eq!(
        decode_extension(b"ecdh-rebox@arekinath.github.io", &rebox, Mode::Rfc9987),
        Ok(Ext::Rebox {
            box_data: b"box",
            guid: b"guid",
            slot: 0x9d,
            partner_key: b"partner",
            flags: 0,
        })
    );

    let key_flags = fields(&[b"key"], 0);
    assert_eq!(
        decode_extension(b"x509-certs@joyent.com", &key_flags, Mode::Legacy),
        Ok(Ext::X509Certificate {
            card_key: b"key",
            flags: 0,
        })
    );
    assert_eq!(
        decode_extension(
            b"ykpiv-attest@joyent.com",
            &ssh_string(&key_flags),
            Mode::Legacy
        ),
        Ok(Ext::Attestation {
            card_key: b"key",
            flags: 0,
        })
    );
    let prehash = fields(&[b"key", b"digest"], 0);
    assert_eq!(
        decode_extension(b"sign-prehash@arekinath.github.io", &prehash, Mode::Draft13),
        Ok(Ext::PrehashSign {
            card_key: b"key",
            digest: b"digest",
            flags: 0,
        })
    );
    assert_eq!(
        decode_extension(
            b"sign-prehash-v2@arekinath.github.io",
            &prehash,
            Mode::Rfc9987
        ),
        Ok(Ext::PrehashSign {
            card_key: b"key",
            digest: b"digest",
            flags: 0,
        })
    );
    let mut extra = prehash.clone();
    extra.push(0);
    assert_eq!(
        decode_extension(
            b"sign-prehash-v2@arekinath.github.io",
            &extra,
            Mode::Rfc9987
        ),
        Err(Error::Malformed)
    );
}

#[test]
fn extension_reply_fixtures_and_bounds() {
    assert_eq!(
        encode_extension_response(b"ecdh@joyent.com", Mode::Draft00, Reply::Failure).unwrap(),
        [0, 0, 0, 1, 28]
    );
    assert_eq!(
        encode_extension_response(b"ecdh@arekinath.github.io", Mode::Rfc9987, Reply::Failure)
            .unwrap(),
        [0, 0, 0, 1, 28]
    );
    assert_eq!(
        encode_extension_response(
            b"session-bind@openssh.com",
            Mode::Rfc9987,
            Reply::SessionBind
        )
        .unwrap(),
        [0, 0, 0, 5, 6, 0, 0, 0, 2]
    );
    assert_eq!(
        encode_extension_response(b"query", Mode::Legacy, Reply::Query { names: &["ecdh"] })
            .unwrap(),
        [
            0, 0, 0, 13, 6, 0, 0, 0, 1, 0, 0, 0, 4, b'e', b'c', b'd', b'h'
        ]
    );
    assert_eq!(
        encode_extension_response(b"query", Mode::Rfc9987, Reply::Query { names: &["ecdh"] })
            .unwrap(),
        [
            0, 0, 0, 18, 29, 0, 0, 0, 5, b'q', b'u', b'e', b'r', b'y', 0, 0, 0, 4, b'e', b'c',
            b'd', b'h'
        ]
    );
    assert_eq!(
        encode_extension_response(b"ecdh@joyent.com", Mode::Draft00, Reply::Ecdh(b"s")).unwrap(),
        [0, 0, 0, 6, 6, 0, 0, 0, 1, b's']
    );
    assert_eq!(
        encode_extension_response(
            b"ecdh-rebox@joyent.com",
            Mode::Draft00,
            Reply::Rebox(b"box")
        )
        .unwrap(),
        [0, 0, 0, 8, 6, 0, 0, 0, 3, b'b', b'o', b'x']
    );
    assert_eq!(
        encode_extension_response(
            b"sign-prehash@arekinath.github.io",
            Mode::Draft13,
            Reply::PrehashSign(b"raw")
        )
        .unwrap(),
        [0, 0, 0, 8, 6, 0, 0, 0, 3, b'r', b'a', b'w']
    );
    let cert = encode_extension_response(
        b"x509-certs@arekinath.github.io",
        Mode::Rfc9987,
        Reply::X509Certificate(b"DER"),
    )
    .unwrap();
    let (body, consumed) = decode_frame(&cert).unwrap().unwrap();
    assert_eq!(consumed, cert.len());
    assert_eq!(body[0], 29);
    assert!(body.ends_with(&[0, 0, 0, 3, b'D', b'E', b'R']));
    let prehash_rfc = encode_extension_response(
        b"sign-prehash-v2@arekinath.github.io",
        Mode::Rfc9987,
        Reply::PrehashSign(b"raw"),
    )
    .unwrap();
    let (body, _) = decode_frame(&prehash_rfc).unwrap().unwrap();
    assert_eq!(body[0], 29);
    assert!(body.ends_with(&[0, 0, 0, 3, b'r', b'a', b'w']));
    let attest = encode_extension_response(
        b"ykpiv-attest@joyent.com",
        Mode::Draft00,
        Reply::Attestation {
            certificate: b"a",
            chain: b"b",
        },
    )
    .unwrap();
    assert_eq!(
        attest,
        [
            0, 0, 0, 15, 6, 0, 0, 0, 2, 0, 0, 0, 1, b'a', 0, 0, 0, 1, b'b'
        ]
    );
    assert_eq!(
        encode_extension_response(b"query", Mode::Rfc9987, Reply::Ecdh(b"s")),
        Err(Error::ReplyMismatch)
    );
    assert_eq!(
        encode_extension_response(
            b"ecdh@joyent.com",
            Mode::Draft00,
            Reply::Ecdh(&vec![0; 262144])
        ),
        Err(Error::TooLarge)
    );
}
