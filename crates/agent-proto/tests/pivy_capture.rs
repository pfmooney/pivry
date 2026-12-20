// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Extension frames captured from the installed C pivy-agent without a card.

use agent_proto::{
    Error, ExtensionMode, ExtensionRequest, ExtensionResponse, Request, Response, decode_extension,
    decode_frame, decode_request, encode_extension_response_into, encode_response_into,
};
use buffers::{Arena, HeapBuffer, SecretBuffer};

fn encode_response(response: Response<'_>) -> Result<Vec<u8>, Error> {
    let mut out = HeapBuffer::with_capacity(0);
    encode_response_into(response, &mut out)?;
    Ok(out.into_vec())
}

fn encode_extension_response(
    name: &[u8],
    mode: ExtensionMode,
    response: ExtensionResponse<'_>,
) -> Result<Vec<u8>, Error> {
    let mut out = HeapBuffer::with_capacity(0);
    encode_extension_response_into(name, mode, response, &mut out)?;
    Ok(out.into_vec())
}

fn capture(name: &str) -> Vec<u8> {
    let line = include_str!("fixtures/pivy-agent-extensions.txt")
        .lines()
        .find(|line| line.starts_with(name) && line.as_bytes().get(name.len()) == Some(&b'='))
        .expect("named C-agent capture");
    line.as_bytes()[name.len() + 1..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn extension(frame: &[u8]) -> (&[u8], &[u8]) {
    let (body, consumed) = decode_frame(frame).unwrap().unwrap();
    assert_eq!(consumed, frame.len());
    let guarded = SecretBuffer::copy_from(&Arena::new().unwrap(), body).unwrap();
    let name_len = match decode_request(&guarded).unwrap() {
        Request::Extension { name, .. } => name.len(),
        other => panic!("expected extension: {other:?}"),
    };
    body[5..].split_at(name_len)
}

#[test]
fn c_agent_query_captures_match_both_reply_formats() {
    let request = capture("rfc_query_request");
    let (name, payload) = extension(&request);
    assert_eq!(
        decode_extension(name, payload, ExtensionMode::Rfc9987),
        Ok(ExtensionRequest::Query)
    );
    let modern = [
        "session-bind@openssh.com",
        "ecdh@arekinath.github.io",
        "ecdh-rebox@arekinath.github.io",
        "ykpiv-attest@arekinath.github.io",
        "x509-certs@arekinath.github.io",
        "sign-prehash-v2@arekinath.github.io",
    ];
    assert_eq!(
        capture("rfc_query_response"),
        encode_extension_response(
            name,
            ExtensionMode::Rfc9987,
            ExtensionResponse::Query { names: &modern }
        )
        .unwrap()
    );

    let request = capture("legacy_query_request");
    let (name, payload) = extension(&request);
    assert_eq!(
        decode_extension(name, payload, ExtensionMode::Legacy),
        Ok(ExtensionRequest::Query)
    );
    let legacy = [
        "session-bind@openssh.com",
        "ecdh@joyent.com",
        "ecdh-rebox@joyent.com",
        "ykpiv-attest@joyent.com",
        "x509-certs@joyent.com",
        "sign-prehash@arekinath.github.io",
    ];
    assert_eq!(
        capture("legacy_query_response"),
        encode_extension_response(
            name,
            ExtensionMode::Legacy,
            ExtensionResponse::Query { names: &legacy }
        )
        .unwrap()
    );
}

#[test]
fn c_agent_session_bind_and_error_captures_match() {
    let request = capture("session_bind_request");
    let (name, payload) = extension(&request);
    let bind = decode_extension(name, payload, ExtensionMode::Rfc9987).unwrap();
    match bind {
        ExtensionRequest::SessionBind {
            host_key,
            session_id,
            signature,
            forwarding,
        } => {
            assert!(host_key.starts_with(&[0, 0, 0, 11]));
            assert_eq!(session_id, b"session");
            assert_eq!(signature, b"signature");
            assert_eq!(forwarding, 0);
        }
        other => panic!("expected session binding: {other:?}"),
    }
    assert_eq!(
        capture("session_bind_response"),
        encode_extension_response(name, ExtensionMode::Rfc9987, ExtensionResponse::SessionBind)
            .unwrap()
    );

    let request = capture("bad_session_bind_request");
    let (name, payload) = extension(&request);
    assert_eq!(
        decode_extension(name, payload, ExtensionMode::Rfc9987),
        Err(Error::Malformed)
    );
    assert_eq!(
        capture("bad_session_bind_response"),
        encode_extension_response(name, ExtensionMode::Rfc9987, ExtensionResponse::Failure)
            .unwrap()
    );
    let request = capture("unknown_extension_request");
    let (name, payload) = extension(&request);
    assert_eq!(
        decode_extension(name, payload, ExtensionMode::Rfc9987),
        Err(Error::UnknownExtension)
    );
    assert_eq!(
        capture("unknown_extension_response"),
        encode_response(Response::Failure).unwrap()
    );
    let request = capture("legacy_ecdh_without_card_request");
    let (name, payload) = extension(&request);
    assert!(matches!(
        decode_extension(name, payload, ExtensionMode::Draft00),
        Ok(ExtensionRequest::Ecdh { flags: 0, .. })
    ));
    assert_eq!(
        capture("legacy_ecdh_without_card_response"),
        encode_extension_response(name, ExtensionMode::Draft00, ExtensionResponse::Failure)
            .unwrap()
    );
}
