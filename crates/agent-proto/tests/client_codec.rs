// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use agent_proto::{
    Error, ExtensionMode, ExtensionRequest, ExtensionResponse, Request, SecretExtensionReply,
    SignFlags, decode_extension_with_context, decode_request, encode_extension_request_into,
    encode_identities_into, encode_request_into, encode_response_into, frame_body, frame_len,
};
use buffers::{Arena, HeapBuffer, ProtectedSlice, ProtectedView, SecretBuffer};

fn guarded(bytes: &[u8]) -> SecretBuffer {
    SecretBuffer::copy_from(&Arena::new().unwrap(), bytes).unwrap()
}

#[test]
fn guarded_core_client_requests_round_trip() {
    let arena = Arena::new().unwrap();
    let secret = guarded(b"1234");
    let requests = [
        Request::Sign {
            key: b"key",
            data: b"data",
            flags: SignFlags::RSA_SHA2_256,
        },
        Request::AddIdentity {
            fields: ProtectedSlice::full(&secret),
            constrained: false,
        },
        Request::AddIdentity {
            fields: ProtectedSlice::full(&secret),
            constrained: true,
        },
        Request::RemoveIdentity { key: b"key" },
        Request::AddSmartcardKey {
            provider: b"provider",
            pin: ProtectedSlice::full(&secret),
            constraints: b"",
            constrained: false,
        },
        Request::AddSmartcardKey {
            provider: b"provider",
            pin: ProtectedSlice::full(&secret),
            constraints: b"",
            constrained: true,
        },
        Request::RemoveSmartcardKey {
            provider: b"provider",
            pin: ProtectedSlice::full(&secret),
        },
    ];
    for request in requests {
        let mut frame = SecretBuffer::new(&arena, 256).unwrap();
        encode_request_into(&request, &mut frame).unwrap();
        let (body, consumed) = frame_body(&frame).unwrap().unwrap();
        assert_eq!(consumed, frame.protected_bytes().len());
        let decoded = decode_request(&body).unwrap();
        assert_eq!(decoded.kind(), request.kind());
        assert_eq!(frame.protected_bytes()[4], request.kind());
        match (&request, decoded) {
            (
                Request::Sign { key, data, flags },
                Request::Sign {
                    key: wire_key,
                    data: wire_data,
                    flags: wire_flags,
                },
            ) => {
                assert_eq!(wire_key, *key);
                assert_eq!(wire_data, *data);
                assert_eq!(wire_flags, *flags);
            }
            (
                Request::AddIdentity {
                    fields,
                    constrained,
                },
                Request::AddIdentity {
                    fields: wire_fields,
                    constrained: wire_constrained,
                },
            ) => {
                assert_eq!(wire_fields.protected_bytes(), fields.protected_bytes());
                assert_eq!(wire_constrained, *constrained);
            }
            (Request::RemoveIdentity { key }, Request::RemoveIdentity { key: wire_key }) => {
                assert_eq!(wire_key, *key);
            }
            (
                Request::AddSmartcardKey {
                    provider,
                    pin,
                    constraints,
                    constrained,
                },
                Request::AddSmartcardKey {
                    provider: wire_provider,
                    pin: wire_pin,
                    constraints: wire_constraints,
                    constrained: wire_constrained,
                },
            ) => {
                assert_eq!(wire_provider, *provider);
                assert_eq!(wire_pin.protected_bytes(), pin.protected_bytes());
                assert_eq!(wire_constraints, *constraints);
                assert_eq!(wire_constrained, *constrained);
            }
            (
                Request::RemoveSmartcardKey { provider, pin },
                Request::RemoveSmartcardKey {
                    provider: wire_provider,
                    pin: wire_pin,
                },
            ) => {
                assert_eq!(wire_provider, *provider);
                assert_eq!(wire_pin.protected_bytes(), pin.protected_bytes());
            }
            _ => panic!("request variant changed after encoding"),
        }
    }
}

#[test]
fn client_encoder_rejects_requests_its_decoder_would_reject() {
    let arena = Arena::new().unwrap();
    let empty = SecretBuffer::new(&arena, 8).unwrap();
    let pin = guarded(b"1234");
    let nul_pin = guarded(b"12\0\0");
    let invalid = [
        Request::AddIdentity {
            fields: ProtectedSlice::full(&empty),
            constrained: false,
        },
        Request::AddSmartcardKey {
            provider: b"reader",
            pin: ProtectedSlice::full(&pin),
            constraints: b"extra",
            constrained: false,
        },
        Request::AddSmartcardKey {
            provider: b"read\0er",
            pin: ProtectedSlice::full(&pin),
            constraints: b"",
            constrained: false,
        },
        Request::AddSmartcardKey {
            provider: b"reader",
            pin: ProtectedSlice::full(&nul_pin),
            constraints: b"",
            constrained: false,
        },
        Request::RemoveSmartcardKey {
            provider: b"read\0er",
            pin: ProtectedSlice::full(&pin),
        },
        Request::RemoveSmartcardKey {
            provider: b"reader",
            pin: ProtectedSlice::full(&nul_pin),
        },
        Request::Lock(ProtectedSlice::full(&nul_pin)),
        Request::Unlock(ProtectedSlice::full(&nul_pin)),
    ];
    for request in invalid {
        let mut out = SecretBuffer::copy_from(&arena, b"sentinel").unwrap();
        assert_eq!(
            encode_request_into(&request, &mut out),
            Err(Error::Malformed)
        );
        assert_eq!(out.protected_bytes(), b"sentinel");
    }
}

#[test]
fn unknown_request_encoding_rejects_every_kind_the_decoder_recognizes() {
    let arena = Arena::new().unwrap();
    for kind in 0..=u8::MAX {
        let request = Request::Unknown {
            kind,
            payload: b"opaque",
        };
        let mut frame = SecretBuffer::new(&arena, 64).unwrap();
        match encode_request_into(&request, &mut frame) {
            Err(error) => {
                assert_eq!(error, Error::Malformed, "kind {kind}");
                assert!(frame.protected_bytes().is_empty());
                let bare = guarded(&[kind]);
                assert!(
                    !matches!(decode_request(&bare), Ok(Request::Unknown { .. })),
                    "kind {kind} refused but decodes as Unknown"
                );
            }
            Ok(()) => {
                let (body, _) = frame_body(&frame).unwrap().unwrap();
                match decode_request(&body) {
                    Ok(Request::Unknown {
                        kind: wire_kind,
                        payload,
                    }) => {
                        assert_eq!(wire_kind, kind);
                        assert_eq!(payload, b"opaque");
                    }
                    other => panic!("kind {kind} encoded as Unknown but decoded as {other:?}"),
                }
            }
        }
    }
}

#[test]
fn framing_reports_partial_and_invalid_headers() {
    assert_eq!(frame_len(&[0, 0, 0]), Ok(None));
    assert_eq!(frame_len(&[0, 0, 0, 0]), Err(Error::InvalidLength));
    assert_eq!(frame_len(&[0, 0, 0, 3]), Ok(Some(3)));
    let frame = guarded(&[0, 0, 0, 3, 11, 9, 8, 7]);
    let (body, consumed) = frame_body(&frame).unwrap().unwrap();
    assert_eq!(body.protected_bytes(), &[11, 9, 8]);
    assert_eq!(consumed, 7);
}

#[test]
fn extension_client_codec_and_reply_context() {
    let arena = Arena::new().unwrap();
    for (name, mode) in [
        (b"ecdh-rebox@joyent.com".as_slice(), ExtensionMode::Draft00),
        (
            b"ecdh-rebox@arekinath.github.io".as_slice(),
            ExtensionMode::Rfc9987,
        ),
    ] {
        let request = ExtensionRequest::Rebox {
            box_data: b"secret box",
            guid: b"guid",
            slot: 0x9d,
            partner_key: b"partner",
            flags: 0,
        };
        let mut frame = SecretBuffer::new(&arena, 512).unwrap();
        encode_extension_request_into(name, mode, &request, &mut frame).unwrap();
        let (body, _) = frame_body(&frame).unwrap().unwrap();
        let Request::Extension {
            name: actual_name,
            payload,
        } = decode_request(&body).unwrap()
        else {
            panic!("extension request expected")
        };
        assert_eq!(actual_name, name);
        let decoded =
            decode_extension_with_context(actual_name, payload.protected_bytes(), mode).unwrap();
        assert!(matches!(
            decoded.request,
            ExtensionRequest::Rebox {
                box_data: b"secret box",
                ..
            }
        ));
        let mut reply = SecretBuffer::new(&arena, 128).unwrap();
        decoded
            .reply
            .encode_secret_into(ExtensionResponse::Rebox(b"new box"), &mut reply)
            .unwrap();
        match decoded.reply.decode_secret_frame(&reply).unwrap() {
            SecretExtensionReply::Data(data) => assert_eq!(data.protected_bytes(), b"new box"),
            SecretExtensionReply::Failure => panic!("expected reboxed data"),
        }
        decoded
            .reply
            .encode_into(ExtensionResponse::Failure, &mut reply)
            .unwrap();
        assert!(matches!(
            decoded.reply.decode_secret_frame(&reply).unwrap(),
            SecretExtensionReply::Failure
        ));
        assert_eq!(
            decoded
                .reply
                .encode_into(ExtensionResponse::Query { names: &[] }, &mut reply),
            Err(Error::ReplyMismatch)
        );
    }
}

#[test]
fn identity_iterator_matches_slice_encoding() {
    let ids = [
        agent_proto::ListedIdentity {
            key: b"first",
            comment: b"one",
        },
        agent_proto::ListedIdentity {
            key: b"second",
            comment: b"two",
        },
    ];
    let mut streamed = HeapBuffer::with_capacity(0);
    let mut collected = HeapBuffer::with_capacity(0);
    encode_identities_into(ids.iter().copied(), &mut streamed).unwrap();
    encode_response_into(agent_proto::Response::Identities(&ids), &mut collected).unwrap();
    assert_eq!(streamed.into_vec(), collected.into_vec());
}
