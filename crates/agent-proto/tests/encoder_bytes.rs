// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Byte-exact output of every request encoder variant and of control replies,
//! which the capture tests do not pin. Core and extension replies are pinned
//! by `core_capture`, `pivy_capture` and `extension_wire`.

use agent_proto::control::{
    ControlReply, ControlRequest, encode_control_reply_into, encode_control_request_into,
};
use agent_proto::{
    ExtensionMode as Mode, ExtensionRequest as Ext, Request, SignFlags,
    encode_extension_request_into, encode_request_into,
};
use buffers::{Arena, ByteView, HeapBuffer, ProtectedSlice, ProtectedView, SecretBuffer};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn frames() -> Vec<(&'static str, Vec<u8>)> {
    let arena = Arena::new().unwrap();
    let secret = SecretBuffer::copy_from(&arena, b"pin").unwrap();
    let pin = || ProtectedSlice::full(&secret);
    let [payload, unlock_pin] = [b"pl", b"12"].map(|b| SecretBuffer::copy_from(&arena, b).unwrap());
    let mut frames = Vec::new();
    let guarded = |encode: &dyn Fn(&mut SecretBuffer)| {
        let mut out = SecretBuffer::new(&arena, 256).unwrap();
        encode(&mut out);
        out.protected_bytes().to_vec()
    };
    let heap = |encode: &dyn Fn(&mut HeapBuffer)| {
        let mut out = HeapBuffer::with_capacity(0);
        encode(&mut out);
        out.bytes().to_vec()
    };

    let requests = [
        ("identities", Request::Identities),
        ("remove-all", Request::RemoveAll),
        (
            "sign",
            Request::Sign {
                key: b"k",
                data: b"dd",
                flags: SignFlags::RSA_SHA2_512,
            },
        ),
        (
            "add-identity",
            Request::AddIdentity {
                fields: pin(),
                constrained: false,
            },
        ),
        (
            "add-id-constrained",
            Request::AddIdentity {
                fields: pin(),
                constrained: true,
            },
        ),
        ("remove-identity", Request::RemoveIdentity { key: b"k" }),
        (
            "add-smartcard",
            Request::AddSmartcardKey {
                provider: b"p",
                pin: pin(),
                constraints: b"",
                constrained: false,
            },
        ),
        (
            "add-smartcard-constrained",
            Request::AddSmartcardKey {
                provider: b"p",
                pin: pin(),
                constraints: b"cc",
                constrained: true,
            },
        ),
        (
            "remove-smartcard",
            Request::RemoveSmartcardKey {
                provider: b"p",
                pin: pin(),
            },
        ),
        ("lock", Request::Lock(pin())),
        ("unlock", Request::Unlock(pin())),
        (
            "extension",
            Request::Extension {
                name: b"x@y",
                payload: ProtectedSlice::full(&payload),
            },
        ),
        (
            "unknown",
            Request::Unknown {
                kind: 99,
                payload: b"pl",
            },
        ),
    ];
    for (label, request) in &requests {
        frames.push((
            *label,
            guarded(&|out| encode_request_into(request, out).unwrap()),
        ));
    }

    let ext_requests = [
        (
            "ext-query-draft00",
            b"query".as_slice(),
            Mode::Draft00,
            Ext::Query,
        ),
        ("ext-query-rfc", b"query", Mode::Rfc9987, Ext::Query),
        (
            "ext-session-bind",
            b"session-bind@openssh.com",
            Mode::Rfc9987,
            Ext::SessionBind {
                host_key: b"h",
                session_id: b"s",
                signature: b"g",
                forwarding: 1,
            },
        ),
        (
            "ext-ecdh-wrapped",
            b"ecdh@joyent.com",
            Mode::Draft00,
            Ext::Ecdh {
                card_key: b"c",
                partner_key: b"pp",
                flags: 7,
            },
        ),
        (
            "ext-ecdh-rfc",
            b"ecdh@arekinath.github.io",
            Mode::Rfc9987,
            Ext::Ecdh {
                card_key: b"c",
                partner_key: b"pp",
                flags: 7,
            },
        ),
        (
            "ext-rebox-wrapped",
            b"ecdh-rebox@joyent.com",
            Mode::Legacy,
            Ext::Rebox {
                box_data: b"b",
                guid: b"g",
                slot: 0x9d,
                partner_key: b"p",
                flags: 1,
            },
        ),
        (
            "ext-x509",
            b"x509-certs@joyent.com",
            Mode::Draft13,
            Ext::X509Certificate {
                card_key: b"c",
                flags: 2,
            },
        ),
        (
            "ext-attest-wrapped",
            b"ykpiv-attest@joyent.com",
            Mode::Draft00,
            Ext::Attestation {
                card_key: b"c",
                flags: 3,
            },
        ),
        (
            "ext-prehash",
            b"sign-prehash-v2@arekinath.github.io",
            Mode::Rfc9987,
            Ext::PrehashSign {
                card_key: b"c",
                digest: b"d",
                flags: 4,
            },
        ),
    ];
    for (label, name, mode, request) in &ext_requests {
        frames.push((
            *label,
            guarded(&|out| encode_extension_request_into(name, *mode, request, out).unwrap()),
        ));
    }

    let controls = [
        (
            "control-unlock",
            ControlRequest::Unlock {
                card: b"w",
                pin: ProtectedSlice::full(&unlock_pin),
            },
        ),
        ("control-lock", ControlRequest::Lock { card: b"" }),
        ("control-status", ControlRequest::Status),
        ("control-reload", ControlRequest::Reload),
    ];
    for (label, request) in &controls {
        frames.push((
            *label,
            guarded(&|out| encode_control_request_into(request, out).unwrap()),
        ));
    }
    for (label, reply) in [
        ("control-refused", ControlReply::Refused),
        ("control-done", ControlReply::Done(b"ok")),
        ("control-failed", ControlReply::Failed(b"no")),
    ] {
        frames.push((
            label,
            heap(&|out| encode_control_reply_into(&reply, out).unwrap()),
        ));
    }
    frames
}

/// Recorded from the encoders before they shared one body per message.
const EXPECTED: &[(&str, &str)] = &[
    ("identities", "000000010b"),
    ("remove-all", "0000000113"),
    ("sign", "000000100d000000016b00000002646400000004"),
    ("add-identity", "000000041170696e"),
    ("add-id-constrained", "000000041970696e"),
    ("remove-identity", "0000000612000000016b"),
    ("add-smartcard", "0000000d1400000001700000000370696e"),
    (
        "add-smartcard-constrained",
        "0000000f1a00000001700000000370696e6363",
    ),
    ("remove-smartcard", "0000000d1500000001700000000370696e"),
    ("lock", "00000008160000000370696e"),
    ("unlock", "00000008170000000370696e"),
    ("extension", "0000000a1b00000003784079706c"),
    ("unknown", "0000000363706c"),
    ("ext-query-draft00", "0000000e1b00000005717565727900000000"),
    ("ext-query-rfc", "0000000a1b000000057175657279"),
    (
        "ext-session-bind",
        "0000002d1b0000001873657373696f6e2d62696e64406f70656e7373682e636f6d00000001680000000173000000016701",
    ),
    (
        "ext-ecdh-wrapped",
        "000000271b0000000f65636468406a6f79656e742e636f6d0000000f000000016300000002707000000007",
    ),
    (
        "ext-ecdh-rfc",
        "0000002c1b0000001865636468406172656b696e6174682e6769746875622e696f000000016300000002707000000007",
    ),
    (
        "ext-rebox-wrapped",
        "000000321b00000015656364682d7265626f78406a6f79656e742e636f6d00000014000000016200000001679d000000017000000001",
    ),
    (
        "ext-x509",
        "000000231b00000015783530392d6365727473406a6f79656e742e636f6d000000016300000002",
    ),
    (
        "ext-attest-wrapped",
        "000000291b00000017796b7069762d617474657374406a6f79656e742e636f6d00000009000000016300000003",
    ),
    (
        "ext-prehash",
        "000000361b000000237369676e2d707265686173682d7632406172656b696e6174682e6769746875622e696f0000000163000000016400000004",
    ),
    (
        "control-unlock",
        "000000201b00000010756e6c6f636b4070697672792e6f72670000000177000000023132",
    ),
    (
        "control-lock",
        "000000171b0000000e6c6f636b4070697672792e6f726700000000",
    ),
    (
        "control-status",
        "000000151b000000107374617475734070697672792e6f7267",
    ),
    (
        "control-reload",
        "000000151b0000001072656c6f61644070697672792e6f7267",
    ),
    ("control-refused", "000000011c"),
    ("control-done", "000000080601000000026f6b"),
    ("control-failed", "000000080600000000026e6f"),
];

#[test]
fn every_encoder_variant_matches_recorded_bytes() {
    let actual = frames();
    assert_eq!(actual.len(), EXPECTED.len());
    for ((label, bytes), (expected_label, expected)) in actual.iter().zip(EXPECTED) {
        assert_eq!(label, expected_label);
        assert_eq!(hex(bytes), *expected, "{label}");
    }
}
