// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Independent seeded parser and frame property tests.
//! Run with `cargo test -p pivry-agent-proto --test fuzz_parsing --offline`.

use agent_proto::{
    Error, MAX_FRAME_LEN, Request, decode_frame, decode_request, encode_request_into,
};
use buffers::{Arena, ProtectedView, SecretBuffer};

const DEFAULT_FUZZ_SEED: u64 = 0x50_49_56_52_59;

struct Random(u64);
impl Random {
    fn new() -> Self {
        let seed = std::env::var("PIVRY_FUZZ_SEED")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(DEFAULT_FUZZ_SEED);
        Self(if seed == 0 { DEFAULT_FUZZ_SEED } else { seed })
    }
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}

#[test]
fn arbitrary_requests_stay_within_guarded_input() {
    let arena = Arena::new().unwrap();
    let mut rng = Random::new();
    let mut accepted = 0;
    for i in 0..8_000 {
        let len = (rng.next() as usize) % 512;
        let mut body = match i % 4 {
            0 => [
                vec![13, 0, 0, 0, 2],
                rng.bytes(2),
                vec![0, 0, 0, 3],
                rng.bytes(3),
                vec![0, 0, 0, 2],
            ]
            .concat(),
            1 => [vec![22, 0, 0, 0, 4], rng.bytes(4)].concat(),
            2 => vec![11],
            _ => rng.bytes(len),
        };
        if i % 8 == 4 && body.len() >= 5 {
            body[4] = 0xff; // Corrupt a length in an otherwise valid skeleton.
            assert!(matches!(
                decode_request(&SecretBuffer::copy_from(&arena, &body).unwrap()),
                Err(Error::Malformed)
            ));
            continue;
        }
        let guarded = SecretBuffer::copy_from(&arena, &body).unwrap();
        if let Ok(request) = decode_request(&guarded) {
            accepted += 1;
            // Decoding is exact, so the encoder must reproduce the frame.
            let mut frame = SecretBuffer::new(&arena, body.len() + 4).unwrap();
            encode_request_into(&request, &mut frame).unwrap();
            assert_eq!(frame.protected_bytes()[4..], body, "{request:?}");
            let within = |part: &[u8]| {
                let start = guarded.protected_bytes().as_ptr() as usize;
                let end = start + guarded.len();
                let ptr = part.as_ptr() as usize;
                ptr >= start && ptr <= end && part.len() <= end - ptr
            };
            match request {
                Request::Sign { key, data, .. } => assert!(within(key) && within(data)),
                Request::AddIdentity { fields, .. } => assert!(within(fields.protected_bytes())),
                Request::RemoveIdentity { key } => assert!(within(key)),
                Request::AddSmartcardKey {
                    provider,
                    pin,
                    constraints,
                    ..
                } => {
                    assert!(
                        within(provider) && within(pin.protected_bytes()) && within(constraints)
                    );
                }
                Request::RemoveSmartcardKey { provider, pin } => {
                    assert!(within(provider) && within(pin.protected_bytes()));
                }
                Request::Lock(secret) | Request::Unlock(secret) => {
                    assert!(within(secret.protected_bytes()))
                }
                Request::Extension { name, payload } => {
                    assert!(within(name) && within(payload.protected_bytes()))
                }
                Request::Unknown { payload, .. } => assert!(within(payload)),
                Request::Identities | Request::RemoveAll => assert_eq!(body.len(), 1),
            }
        }
    }
    assert!(
        accepted >= 5_000,
        "too few structured requests decoded: {accepted}"
    );
}

#[test]
fn frames_decode_at_exact_boundary_for_arbitrary_bodies() {
    let mut rng = Random::new();
    for _ in 0..2_000 {
        let len = 1 + (rng.next() as usize) % 4096;
        let body = rng.bytes(len);
        let mut frame = (len as u32).to_be_bytes().to_vec();
        frame.extend(&body);
        let trailing = (rng.next() as usize) % 8;
        frame.extend(rng.bytes(trailing));
        for prefix in [0, 1, 2, 3, 4, 4 + len / 2, 4 + len - 1] {
            assert_eq!(decode_frame(&frame[..prefix]), Ok(None));
        }
        let (decoded, used) = decode_frame(&frame).unwrap().unwrap();
        assert_eq!(decoded, body);
        assert_eq!(used, len + 4);
    }
    assert_eq!(decode_frame(&[0, 0, 0, 0]), Err(Error::InvalidLength));
    let mut max = vec![0, 4, 0, 0];
    max.resize(4 + MAX_FRAME_LEN, 42);
    assert_eq!(decode_frame(&max).unwrap().unwrap().0.len(), MAX_FRAME_LEN);
    assert_eq!(
        decode_frame(&((MAX_FRAME_LEN + 1) as u32).to_be_bytes()),
        Err(Error::TooLarge)
    );
}
