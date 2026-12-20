// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Seeded property tests for private wire primitives. Run with
//! `cargo test -p pivry-piv --lib fuzz_tests --offline`.

use super::*;
use std::convert::Infallible;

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
fn fuzz_tests_tlv_bounds_and_roundtrip() {
    let mut rng = Random::new();
    for i in 0..4_000 {
        let len = (rng.next() as usize) % 300;
        let input = rng.bytes(len);
        if let Some((_, value, rest)) = tlv(&input) {
            assert!(value.len() + rest.len() < input.len(), "case {i}");
            assert_eq!(rest.as_ptr(), input[input.len() - rest.len()..].as_ptr());
        }
    }
    for len in [0, 1, 127, 128, 255, 256, 65_535] {
        let value = rng.bytes(len);
        let mut encoded = vec![0x53];
        put_tlv_len(&mut encoded, len);
        encoded.extend(&value);
        let (tag, decoded, rest) = tlv(&encoded).unwrap();
        assert_eq!(tag, 0x53);
        assert_eq!(decoded, value);
        assert!(rest.is_empty());
    }
    for (len, expected) in [
        (0, &[0][..]),
        (127, &[127][..]),
        (128, &[0x81, 128][..]),
        (255, &[0x81, 255][..]),
        (256, &[0x82, 1, 0][..]),
        (65_535, &[0x82, 255, 255][..]),
    ] {
        let mut encoded = Vec::new();
        put_tlv_len(&mut encoded, len);
        assert_eq!(encoded, expected, "length {len}");
    }
}

struct Replies {
    replies: Vec<Vec<u8>>,
    sent: Vec<Vec<u8>>,
}
impl Transport for Replies {
    type Error = Infallible;
    fn transmit(&mut self, command: &[u8], out: &mut [u8]) -> Result<usize, Self::Error> {
        self.sent.push(command.to_vec());
        let reply = if self.replies.is_empty() {
            vec![0x90, 0]
        } else {
            self.replies.remove(0)
        };
        // Deliberately report invalid sizes too: the exchange layer must reject them.
        let copied = reply.len().min(out.len());
        out[..copied].copy_from_slice(&reply[..copied]);
        Ok(reply.len())
    }
    fn require_reset(&mut self) {}
}

#[test]
fn fuzz_tests_exchange_random_replies_and_chains() {
    let arena = Arena::new().unwrap();
    let mut rng = Random::new();
    for i in 0..2_000 {
        let size = (rng.next() as usize) % 256;
        let payload = rng.bytes(size);
        let (reply, expected) = match i % 4 {
            0 => (
                [payload.as_slice(), &[0x90, 0]].concat(),
                Some(Status::SUCCESS),
            ),
            1 => (
                [payload.as_slice(), &[0x69, 0x82]].concat(),
                Some(Status::SECURITY_STATUS_NOT_SATISFIED),
            ),
            2 => (vec![rng.next() as u8], None),
            _ => ([payload.as_slice(), &[0x12, 0x34]].concat(), None),
        };
        let mut transport = Replies {
            replies: vec![reply],
            sent: vec![],
        };
        let command = apdu::guarded_command::<Infallible>(&arena, &[0, 0xa4, 4, 0, 0]).unwrap();
        let mut data = HeapBuffer::with_capacity(0);
        let result = apdu::exchange_into_with_sizing(
            &mut transport,
            command,
            &mut data,
            ObjectReadSizing::ChainedHeap,
        );
        match expected {
            Some(status) => {
                assert_eq!(result.unwrap(), status, "case {i}");
                assert_eq!(data.bytes(), payload, "case {i}");
            }
            None => assert!(matches!(result, Err(Error::MalformedResponse)), "case {i}"),
        }
        assert_eq!(transport.sent.len(), 1);
        assert!(data.bytes().len() <= 65_536);
    }
    let mut transport = Replies {
        replies: vec![vec![0x42, 0x61, 1]; 256],
        sent: vec![],
    };
    let command = apdu::guarded_command::<Infallible>(&arena, &[0, 0xa4, 4, 0, 0]).unwrap();
    let mut data = HeapBuffer::with_capacity(0);
    assert!(matches!(
        apdu::exchange_into_with_sizing(
            &mut transport,
            command,
            &mut data,
            ObjectReadSizing::ChainedHeap
        ),
        Err(Error::MalformedResponse)
    ));
    assert_eq!(transport.sent.len(), 256);
    for sw in [[0x90, 0], [0x69, 0x82]] {
        let mut transport = Replies {
            replies: vec![vec![0x53, 4, 0x61, 2], sw.to_vec()],
            sent: vec![],
        };
        let command = apdu::guarded_command::<Infallible>(&arena, &[0, 0xa4, 4, 0, 0]).unwrap();
        let mut data = HeapBuffer::with_capacity(0);
        let result = apdu::exchange_into_with_sizing(
            &mut transport,
            command,
            &mut data,
            ObjectReadSizing::Heap,
        );
        assert_eq!(transport.sent[1], [0, 0xc0, 0, 0, 2]);
        if sw == [0x90, 0] {
            assert_eq!(result.unwrap(), Status::SUCCESS);
            assert_eq!(data.bytes(), [0x53, 4]);
        } else {
            assert!(matches!(result, Err(Error::MalformedResponse)));
        }
    }
}

#[test]
fn fuzz_tests_guarded_reply_announcements_fit_capacity() {
    let arena = Arena::new().unwrap();
    // Capacity 8 leaves 6 bytes after the first 2 data bytes: 61 04 fits
    // (4 + SW), 61 05 doesn't. 6C 07 needs 9 bytes from an empty buffer.
    for (reply, fits) in [
        (vec![0x53, 4, 0x61, 4], true),
        (vec![0x53, 4, 0x61, 5], false),
        (vec![0x53, 4, 0x61, 0], false),
        (vec![0x6c, 6], true),
        (vec![0x6c, 7], false),
    ] {
        let mut transport = Replies {
            replies: vec![reply.clone()],
            sent: vec![],
        };
        let command =
            apdu::guarded_command::<Infallible>(&arena, &[0, 0xcb, 0x3f, 0xff, 0]).unwrap();
        let mut data = SecretBuffer::new(&arena, 8).unwrap();
        let result = apdu::exchange_into_with_sizing(
            &mut transport,
            command,
            &mut data,
            ObjectReadSizing::Caller,
        );
        if fits {
            assert_eq!(result.unwrap(), Status::SUCCESS, "{reply:02x?}");
            assert_eq!(transport.sent.len(), 2, "{reply:02x?}");
        } else {
            assert!(matches!(result, Err(Error::BufferTooSmall)), "{reply:02x?}");
            assert_eq!(transport.sent.len(), 1, "{reply:02x?}");
        }
    }
}

#[test]
fn fuzz_tests_payload_chunking() {
    let arena = Arena::new().unwrap();
    let mut rng = Random::new();
    for len in [1, 254, 255, 256, 511, 512, 1024, 4096] {
        for max in [None, Some(512)] {
            let payload = rng.bytes(len);
            let chunks = len.div_ceil(if max.is_some() && len > 255 { 512 } else { 255 });
            let mut transport = Replies {
                replies: vec![vec![0x90, 0]; chunks],
                sent: vec![],
            };
            let mut response = HeapBuffer::with_capacity(0);
            let status = apdu::send_payload_into(
                &mut transport,
                &arena,
                0xdb,
                0x3f,
                0xff,
                &payload,
                max,
                true,
                &mut response,
            )
            .unwrap();
            assert_eq!(status, Status::SUCCESS);
            assert_eq!(transport.sent.len(), chunks);
            let mut reconstructed = Vec::new();
            for (index, command) in transport.sent.iter().enumerate() {
                assert_eq!(command[0], if index + 1 == chunks { 0 } else { 0x10 });
                assert_eq!(&command[1..4], &[0xdb, 0x3f, 0xff]);
                let extended = max.is_some() && len > 255;
                let header = if extended { 7 } else { 5 };
                let n = if extended {
                    u16::from_be_bytes([command[5], command[6]]) as usize
                } else {
                    command[4] as usize
                };
                reconstructed.extend_from_slice(&command[header..header + n]);
                assert_eq!(
                    command.len(),
                    header + n + usize::from(index + 1 == chunks) * if extended { 2 } else { 1 }
                );
            }
            assert_eq!(reconstructed, payload);
        }
    }
}

#[test]
fn fuzz_tests_mid_chain_reply_stops_chaining() {
    let arena = Arena::new().unwrap();
    let mut rng = Random::new();
    for _ in 0..64 {
        let chunks = 2 + rng.next() as usize % 4;
        let payload = rng.bytes(255 * chunks);
        let at = rng.next() as usize % (chunks - 1);
        let len = 1 + rng.next() as usize % 32;
        let mut data = rng.bytes(len);
        let mut replies = vec![vec![0x90, 0]; at];
        let expected = match rng.next() % 5 {
            0 => {
                data.extend_from_slice(&[0x90, 0]);
                replies.push(data);
                None
            }
            1 => {
                replies.push(vec![0x61, data.len() as u8]);
                data.extend_from_slice(&[0x90, 0]);
                replies.push(data);
                None
            }
            2 => {
                data.extend_from_slice(&[0x62 + (rng.next() & 1) as u8, rng.next() as u8]);
                replies.push(data);
                None
            }
            3 => {
                let sw2 = 0xc0 | rng.next() as u8 & 0x0f;
                replies.push(vec![0x63, sw2]);
                Some(Status::try_from(0x6300 | u16::from(sw2)).unwrap())
            }
            _ => {
                replies.push(vec![0x69, 0x82]);
                Some(Status::try_from(0x6982).unwrap())
            }
        };
        let sent = replies.len();
        let mut transport = Replies {
            replies,
            sent: vec![],
        };
        let mut response = HeapBuffer::with_capacity(258);
        let result = apdu::send_payload_into(
            &mut transport,
            &arena,
            0xdb,
            0x3f,
            0xff,
            &payload,
            None,
            true,
            &mut response,
        );
        match expected {
            Some(status) => assert_eq!(result.unwrap(), status),
            None => assert!(matches!(result, Err(Error::MalformedResponse))),
        }
        assert!(response.bytes().is_empty());
        assert_eq!(transport.sent.len(), sent);
        assert!(transport.sent[..=at].iter().all(|c| c[0] == 0x10));
    }
}

#[test]
fn fuzz_tests_wrong_le_is_corrected_only_when_le_was_sent() {
    let arena = Arena::new().unwrap();
    for (command, corrected) in [
        (vec![0, 0xc0, 0, 0, 0], Some(vec![0, 0xc0, 0, 0, 9])),
        (
            vec![0, 0xdb, 0, 0, 1, 7, 0],
            Some(vec![0, 0xdb, 0, 0, 1, 7, 9]),
        ),
        (
            vec![0, 0xdb, 0, 0, 0, 0, 1, 7, 0, 0],
            Some(vec![0, 0xdb, 0, 0, 0, 0, 1, 7, 0, 9]),
        ),
        (vec![0, 0xdb, 0, 0, 1, 7], None),
        (vec![0, 0xdb, 0, 0, 0, 0, 1, 7], None),
        (vec![0, 0x20, 0, 0x80], None),
    ] {
        let mut transport = Replies {
            replies: vec![vec![0x6c, 9], vec![0x90, 0]],
            sent: vec![],
        };
        let guarded = apdu::guarded_command::<Infallible>(&arena, &command).unwrap();
        let mut data = HeapBuffer::with_capacity(0);
        let status = apdu::exchange_into_with_sizing(
            &mut transport,
            guarded,
            &mut data,
            ObjectReadSizing::Heap,
        )
        .unwrap();
        let expected = match &corrected {
            Some(corrected) => (Status::SUCCESS, vec![command.clone(), corrected.clone()]),
            None => (Status::try_from(0x6c09).unwrap(), vec![command.clone()]),
        };
        assert_eq!((status, transport.sent), expected, "{command:02x?}");
    }
}
