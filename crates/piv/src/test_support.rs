// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Test transports: a scripted APDU exchange and a card simulator.

mod sim;
pub use sim::{SimCard, SimKey};

use crate::Transport;
use std::{collections::VecDeque, io};

/// Expects each command in order and answers with its scripted response.
#[derive(Debug)]
pub struct Script {
    /// A `None` response fails in the transport.
    steps: VecDeque<(Vec<u8>, Option<Vec<u8>>)>,
    extended: bool,
    reset: bool,
    unexpected: Vec<Vec<u8>>,
}

pub const SELECT: [u8; 17] = [0, 0xa4, 4, 0, 11, 0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 1, 0, 0];
pub const OK: [u8; 2] = [0x90, 0];

/// GET DATA for a 3-byte object id.
pub fn get_data(id: &[u8; 3]) -> Vec<u8> {
    [&[0, 0xcb, 0x3f, 0xff, 5, 0x5c, 3][..], id, &[0]].concat()
}

/// Successful GET DATA response wrapping `body` in tag 53.
pub fn object(body: &[u8]) -> Vec<u8> {
    [&tlv(0x53, body)[..], &OK].concat()
}

/// Certificate object response for `der`.
pub fn certificate(der: &[u8]) -> Vec<u8> {
    object(&[&tlv(0x70, der)[..], &[0x71, 1, 0]].concat())
}

/// PUT DATA of `body` to a 3-byte object id, in one short APDU.
pub fn put_data(id: &[u8; 3], body: &[u8]) -> Vec<u8> {
    let data = [&[0x5c, 3][..], id, &tlv(0x53, body)].concat();
    let len = u8::try_from(data.len()).expect("short APDU");
    [&[0, 0xdb, 0x3f, 0xff, len][..], &data, &[0]].concat()
}

/// AES-192 management key 00..17, as authenticated by [`admin_auth`].
pub fn admin_key() -> Vec<u8> {
    (0..24).collect()
}

/// Management-key challenge request for AES-192.
pub const ADMIN_CHALLENGE: [u8; 10] = [0, 0x87, 0x0a, 0x9b, 4, 0x7c, 2, 0x81, 0, 0];

/// Successful AES-192 authentication with [`admin_key`].
pub fn admin_auth() -> [(Vec<u8>, Vec<u8>); 2] {
    let mut challenge = vec![0x7c, 0x12, 0x81, 0x10];
    challenge.extend((0..16).map(|i| i * 0x11));
    challenge.extend(OK);
    let mut response = vec![0, 0x87, 0x0a, 0x9b, 20, 0x7c, 18, 0x82, 16];
    response.extend([
        0xdd, 0xa9, 0x7c, 0xa4, 0x86, 0x4c, 0xdf, 0xe0, 0x6e, 0xaf, 0x70, 0xa0, 0xec, 0x0d, 0x71,
        0x91, 0,
    ]);
    [
        (ADMIN_CHALLENGE.to_vec(), challenge),
        (response, OK.to_vec()),
    ]
}

fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    crate::put_tlv_len(&mut out, value.len());
    out.extend_from_slice(value);
    out
}

impl Script {
    pub fn new(steps: impl IntoIterator<Item = (Vec<u8>, Vec<u8>)>) -> Self {
        Self {
            steps: steps.into_iter().map(|(c, r)| (c, Some(r))).collect(),
            extended: false,
            reset: false,
            unexpected: Vec::new(),
        }
    }

    /// A script that starts with a successful SELECT.
    pub fn selected(steps: impl IntoIterator<Item = (Vec<u8>, Vec<u8>)>) -> Self {
        Self::new([(SELECT.to_vec(), OK.to_vec())].into_iter().chain(steps))
    }

    /// Expect `command` next; answer `response`, or fail in the transport.
    pub fn push(&mut self, command: Vec<u8>, response: Option<Vec<u8>>) {
        self.steps.push_back((command, response));
    }

    /// Advertise extended APDU support.
    pub fn extended(mut self) -> Self {
        self.extended = true;
        self
    }

    /// Every step ran and no unexpected command arrived.
    pub fn done(&self) -> bool {
        self.steps.is_empty() && self.unexpected.is_empty()
    }

    /// Panics, naming each unexpected command and unconsumed step.
    #[track_caller]
    pub fn finish(&self) {
        assert!(
            self.done(),
            "unexpected APDUs: {:02x?}; unconsumed steps: {:02x?}",
            self.unexpected,
            self.steps
        );
    }

    /// The transaction was armed to end with a card reset.
    pub fn reset(&self) -> bool {
        self.reset
    }

    /// Like [`Self::reset`], and disarms, so each operation can be checked alone.
    pub fn take_reset(&mut self) -> bool {
        std::mem::take(&mut self.reset)
    }
}

/// Unexpected commands fail in the transport rather than panicking, since
/// they may arrive from `Drop` during unwinding; they are reported here.
impl Drop for Script {
    fn drop(&mut self) {
        if !std::thread::panicking() && !self.unexpected.is_empty() {
            panic!("unexpected APDUs: {:02x?}", self.unexpected);
        }
    }
}

impl Transport for Script {
    type Error = io::Error;
    fn transmit(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, Self::Error> {
        if self
            .steps
            .front()
            .is_none_or(|(expected, _)| expected != command)
        {
            self.unexpected.push(command.to_vec());
            return Err(io::Error::other("unexpected APDU"));
        }
        let (_, data) = self.steps.pop_front().expect("checked above");
        let data = data.ok_or_else(|| io::Error::other("scripted transport failure"))?;
        response[..data.len()].copy_from_slice(&data);
        Ok(data.len())
    }
    fn supports_extended_apdu(&self) -> bool {
        self.extended
    }
    fn require_reset(&mut self) {
        self.reset = true;
    }
}
