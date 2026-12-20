// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! pivry's control extensions, `<op>@pivry.org` (docs/pin-caching.md,
//! "Lock and unlock"). A reply is `SUCCESS, byte ok, string text`; a refused
//! request gets a bare `EXTENSION_FAILURE`.

use super::{
    Error, ProtectedSlice, ProtectedView, ProtectedWriter, Reader, ReceiveBuffer, encode_frame,
    message,
};
use std::fmt;

pub const UNLOCK: &str = "unlock@pivry.org";
pub const LOCK: &str = "lock@pivry.org";
pub const STATUS: &str = "status@pivry.org";
pub const RELOAD: &str = "reload@pivry.org";
/// In `query` reply order.
pub const NAMES: [&str; 4] = [UNLOCK, LOCK, STATUS, RELOAD];

pub enum ControlRequest<'a> {
    /// `pin` borrows from the guarded request frame.
    Unlock {
        card: &'a [u8],
        pin: ProtectedSlice<'a>,
    },
    /// An empty `card` locks every card.
    Lock {
        card: &'a [u8],
    },
    Status,
    Reload,
}

impl fmt::Debug for ControlRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let card = match self {
            Self::Unlock { card, .. } | Self::Lock { card } => card.len(),
            Self::Status | Self::Reload => 0,
        };
        f.debug_struct(self.name())
            .field("card_len", &card)
            .finish()
    }
}

impl ControlRequest<'_> {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Unlock { .. } => UNLOCK,
            Self::Lock { .. } => LOCK,
            Self::Status => STATUS,
            Self::Reload => RELOAD,
        }
    }
}

/// `None` when `name` is not a control extension.
pub fn decode_control<'a, S: ProtectedView + ?Sized>(
    name: &[u8],
    source: &'a S,
) -> Option<Result<ControlRequest<'a>, Error>> {
    let payload = source.protected_bytes();
    let mut r = Reader(payload);
    let request = match std::str::from_utf8(name).ok()? {
        UNLOCK => (r.string()).and_then(|card| {
            let len = r.string()?.len();
            let end = payload.len() - r.0.len();
            let pin = ProtectedSlice::subrange(source, end - len..end).ok_or(Error::Malformed)?;
            Ok(ControlRequest::Unlock { card, pin })
        }),
        LOCK => r.string().map(|card| ControlRequest::Lock { card }),
        STATUS => Ok(ControlRequest::Status),
        RELOAD => Ok(ControlRequest::Reload),
        _ => return None,
    };
    Some(request.and_then(|request| r.finish().map(|()| request)))
}

/// Encode a request frame into guarded storage, since unlock carries a PIN.
pub fn encode_control_request_into<B: ProtectedWriter>(
    request: &ControlRequest<'_>,
    out: &mut B,
) -> Result<(), Error> {
    encode_frame(out, |s| {
        s.bytes(&[message::EXTENSION])?;
        s.string(request.name().as_bytes())?;
        match request {
            ControlRequest::Unlock { card, pin } => {
                s.string(card)?;
                s.string(pin.protected_bytes())
            }
            ControlRequest::Lock { card } => s.string(card),
            ControlRequest::Status | ControlRequest::Reload => Ok(()),
        }
    })
}

#[derive(Debug, PartialEq, Eq)]
pub enum ControlReply<'a> {
    /// Not permitted, or not a pivry agent.
    Refused,
    Done(&'a [u8]),
    /// Permitted, but failed; the text says why.
    Failed(&'a [u8]),
}

pub fn encode_control_reply_into<B: ReceiveBuffer>(
    reply: &ControlReply<'_>,
    out: &mut B,
) -> Result<(), Error> {
    encode_frame(out, |s| {
        let (ok, text) = match reply {
            ControlReply::Refused => return s.bytes(&[message::EXTENSION_FAILURE]),
            ControlReply::Done(text) => (1, text),
            ControlReply::Failed(text) => (0, text),
        };
        s.bytes(&[message::SUCCESS, ok])?;
        s.string(text)
    })
}

/// Decode a reply frame body. Any failure message counts as refused.
pub fn decode_control_reply(body: &[u8]) -> Result<ControlReply<'_>, Error> {
    let mut r = Reader(body);
    match r.byte()? {
        message::SUCCESS => {}
        message::FAILURE | message::EXTENSION_FAILURE if r.0.is_empty() => {
            return Ok(ControlReply::Refused);
        }
        _ => return Err(Error::Malformed),
    }
    let ok = r.byte()?;
    let text = r.string()?;
    r.finish()?;
    match ok {
        1 => Ok(ControlReply::Done(text)),
        0 => Ok(ControlReply::Failed(text)),
        _ => Err(Error::Malformed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Request, decode_request, frame_body};
    use buffers::{Arena, ByteView, HeapBuffer, SecretBuffer};

    #[test]
    fn requests_round_trip_and_reject_trailing_bytes() {
        let arena = Arena::new().unwrap();
        let guarded = |bytes: &[u8]| SecretBuffer::copy_from(&arena, bytes).unwrap();
        let pin = guarded(b"123456");
        for request in [
            ControlRequest::Unlock {
                card: b"work",
                pin: ProtectedSlice::full(&pin),
            },
            ControlRequest::Lock { card: b"" },
            ControlRequest::Status,
            ControlRequest::Reload,
        ] {
            let mut frame = SecretBuffer::new(&arena, 64).unwrap();
            encode_control_request_into(&request, &mut frame).unwrap();
            let (body, _) = frame_body(&frame).unwrap().unwrap();
            let Ok(Request::Extension { name, payload }) = decode_request(&body) else {
                panic!("extension expected");
            };
            let decoded = decode_control(name, &payload).unwrap().unwrap();
            assert_eq!(format!("{decoded:?}"), format!("{request:?}"));
            assert!(!format!("{decoded:?}").contains("123456"));
            let mut long = payload.protected_bytes().to_vec();
            long.push(0);
            assert_eq!(
                decode_control(name, &guarded(&long)).unwrap().err(),
                Some(Error::Malformed)
            );
        }
        let wire = guarded(b"\0\0\0\x01w\0\0\0\x041234");
        let Some(Ok(ControlRequest::Unlock { card, pin })) =
            decode_control(b"unlock@pivry.org", &wire)
        else {
            panic!("unlock expected");
        };
        assert_eq!((card, pin.protected_bytes()), (&b"w"[..], &b"1234"[..]));
        assert!(decode_control(b"query", &guarded(b"")).is_none());
    }

    #[test]
    fn replies_and_status_round_trip() {
        for reply in [
            ControlReply::Refused,
            ControlReply::Done(b"retired: work"),
            ControlReply::Failed(b"agent binary replaced; restart the agent"),
        ] {
            let mut out = HeapBuffer::with_capacity(0);
            encode_control_reply_into(&reply, &mut out).unwrap();
            assert_eq!(decode_control_reply(&out.bytes()[4..]), Ok(reply));
        }
        assert_eq!(decode_control_reply(&[5]), Ok(ControlReply::Refused));
        assert_eq!(
            decode_control_reply(&[6, 2, 0, 0, 0, 0]),
            Err(Error::Malformed)
        );
    }
}
