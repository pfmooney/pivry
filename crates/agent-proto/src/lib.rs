// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Byte-slice SSH agent framing and core message codec. No transport is provided.

use buffers::{
    ByteView, CapacityError, ProtectedSlice, ProtectedView, ProtectedWriter, ReceiveBuffer,
};
use std::fmt;

pub mod control;
mod extension;
pub use extension::{
    DecodedExtension, ExtensionMode, ExtensionReplyContext, ExtensionRequest, ExtensionResponse,
    SecretExtensionReply, decode_extension, decode_extension_with_context,
    encode_extension_request_into, encode_extension_response_into,
    encode_secret_extension_response_into, extension_reply_context, infer_extension_mode,
};

/// Maximum accepted frame body, including the message type.
pub const MAX_FRAME_LEN: usize = 256 * 1024;

/// SSH agent message numbers used by this codec.
pub mod message {
    pub const FAILURE: u8 = 5;
    pub const SUCCESS: u8 = 6;
    pub const REQUEST_IDENTITIES: u8 = 11;
    pub const IDENTITIES_ANSWER: u8 = 12;
    pub const SIGN_REQUEST: u8 = 13;
    pub const SIGN_RESPONSE: u8 = 14;
    pub const ADD_IDENTITY: u8 = 17;
    pub const REMOVE_IDENTITY: u8 = 18;
    pub const REMOVE_ALL_IDENTITIES: u8 = 19;
    pub const ADD_SMARTCARD_KEY: u8 = 20;
    pub const REMOVE_SMARTCARD_KEY: u8 = 21;
    pub const LOCK: u8 = 22;
    pub const UNLOCK: u8 = 23;
    pub const ADD_ID_CONSTRAINED: u8 = 25;
    pub const ADD_SMARTCARD_KEY_CONSTRAINED: u8 = 26;
    pub const EXTENSION: u8 = 27;
    pub const EXTENSION_FAILURE: u8 = 28;
    pub const EXTENSION_RESPONSE: u8 = 29;
}

/// OpenSSH signature algorithm flags. Unrecognized bits are preserved for the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignFlags(u32);
impl SignFlags {
    pub const RSA_SHA2_256: Self = Self(2);
    pub const RSA_SHA2_512: Self = Self(4);
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }
    pub const fn bits(self) -> u32 {
        self.0
    }
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}
impl std::ops::BitOr for SignFlags {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidLength,
    Malformed,
    TooLarge,
    UnknownExtension,
    SensitiveOutput,
    ReplyMismatch,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidLength => "invalid agent frame length",
            Self::Malformed => "malformed agent message",
            Self::TooLarge => "agent message exceeds storage or protocol limit",
            Self::UnknownExtension => "unknown agent extension",
            Self::SensitiveOutput => "sensitive agent response requires guarded storage",
            Self::ReplyMismatch => "agent extension reply does not match request",
        })
    }
}
impl std::error::Error for Error {}
impl From<CapacityError> for Error {
    fn from(_: CapacityError) -> Self {
        Self::TooLarge
    }
}

/// Body length declared by a complete four-byte prefix.
pub fn frame_len(header: &[u8]) -> Result<Option<usize>, Error> {
    let Some(bytes) = header.get(..4) else {
        return Ok(None);
    };
    let len = u32::from_be_bytes(bytes.try_into().unwrap()) as usize;
    if len == 0 {
        return Err(Error::InvalidLength);
    }
    if len > MAX_FRAME_LEN {
        return Err(Error::TooLarge);
    }
    Ok(Some(len))
}

/// Body of one complete guarded frame, with any following bytes excluded.
pub fn frame_body<S: ProtectedView + ?Sized>(
    frame: &S,
) -> Result<Option<(ProtectedSlice<'_>, usize)>, Error> {
    let Some(len) = frame_len(frame.protected_bytes())? else {
        return Ok(None);
    };
    let end = 4 + len;
    if frame.protected_bytes().len() < end {
        return Ok(None);
    }
    Ok(Some((
        ProtectedSlice::subrange(frame, 4..end).expect("checked frame range"),
        end,
    )))
}

/// Returns a complete body and consumed byte count, or `None` if more bytes are needed.
pub fn decode_frame<B: ByteView + ?Sized>(input: &B) -> Result<Option<(&[u8], usize)>, Error> {
    let input = input.bytes();
    let Some(n) = frame_len(input)? else {
        return Ok(None);
    };
    let end = 4 + n;
    if input.len() < end {
        return Ok(None);
    }
    Ok(Some((&input[4..end], end)))
}

/// A decoded request borrowing from its guarded frame. Lock/unlock
/// passphrases stay guarded views.
#[derive(strum::AsRefStr)]
pub enum Request<'a> {
    Identities,
    Sign {
        key: &'a [u8],
        data: &'a [u8],
        flags: SignFlags,
    },
    /// Opaque private-key fields remain in guarded frame storage.
    AddIdentity {
        fields: ProtectedSlice<'a>,
        constrained: bool,
    },
    RemoveIdentity {
        key: &'a [u8],
    },
    AddSmartcardKey {
        provider: &'a [u8],
        pin: ProtectedSlice<'a>,
        constraints: &'a [u8],
        constrained: bool,
    },
    RemoveSmartcardKey {
        provider: &'a [u8],
        pin: ProtectedSlice<'a>,
    },
    Lock(ProtectedSlice<'a>),
    Unlock(ProtectedSlice<'a>),
    RemoveAll,
    /// `payload` borrows from the guarded request frame; it may carry a PIN.
    Extension {
        name: &'a [u8],
        payload: ProtectedSlice<'a>,
    },
    Unknown {
        kind: u8,
        payload: &'a [u8],
    },
}

impl Request<'_> {
    pub const fn kind(&self) -> u8 {
        match self {
            Self::Identities => message::REQUEST_IDENTITIES,
            Self::Sign { .. } => message::SIGN_REQUEST,
            Self::AddIdentity {
                constrained: false, ..
            } => message::ADD_IDENTITY,
            Self::AddIdentity {
                constrained: true, ..
            } => message::ADD_ID_CONSTRAINED,
            Self::RemoveIdentity { .. } => message::REMOVE_IDENTITY,
            Self::AddSmartcardKey {
                constrained: false, ..
            } => message::ADD_SMARTCARD_KEY,
            Self::AddSmartcardKey {
                constrained: true, ..
            } => message::ADD_SMARTCARD_KEY_CONSTRAINED,
            Self::RemoveSmartcardKey { .. } => message::REMOVE_SMARTCARD_KEY,
            Self::RemoveAll => message::REMOVE_ALL_IDENTITIES,
            Self::Lock(_) => message::LOCK,
            Self::Unlock(_) => message::UNLOCK,
            Self::Extension { .. } => message::EXTENSION,
            Self::Unknown { kind, .. } => *kind,
        }
    }
}

impl fmt::Debug for Request<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Identities | Self::RemoveAll => f.write_str(self.as_ref()),
            Self::Sign { key, data, flags } => f
                .debug_struct(self.as_ref())
                .field("key_len", &key.len())
                .field("data_len", &data.len())
                .field("flags", flags)
                .finish(),
            Self::AddIdentity {
                fields,
                constrained,
            } => f
                .debug_struct(self.as_ref())
                .field("fields_len", &fields.protected_bytes().len())
                .field("constrained", constrained)
                .finish(),
            Self::RemoveIdentity { key } => f
                .debug_struct(self.as_ref())
                .field("key_len", &key.len())
                .finish(),
            Self::AddSmartcardKey {
                provider,
                pin,
                constraints,
                constrained,
            } => f
                .debug_struct(self.as_ref())
                .field("provider_len", &provider.len())
                .field("pin_len", &pin.protected_bytes().len())
                .field("constraints_len", &constraints.len())
                .field("constrained", constrained)
                .finish(),
            Self::RemoveSmartcardKey { provider, pin } => f
                .debug_struct(self.as_ref())
                .field("provider_len", &provider.len())
                .field("pin_len", &pin.protected_bytes().len())
                .finish(),
            Self::Lock(passphrase) | Self::Unlock(passphrase) => f
                .debug_struct(self.as_ref())
                .field("passphrase_len", &passphrase.protected_bytes().len())
                .finish(),
            Self::Extension { name, payload } => f
                .debug_struct(self.as_ref())
                .field("name_len", &name.len())
                .field("payload_len", &payload.protected_bytes().len())
                .finish(),
            Self::Unknown { kind, payload } => f
                .debug_struct(self.as_ref())
                .field("kind", kind)
                .field("payload_len", &payload.len())
                .finish(),
        }
    }
}

struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn u32(&mut self) -> Result<u32, Error> {
        let bytes = self.0.get(..4).ok_or(Error::Malformed)?;
        self.0 = &self.0[4..];
        Ok(u32::from_be_bytes(bytes.try_into().unwrap()))
    }
    fn string(&mut self) -> Result<&'a [u8], Error> {
        let n = self.u32()? as usize;
        let bytes = self.0.get(..n).ok_or(Error::Malformed)?;
        self.0 = &self.0[n..];
        Ok(bytes)
    }
    fn cstring(&mut self) -> Result<&'a [u8], Error> {
        let bytes = self.string()?;
        if bytes.contains(&0) {
            return Err(Error::Malformed);
        }
        Ok(bytes)
    }
    fn byte(&mut self) -> Result<u8, Error> {
        let (&byte, rest) = self.0.split_first().ok_or(Error::Malformed)?;
        self.0 = rest;
        Ok(byte)
    }
    fn finish(self) -> Result<(), Error> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
}
/// Request kinds `decode_request` parses into a typed variant; everything
/// else decodes as `Request::Unknown`, so the encoder must refuse these there.
const fn is_known_request_kind(kind: u8) -> bool {
    use message::*;
    matches!(
        kind,
        REQUEST_IDENTITIES
            | SIGN_REQUEST
            | ADD_IDENTITY
            | ADD_ID_CONSTRAINED
            | REMOVE_IDENTITY
            | ADD_SMARTCARD_KEY
            | ADD_SMARTCARD_KEY_CONSTRAINED
            | REMOVE_SMARTCARD_KEY
            | REMOVE_ALL_IDENTITIES
            | LOCK
            | UNLOCK
            | EXTENSION
    )
}
/// Decodes a complete frame body. Known messages reject trailing or missing fields.
pub fn decode_request<S: ProtectedView + ?Sized>(source: &S) -> Result<Request<'_>, Error> {
    let body = source.protected_bytes();
    let (&kind, payload) = body.split_first().ok_or(Error::Malformed)?;
    let mut r = Reader(payload);
    let secret = |r: &mut Reader<'_>| {
        let len = r.cstring()?.len();
        let end = body.len() - r.0.len();
        ProtectedSlice::subrange(source, end - len..end).ok_or(Error::Malformed)
    };
    let request = match kind {
        message::REQUEST_IDENTITIES => Request::Identities,
        message::SIGN_REQUEST => Request::Sign {
            key: r.string()?,
            data: r.string()?,
            flags: SignFlags::from_bits(r.u32()?),
        },
        message::ADD_IDENTITY | message::ADD_ID_CONSTRAINED => {
            if payload.is_empty() {
                return Err(Error::Malformed);
            }
            return Ok(Request::AddIdentity {
                fields: ProtectedSlice::subrange(source, 1..body.len()).ok_or(Error::Malformed)?,
                constrained: kind == message::ADD_ID_CONSTRAINED,
            });
        }
        message::REMOVE_IDENTITY => Request::RemoveIdentity { key: r.string()? },
        message::ADD_SMARTCARD_KEY | message::ADD_SMARTCARD_KEY_CONSTRAINED => {
            let provider = r.cstring()?;
            let pin = secret(&mut r)?;
            let constrained = kind == message::ADD_SMARTCARD_KEY_CONSTRAINED;
            let constraints = if constrained {
                r.0
            } else {
                r.finish()?;
                &[][..]
            };
            return Ok(Request::AddSmartcardKey {
                provider,
                pin,
                constraints,
                constrained,
            });
        }
        message::REMOVE_SMARTCARD_KEY => {
            let provider = r.cstring()?;
            let pin = secret(&mut r)?;
            Request::RemoveSmartcardKey { provider, pin }
        }
        message::REMOVE_ALL_IDENTITIES => Request::RemoveAll,
        message::LOCK => Request::Lock(secret(&mut r)?),
        message::UNLOCK => Request::Unlock(secret(&mut r)?),
        message::EXTENSION => {
            let name = r.string()?;
            if name.is_empty() || name.contains(&0) {
                return Err(Error::Malformed);
            }
            let payload = ProtectedSlice::subrange(source, body.len() - r.0.len()..body.len());
            return Ok(Request::Extension {
                name,
                payload: payload.ok_or(Error::Malformed)?,
            });
        }
        _ => {
            debug_assert!(!is_known_request_kind(kind));
            return Ok(Request::Unknown { kind, payload });
        }
    };
    if !r.0.is_empty() {
        return Err(Error::Malformed);
    }
    Ok(request)
}

/// Encode a client request into guarded storage. Private-key fields,
/// passphrases and extension payloads therefore never require a heap copy.
pub fn encode_request_into<B: ProtectedWriter>(
    request: &Request<'_>,
    out: &mut B,
) -> Result<(), Error> {
    encode_frame(out, |s| {
        s.bytes(&[request.kind()])?;
        match request {
            Request::Identities | Request::RemoveAll => Ok(()),
            Request::Sign { key, data, flags } => {
                s.string(key)?;
                s.string(data)?;
                s.u32(flags.bits())
            }
            Request::AddIdentity { fields, .. } => match fields.protected_bytes() {
                [] => Err(Error::Malformed),
                fields => s.bytes(fields),
            },
            Request::RemoveIdentity { key } => s.string(key),
            Request::AddSmartcardKey {
                provider,
                pin,
                constraints,
                constrained,
            } => {
                if !constrained && !constraints.is_empty() {
                    return Err(Error::Malformed);
                }
                s.cstring(provider)?;
                s.cstring(pin.protected_bytes())?;
                s.bytes(constraints)
            }
            Request::RemoveSmartcardKey { provider, pin } => {
                s.cstring(provider)?;
                s.cstring(pin.protected_bytes())
            }
            Request::Lock(pin) | Request::Unlock(pin) => s.cstring(pin.protected_bytes()),
            Request::Extension { name, payload } => {
                if name.is_empty() {
                    return Err(Error::Malformed);
                }
                s.cstring(name)?;
                s.bytes(payload.protected_bytes())
            }
            Request::Unknown { kind, payload } => {
                if is_known_request_kind(*kind) {
                    return Err(Error::Malformed);
                }
                s.bytes(payload)
            }
        }
    })
}

#[derive(Debug, Clone, Copy)]
pub struct ListedIdentity<'a> {
    pub key: &'a [u8],
    pub comment: &'a [u8],
}
#[derive(Debug)]
pub enum Response<'a> {
    Failure,
    Success,
    Identities(&'a [ListedIdentity<'a>]),
    Signature(&'a [u8]),
}

/// Encode an identity list directly from a repeatable iterator, without
/// collecting a second list of wire identities.
pub fn encode_identities_into<'a, B, I>(identities: I, out: &mut B) -> Result<(), Error>
where
    B: ReceiveBuffer,
    I: Clone + ExactSizeIterator<Item = ListedIdentity<'a>>,
{
    encode_frame(out, |s| {
        s.bytes(&[message::IDENTITIES_ANSWER])?;
        s.u32(u32::try_from(identities.len()).map_err(|_| Error::TooLarge)?)?;
        identities.clone().try_for_each(|id| {
            s.string(id.key)?;
            s.string(id.comment)
        })
    })
}

/// Encodes a complete response into caller-selected initialized storage.
pub fn encode_response_into<B: ReceiveBuffer>(
    response: Response<'_>,
    out: &mut B,
) -> Result<(), Error> {
    match response {
        Response::Identities(ids) => encode_identities_into(ids.iter().copied(), out),
        Response::Failure => encode_frame(out, |s| s.bytes(&[message::FAILURE])),
        Response::Success => encode_frame(out, |s| s.bytes(&[message::SUCCESS])),
        Response::Signature(sig) => encode_frame(out, |s| {
            s.bytes(&[message::SIGN_RESPONSE])?;
            s.string(sig)
        }),
    }
}

/// Where an encoder body writes. Every body runs twice through
/// [`encode_frame`]: against [`Count`] to validate and size the frame, then
/// against the frame itself, which therefore never grows mid-encode.
trait Sink {
    fn bytes(&mut self, bytes: &[u8]) -> Result<(), Error>;
    fn u32(&mut self, n: u32) -> Result<(), Error> {
        self.bytes(&n.to_be_bytes())
    }
    fn string(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.u32(u32::try_from(bytes.len()).map_err(|_| Error::TooLarge)?)?;
        self.bytes(bytes)
    }
    /// A string the decoder reads with `Reader::cstring`.
    fn cstring(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if bytes.contains(&0) {
            return Err(Error::Malformed);
        }
        self.string(bytes)
    }
}
/// Adds up lengths. It never reads, keeps or copies the bytes it is given.
struct Count(usize);
impl Sink for Count {
    fn bytes(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.0 = self.0.checked_add(bytes.len()).ok_or(Error::TooLarge)?;
        Ok(())
    }
}
impl<B: ReceiveBuffer> Sink for B {
    fn bytes(&mut self, bytes: &[u8]) -> Result<(), Error> {
        Ok(self.append(bytes)?)
    }
}
/// Validate and size `body`, reserve the whole frame, then write it. Invalid
/// or oversized input fails before `out` is touched.
fn encode_frame<B: ReceiveBuffer>(
    out: &mut B,
    body: impl Fn(&mut dyn Sink) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut len = Count(0);
    body(&mut len)?;
    if len.0 > MAX_FRAME_LEN {
        return Err(Error::TooLarge);
    }
    out.clear();
    out.ensure_spare(4 + len.0)?;
    out.append(&(len.0 as u32).to_be_bytes())?;
    body(out)
}
#[cfg(test)]
mod tests {
    use super::*;
    use buffers::{Arena, HeapBuffer, SecretBuffer};
    fn encode_response(response: Response<'_>) -> Result<Vec<u8>, Error> {
        let mut out = HeapBuffer::with_capacity(0);
        encode_response_into(response, &mut out)?;
        Ok(out.into_vec())
    }
    #[test]
    fn request_debug_does_not_expose_payloads() {
        let marker = b"sensitive-marker";
        let guarded = SecretBuffer::copy_from(&Arena::new().unwrap(), marker).unwrap();
        let cases = [
            Request::Sign {
                key: marker,
                data: marker,
                flags: SignFlags::RSA_SHA2_256,
            },
            Request::Lock(ProtectedSlice::full(&guarded)),
            Request::Unlock(ProtectedSlice::full(&guarded)),
            Request::Extension {
                name: marker,
                payload: ProtectedSlice::full(&guarded),
            },
            Request::Unknown {
                kind: 17,
                payload: marker,
            },
        ];
        for request in cases {
            let debug = format!("{request:?}");
            assert!(!debug.contains("sensitive-marker"), "{debug}");
            assert!(!debug.contains("[115, 101, 110"), "{debug}");
        }
    }
    #[test]
    fn response_writes_to_selected_buffer() {
        let expected = encode_response(Response::Signature(b"sig")).unwrap();
        let mut heap = HeapBuffer::with_capacity(0);
        encode_response_into(Response::Signature(b"sig"), &mut heap).unwrap();
        assert_eq!(heap.bytes(), expected);
        let arena = Arena::new().unwrap();
        let mut secure = SecretBuffer::new(&arena, 64).unwrap();
        encode_response_into(Response::Signature(b"sig"), &mut secure).unwrap();
        assert_eq!(secure.protected_bytes(), expected);
        let mut too_small = SecretBuffer::new(&arena, 8).unwrap();
        assert_eq!(
            encode_response_into(Response::Signature(b"sig"), &mut too_small),
            Err(Error::TooLarge)
        );
        assert!(too_small.protected_bytes().is_empty());
    }
}
