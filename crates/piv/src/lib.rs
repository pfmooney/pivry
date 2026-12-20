// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! PIV application selection and PIN verification over a scoped APDU transport.
//!
//! A [`Session`] owns its transport, or a `&mut` to one, so it cannot
//! outlive the underlying PC/SC transaction. Card discovery, PIN caching and SSH encoding belong to
//! callers. Signing accepts precomputed digests; it does not hash or encode SSH data.

use buffers::ReceiveBuffer;
use buffers::{Arena, SecretBuffer};
#[cfg(test)]
use buffers::{ByteView, HeapBuffer, ProtectedSlice};
use std::fmt;

mod admin;
mod apdu;
mod crypto;
mod fascn;
#[cfg(test)]
mod fuzz_tests;
mod objects;
mod pin;
mod pinfo;
mod protocol;
mod secret;
#[cfg(feature = "test-support")]
pub mod test_support;
mod tracing_apdu;
use apdu::{authenticate, exchange, exchange_command, exchange_with_capacity, send_payload};
use protocol::{SELECT_APDU, tag};
pub mod yubikey;
pub use admin::Admin;
pub use crypto::{
    CardHashAlgorithm, EcdhAlgorithm, GeneratedPublicKey, ImportedPrivateKey, KeyAlgorithm,
    ManagementAlgorithm, RsaDigest, RsaSize, SignAlgorithm, UnsupportedManagementAlgorithm,
};
pub use fascn::Fascn;
#[cfg(test)]
use objects::PublicObject;
pub use objects::{
    AuthenticationMethod, CardCapability, CertificateCompression, Chuid, Discovery, Guid, Identity,
    KeyHistory, ObjectFormatError, ParseSlotError, PublicKey, Slot,
};
#[derive(Clone, Copy)]
enum ObjectReadSizing {
    Caller,
    Heap,
    ChainedHeap,
}

const SHORT_APDU_REPLY_CAPACITY: usize = 256 + 2;
/// Initial allowance for a certificate or CHUID returned in one transport call;
/// a 61xx continuation reserves the length declared by tag 53.
const INITIAL_OBJECT_HEAP_CAPACITY: usize = 2048;

pub use pin::{OccReference, PinCodeRef, PinStatus};
pub use pinfo::{PrintedInformation, PrintedValue};
pub use secret::{ManagementKey, PinCode, Puk, SecretError};
pub use yubikey::{YubiKey, YubiKeyAdmin, YubiKeyMetadata, YubiKeyVersion};

/// Exchanges a complete command APDU for its response, including status bytes.
/// Callers must assemble commands containing PINs, private keys, or management
/// keys directly in guarded storage before passing the borrowed command here.
pub trait Transport {
    type Error;
    /// Writes the APDU reply into initialized caller storage and returns its
    /// length, including the two status bytes. A short destination is an error
    /// from the transport; implementations must never report more than its size.
    fn transmit(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, Self::Error>;
    fn supports_extended_apdu(&self) -> bool {
        false
    }
    /// Ends the enclosing transaction with a card reset, so authentication
    /// state cannot leak to other clients. One-way; called by `piv` whenever a
    /// command may have left the card authenticated.
    fn require_reset(&mut self);
}

impl<T: Transport + ?Sized> Transport for &mut T {
    type Error = T::Error;
    fn transmit(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, Self::Error> {
        (**self).transmit(command, response)
    }
    fn supports_extended_apdu(&self) -> bool {
        (**self).supports_extended_apdu()
    }
    fn require_reset(&mut self) {
        (**self).require_reset()
    }
}

#[cfg(feature = "pcsc")]
impl Transport for pcsc::Transaction<'_> {
    type Error = pcsc::Error;
    fn transmit(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, Self::Error> {
        Ok(pcsc::Transaction::transmit(self, command, response)?.len())
    }
    fn supports_extended_apdu(&self) -> bool {
        pcsc::Transaction::supports_extended_apdu(self)
    }
    fn require_reset(&mut self) {
        pcsc::Transaction::require_reset(self)
    }
}

/// An ISO 7816 status word, preserved even when it is not recognized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "inspect the card status before continuing"]
pub struct Status(u16);
impl Status {
    /// 9000: normal processing.
    pub const SUCCESS: Self = Self(0x9000);
    /// 6282: end of file reached before Le bytes (SELECT warning).
    pub const END_OF_FILE: Self = Self(0x6282);
    /// 6982: security status not satisfied (PIN or management key required).
    pub const SECURITY_STATUS_NOT_SATISFIED: Self = Self(0x6982);
    /// 6983: authentication method blocked (PIN/PUK retries exhausted).
    pub const AUTH_BLOCKED: Self = Self(0x6983);
    /// 6985: conditions of use not satisfied.
    pub const CONDITIONS_NOT_SATISFIED: Self = Self(0x6985);
    /// 6700: wrong length (Lc or Le).
    pub const WRONG_LENGTH: Self = Self(0x6700);
    /// 6A80: incorrect parameters in the command data field.
    pub const INCORRECT_DATA: Self = Self(0x6a80);
    /// 6A81: function not supported.
    pub const FUNCTION_NOT_SUPPORTED: Self = Self(0x6a81);
    /// 6A82: data object or application not found.
    pub const NOT_FOUND: Self = Self(0x6a82);
    /// 6A86: incorrect parameters P1-P2.
    pub const INCORRECT_P1_P2: Self = Self(0x6a86);
    /// 6A88: referenced data or key not found.
    pub const REFERENCED_DATA_NOT_FOUND: Self = Self(0x6a88);
    /// 6D00: instruction not supported.
    pub const INS_NOT_SUPPORTED: Self = Self(0x6d00);
    /// 6E00: class not supported.
    pub const CLA_NOT_SUPPORTED: Self = Self(0x6e00);
    /// 6F00: no precise diagnosis.
    pub const NO_DIAGNOSIS: Self = Self(0x6f00);

    /// A 63Cx status word reporting the remaining PIN or PUK attempts.
    pub const fn from_retries(retries: u8) -> Option<Self> {
        if retries <= 15 {
            Some(Self(0x63c0 | retries as u16))
        } else {
            None
        }
    }

    /// Remaining PIN attempts when the card returned 63Cx.
    pub fn retries(self) -> Option<u8> {
        ((self.0 & 0xfff0) == 0x63c0).then_some((self.0 & 0xf) as u8)
    }

    /// Successful data response, including ISO warning classes accepted by pivy.
    pub fn has_data(self) -> bool {
        self == Self::SUCCESS || matches!(self.0 >> 8, 0x62 | 0x63)
    }

    /// The requested object or key is absent (6A82 or 6A88).
    pub fn is_absent(self) -> bool {
        matches!(self, Self::NOT_FOUND | Self::REFERENCED_DATA_NOT_FOUND)
    }

    /// SELECT found no such application (6A82), or the card cannot select
    /// applications at all (6A81, 6D00, 6E00). Other statuses are failures.
    pub fn is_no_application(self) -> bool {
        matches!(
            self,
            Self::NOT_FOUND
                | Self::FUNCTION_NOT_SUPPORTED
                | Self::INS_NOT_SUPPORTED
                | Self::CLA_NOT_SUPPORTED
        )
    }

    /// The card rejected an object read as malformed or unsupported (6A80 or
    /// 6A81), as some cards do for objects they don't implement. pivy treats
    /// these like an absent object on reads; [`Self::is_absent`] keeps the
    /// narrower NotFound meaning.
    pub fn is_unknown_object(self) -> bool {
        matches!(self, Self::INCORRECT_DATA | Self::FUNCTION_NOT_SUPPORTED)
    }

    /// The card refused an authentication command without establishing any
    /// security state: failed verification (63Cx), blocked or unsatisfied
    /// security status, or an ISO checking error for a malformed or
    /// unsupported command. Anything else may have left the card authenticated.
    fn rejects_authentication(self) -> bool {
        self.retries().is_some()
            || matches!(
                self,
                Self::AUTH_BLOCKED
                    | Self::SECURITY_STATUS_NOT_SATISFIED
                    | Self::WRONG_LENGTH
                    | Self::INCORRECT_DATA
                    | Self::FUNCTION_NOT_SUPPORTED
                    | Self::INCORRECT_P1_P2
                    | Self::REFERENCED_DATA_NOT_FOUND
                    | Self::INS_NOT_SUPPORTED
                    | Self::CLA_NOT_SUPPORTED
            )
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04x}", self.0)
    }
}

/// The value is not an ISO 7816 status word (SW1 outside 61–6F, 90–9F).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidStatus(pub u16);

impl fmt::Display for InvalidStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid ISO 7816 status {:04x}", self.0)
    }
}

impl std::error::Error for InvalidStatus {}

impl TryFrom<u16> for Status {
    type Error = InvalidStatus;
    fn try_from(sw: u16) -> Result<Self, Self::Error> {
        match sw >> 8 {
            0x61..=0x6f | 0x90..=0x9f => Ok(Self(sw)),
            _ => Err(InvalidStatus(sw)),
        }
    }
}

impl From<Status> for u16 {
    fn from(status: Status) -> Self {
        status.0
    }
}

/// PIV failure with the transport's concrete error type preserved in `Transport`.
/// Keeping this generic avoids imposing thread-safety or `'static` bounds on
/// transport implementations.
#[derive(Debug)]
pub enum Error<E> {
    Transport(E),
    /// A response did not contain both status bytes or exceeded the response limit.
    MalformedResponse,
    BufferTooSmall,
    SecureMemory(std::io::Error),
    Compression(std::io::Error),
    Status(Status),
    /// The card data is malformed or incomplete.
    InvalidData(&'static str),
    ObjectFormat(ObjectFormatError),
    /// This card feature or input is not supported. The text identifies the
    /// specific limit; callers currently use the same variant for input limits
    /// and card capabilities.
    Unsupported(&'static str),
    /// A certificate object names a compression type other than none or gzip.
    UnsupportedCompression,
}
impl<E: fmt::Display> fmt::Display for Error<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(e) => write!(f, "transport: {e}"),
            Self::MalformedResponse => f.write_str("malformed or oversized APDU response"),
            Self::BufferTooSmall => f.write_str("APDU response exceeds destination buffer"),
            Self::SecureMemory(e) => write!(f, "secure memory: {e}"),
            Self::Compression(e) => write!(f, "certificate compression: {e}"),
            Self::Status(s) => write!(f, "card status {s}"),
            Self::InvalidData(context) => write!(f, "invalid PIV data: {context}"),
            Self::ObjectFormat(e) => write!(f, "PIV object: {e}"),
            Self::Unsupported(feature) => write!(f, "unsupported: {feature}"),
            Self::UnsupportedCompression => {
                f.write_str("unsupported: certificate compression type")
            }
        }
    }
}
impl<E: std::error::Error + 'static> std::error::Error for Error<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(e) => Some(e),
            Self::SecureMemory(e) | Self::Compression(e) => Some(e),
            Self::ObjectFormat(e) => Some(e),
            _ => None,
        }
    }
}
impl<E> From<ObjectFormatError> for Error<E> {
    fn from(error: ObjectFormatError) -> Self {
        Self::ObjectFormat(error)
    }
}

/// A selected PIV application, owning its transport (or `&mut` to one).
pub struct Session<T: Transport> {
    transport: T,
    arena: Arena,
    select_response: Vec<u8>,
    extended_cmd_max: Option<usize>,
}

/// Capabilities advertised by the PIV SELECT response.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SelectProperties {
    pub label: Option<String>,
    pub uri: Option<String>,
    pub algorithms: Vec<u32>,
    pub extended_apdu: Option<ExtendedApduLimits>,
}

/// Maximum APDU lengths advertised by the selected application.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtendedApduLimits {
    pub command: u32,
    pub response: u32,
}
impl<T: Transport> Session<T> {
    /// Selects the PIV application using its standard AID. Commands and
    /// secret results are allocated from `arena`.
    pub fn select(mut transport: T, arena: &Arena) -> Result<Self, Error<T::Error>> {
        let _span = tracing::debug_span!("piv_select").entered();
        let (data, status) = exchange(&mut transport, arena, SELECT_APDU)?;
        if !matches!(status, Status::SUCCESS | Status::END_OF_FILE) {
            return Err(Error::Status(status));
        }
        let transport_extended = transport.supports_extended_apdu();
        let mut session = Self {
            transport,
            arena: arena.clone(),
            select_response: data.into_vec(),
            extended_cmd_max: None,
        };
        // A malformed template costs only extended APDUs here; callers that
        // need the properties get the error from `select_properties`.
        if transport_extended
            && let Ok(Some(properties)) = session.select_properties()
            && let Some(limits) = properties.extended_apdu
            && limits.command > 256
            && limits.response > 256
        {
            session.extended_cmd_max = Some((limits.command as usize).min(65_535));
        }
        Ok(session)
    }
    /// The arena this session allocates from.
    pub fn arena(&self) -> &Arena {
        &self.arena
    }
    /// Raw application property template returned by SELECT, if any.
    pub fn select_response(&self) -> &[u8] {
        &self.select_response
    }
    /// Whether the current transport can carry extended APDUs. The card may
    /// impose additional limits.
    pub fn supports_extended_apdu(&self) -> bool {
        self.transport.supports_extended_apdu()
    }
    /// Parse the application property template and optional extended APDU limits.
    pub fn select_properties(&self) -> Result<Option<SelectProperties>, Error<T::Error>> {
        if self.select_response.is_empty() {
            return Ok(None);
        }
        let (tag, apt, mut rest) =
            tlv(&self.select_response).ok_or(Error::InvalidData("application properties"))?;
        if tag != 0x61 {
            return Err(Error::InvalidData("application properties"));
        }
        let apt = if apt.first() == Some(&0x61) {
            let (tag, nested, extra) =
                tlv(apt).ok_or(Error::InvalidData("application properties"))?;
            if tag != 0x61 || !extra.is_empty() {
                return Err(Error::InvalidData("application properties"));
            }
            nested
        } else {
            apt
        };
        let mut properties = SelectProperties::default();
        let mut fields = apt;
        while !fields.is_empty() {
            let (tag, value, next) =
                tlv(fields).ok_or(Error::InvalidData("application properties"))?;
            match tag {
                0x50 if properties.label.is_none() => {
                    properties.label = Some(
                        String::from_utf8(value.to_vec())
                            .map_err(|_| Error::InvalidData("application properties"))?,
                    );
                }
                0x5f50 if properties.uri.is_none() => {
                    properties.uri = Some(
                        String::from_utf8(value.to_vec())
                            .map_err(|_| Error::InvalidData("application properties"))?,
                    );
                }
                0xac => {
                    let mut list = value;
                    while !list.is_empty() {
                        let (tag, value, next) =
                            tlv(list).ok_or(Error::InvalidData("application properties"))?;
                        match tag {
                            0x80 if !value.is_empty() && value.len() <= 4 => {
                                properties.algorithms.push(decode_uint(value))
                            }
                            _ => (),
                        }
                        list = next;
                    }
                }
                // BER-TLV readers skip tags they do not know.
                _ => (),
            }
            fields = next;
        }
        while !rest.is_empty() {
            let (tag, value, next) =
                tlv(rest).ok_or(Error::InvalidData("application properties"))?;
            rest = next;
            if tag != tag::EXTENDED_APDU {
                continue;
            }
            if properties.extended_apdu.is_some() {
                return Err(Error::InvalidData("application properties"));
            }
            let (first_tag, cmd, remain) =
                tlv(value).ok_or(Error::InvalidData("application properties"))?;
            let (second_tag, resp, extra) =
                tlv(remain).ok_or(Error::InvalidData("application properties"))?;
            if first_tag != 2
                || second_tag != 2
                || !extra.is_empty()
                || cmd.is_empty()
                || cmd.len() > 4
                || resp.is_empty()
                || resp.len() > 4
            {
                return Err(Error::InvalidData("application properties"));
            }
            properties.extended_apdu = Some(ExtendedApduLimits {
                command: decode_uint(cmd),
                response: decode_uint(resp),
            });
        }
        Ok(Some(properties))
    }
}

fn object_id(tag: u32) -> Option<Vec<u8>> {
    if tag == 0 || tag > 0xff_ffff {
        return None;
    }
    let bytes = tag.to_be_bytes();
    let first = bytes.iter().position(|b| *b != 0)?;
    Some(bytes[first..].to_vec())
}

/// Appends a BER-TLV length; the caller must bound `len` to at most 0xFFFF.
fn put_tlv_len(out: &mut Vec<u8>, len: usize) {
    assert!(len <= 0xFFFF, "TLV length {len} exceeds 0xFFFF");
    if len < 128 {
        out.push(len as u8);
    } else if len < 256 {
        out.extend([0x81, len as u8]);
    } else {
        out.push(0x82);
        out.extend((len as u16).to_be_bytes());
    }
}

/// Size of the length header that `put_tlv_len`/`secure_tlv_len` would write.
fn tlv_len_size(len: usize) -> usize {
    if len < 128 {
        1
    } else if len < 256 {
        2
    } else {
        3
    }
}

fn secure_append<E>(out: &mut SecretBuffer, bytes: &[u8]) -> Result<(), Error<E>> {
    out.append(bytes).map_err(|_| Error::BufferTooSmall)
}

fn secure_tlv_len<E>(out: &mut SecretBuffer, len: usize) -> Result<(), Error<E>> {
    if len > 0xFFFF {
        return Err(Error::Unsupported("TLV length"));
    }
    if len < 128 {
        secure_append(out, &[len as u8])
    } else if len < 256 {
        secure_append(out, &[0x81, len as u8])
    } else {
        secure_append(out, &[0x82, (len >> 8) as u8, len as u8])
    }
}

fn decode_uint(bytes: &[u8]) -> u32 {
    bytes
        .iter()
        .fold(0u32, |value, byte| (value << 8) | u32::from(*byte))
}

// Definite-length BER-TLV reader for one- to three-byte PIV tags.
fn tlv(input: &[u8]) -> Option<(u32, &[u8], &[u8])> {
    let (&first_tag, mut tail) = input.split_first()?;
    let mut tag = u32::from(first_tag);
    if first_tag & 0x1f == 0x1f {
        let mut complete = false;
        for _ in 0..2 {
            let (&next, rest) = tail.split_first()?;
            if next == 0x80 {
                return None;
            }
            tag = (tag << 8) | u32::from(next);
            tail = rest;
            if next & 0x80 == 0 {
                complete = true;
                break;
            }
        }
        if !complete {
            return None;
        }
    }
    let (&first, mut tail) = tail.split_first()?;
    let len = if first < 0x80 {
        first as usize
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 2 || tail.len() < count || tail[0] == 0 {
            return None;
        }
        let mut len = 0usize;
        for b in &tail[..count] {
            len = len.checked_mul(256)?.checked_add(*b as usize)?;
        }
        tail = &tail[count..];
        len
    };
    if len > tail.len() {
        return None;
    }
    Some((tag, &tail[..len], &tail[len..]))
}

/// The value of the single `inner` TLV in a GENERAL AUTHENTICATE reply's
/// 7C template, if the reply is exactly that.
fn authenticate_reply(reply: &[u8], inner: u8) -> Option<&[u8]> {
    let (tag, body, rest) = tlv(reply)?;
    if tag != u32::from(tag::authenticate::TEMPLATE) || !rest.is_empty() {
        return None;
    }
    let (tag, value, rest) = tlv(body)?;
    (tag == u32::from(inner) && rest.is_empty()).then_some(value)
}

#[cfg(test)]
mod tests;
