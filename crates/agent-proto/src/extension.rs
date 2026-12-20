// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Pivy SSH-agent extension field codecs. Connection compatibility state lives in `pivry`.

use super::{
    Count, Error, ProtectedSlice, ProtectedView, ProtectedWriter, Reader, ReceiveBuffer, Sink,
    encode_frame, frame_body, message,
};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtensionMode {
    Draft00,
    Draft13,
    /// Legacy `query` enables both draft families on a connection.
    Legacy,
    Rfc9987,
}

impl ExtensionMode {
    /// Extensions implemented by the current agent, in query reply order.
    /// Rebox is decoded but omitted until the agent can handle it.
    pub const fn advertised(self) -> &'static [&'static str] {
        match self {
            Self::Draft00 => &[
                "session-bind@openssh.com",
                "ecdh@joyent.com",
                "ykpiv-attest@joyent.com",
            ],
            Self::Draft13 => &[
                "session-bind@openssh.com",
                "x509-certs@joyent.com",
                "sign-prehash@arekinath.github.io",
            ],
            Self::Legacy => &[
                "session-bind@openssh.com",
                "ecdh@joyent.com",
                "ykpiv-attest@joyent.com",
                "x509-certs@joyent.com",
                "sign-prehash@arekinath.github.io",
            ],
            Self::Rfc9987 => &[
                "session-bind@openssh.com",
                "ecdh@arekinath.github.io",
                "ykpiv-attest@arekinath.github.io",
                "x509-certs@arekinath.github.io",
                "sign-prehash-v2@arekinath.github.io",
            ],
        }
    }
}

#[derive(strum::AsRefStr, PartialEq, Eq)]
pub enum ExtensionRequest<'a> {
    Query,
    SessionBind {
        host_key: &'a [u8],
        session_id: &'a [u8],
        signature: &'a [u8],
        forwarding: u8,
    },
    Ecdh {
        card_key: &'a [u8],
        partner_key: &'a [u8],
        flags: u32,
    },
    Rebox {
        box_data: &'a [u8],
        guid: &'a [u8],
        slot: u8,
        partner_key: &'a [u8],
        flags: u32,
    },
    X509Certificate {
        card_key: &'a [u8],
        flags: u32,
    },
    Attestation {
        card_key: &'a [u8],
        flags: u32,
    },
    PrehashSign {
        card_key: &'a [u8],
        digest: &'a [u8],
        flags: u32,
    },
}

impl fmt::Debug for ExtensionRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Query => f.write_str(self.as_ref()),
            Self::SessionBind {
                host_key,
                session_id,
                signature,
                forwarding,
            } => f
                .debug_struct(self.as_ref())
                .field("host_key_len", &host_key.len())
                .field("session_id_len", &session_id.len())
                .field("signature_len", &signature.len())
                .field("forwarding", forwarding)
                .finish(),
            Self::Ecdh {
                card_key,
                partner_key,
                flags,
            } => f
                .debug_struct(self.as_ref())
                .field("card_key_len", &card_key.len())
                .field("partner_key_len", &partner_key.len())
                .field("flags", flags)
                .finish(),
            Self::Rebox {
                box_data,
                guid,
                slot,
                partner_key,
                flags,
            } => f
                .debug_struct(self.as_ref())
                .field("box_data_len", &box_data.len())
                .field("guid_len", &guid.len())
                .field("slot", slot)
                .field("partner_key_len", &partner_key.len())
                .field("flags", flags)
                .finish(),
            Self::X509Certificate { card_key, flags } | Self::Attestation { card_key, flags } => f
                .debug_struct(self.as_ref())
                .field("card_key_len", &card_key.len())
                .field("flags", flags)
                .finish(),
            Self::PrehashSign {
                card_key,
                digest,
                flags,
            } => f
                .debug_struct(self.as_ref())
                .field("card_key_len", &card_key.len())
                .field("digest_len", &digest.len())
                .field("flags", flags)
                .finish(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Operation {
    Query,
    SessionBind,
    Ecdh,
    Rebox,
    X509,
    Attestation,
    PrehashSign,
}

fn operation(name: &[u8], mode: ExtensionMode) -> Option<Operation> {
    match (name, mode) {
        (b"query", _) => Some(Operation::Query),
        (b"session-bind@openssh.com", _) => Some(Operation::SessionBind),
        (b"ecdh@joyent.com", ExtensionMode::Draft00 | ExtensionMode::Legacy)
        | (b"ecdh@arekinath.github.io", ExtensionMode::Rfc9987) => Some(Operation::Ecdh),
        (b"ecdh-rebox@joyent.com", ExtensionMode::Draft00 | ExtensionMode::Legacy)
        | (b"ecdh-rebox@arekinath.github.io", ExtensionMode::Rfc9987) => Some(Operation::Rebox),
        (b"x509-certs@joyent.com", ExtensionMode::Draft13 | ExtensionMode::Legacy)
        | (b"x509-certs@arekinath.github.io", ExtensionMode::Rfc9987) => Some(Operation::X509),
        (b"ykpiv-attest@joyent.com", ExtensionMode::Draft00 | ExtensionMode::Legacy)
        | (b"ykpiv-attest@arekinath.github.io", ExtensionMode::Rfc9987) => {
            Some(Operation::Attestation)
        }
        (b"sign-prehash@arekinath.github.io", ExtensionMode::Draft13 | ExtensionMode::Legacy)
        | (b"sign-prehash-v2@arekinath.github.io", ExtensionMode::Rfc9987) => {
            Some(Operation::PrehashSign)
        }
        _ => None,
    }
}

/// Pivy wire details shared by its draft families. RFC 9987 uses the
/// unwrapped fields and an empty query payload.
mod pivy_compat {
    use super::{ExtensionMode, Operation};

    pub(super) fn valid_query(mode: ExtensionMode, payload: &[u8]) -> bool {
        match mode {
            ExtensionMode::Rfc9987 => payload.is_empty(),
            ExtensionMode::Draft00 | ExtensionMode::Draft13 | ExtensionMode::Legacy => {
                payload == [0, 0, 0, 0]
            }
        }
    }

    pub(super) fn wrapped_fields(mode: ExtensionMode, op: Operation) -> bool {
        matches!(mode, ExtensionMode::Draft00 | ExtensionMode::Legacy)
            && matches!(
                op,
                Operation::Ecdh | Operation::Rebox | Operation::Attestation
            )
    }

    pub(super) const SESSION_BIND_REPLY: [u8; 5] = [super::super::message::SUCCESS, 0, 0, 0, 2];
}

/// Infer compatibility from a name that exists in only one wire format.
/// `query` and `session-bind@openssh.com` need connection state or query fields.
pub fn infer_extension_mode(name: &[u8]) -> Option<ExtensionMode> {
    match name {
        b"ecdh@joyent.com" | b"ecdh-rebox@joyent.com" | b"ykpiv-attest@joyent.com" => {
            Some(ExtensionMode::Draft00)
        }
        b"x509-certs@joyent.com" | b"sign-prehash@arekinath.github.io" => {
            Some(ExtensionMode::Draft13)
        }
        b"ecdh@arekinath.github.io"
        | b"ecdh-rebox@arekinath.github.io"
        | b"x509-certs@arekinath.github.io"
        | b"ykpiv-attest@arekinath.github.io"
        | b"sign-prehash-v2@arekinath.github.io" => Some(ExtensionMode::Rfc9987),
        _ => None,
    }
}

/// Decode fields after the extension name. The caller selects and retains mode
/// per connection. An unknown name or incompatible mode returns `UnknownExtension`.
pub fn decode_extension<'a>(
    name: &[u8],
    payload: &'a [u8],
    mode: ExtensionMode,
) -> Result<ExtensionRequest<'a>, Error> {
    let op = operation(name, mode).ok_or(Error::UnknownExtension)?;
    if op == Operation::Query {
        return pivy_compat::valid_query(mode, payload)
            .then_some(ExtensionRequest::Query)
            .ok_or(Error::Malformed);
    }

    let mut wrapped = Reader(payload);
    let fields = if pivy_compat::wrapped_fields(mode, op) {
        let fields = wrapped.string()?;
        wrapped.finish()?;
        fields
    } else {
        payload
    };
    let mut r = Reader(fields);
    let request = match op {
        Operation::Query => unreachable!(),
        Operation::SessionBind => ExtensionRequest::SessionBind {
            host_key: r.string()?,
            session_id: r.string()?,
            signature: r.string()?,
            forwarding: r.byte()?,
        },
        Operation::Ecdh => ExtensionRequest::Ecdh {
            card_key: r.string()?,
            partner_key: r.string()?,
            flags: r.u32()?,
        },
        Operation::Rebox => ExtensionRequest::Rebox {
            box_data: r.string()?,
            guid: r.string()?,
            slot: r.byte()?,
            partner_key: r.string()?,
            flags: r.u32()?,
        },
        Operation::X509 => ExtensionRequest::X509Certificate {
            card_key: r.string()?,
            flags: r.u32()?,
        },
        Operation::Attestation => ExtensionRequest::Attestation {
            card_key: r.string()?,
            flags: r.u32()?,
        },
        Operation::PrehashSign => ExtensionRequest::PrehashSign {
            card_key: r.string()?,
            digest: r.string()?,
            flags: r.u32()?,
        },
    };
    r.finish()?;
    Ok(request)
}

/// A decoded extension and the reply format tied to its request name and mode.
#[derive(Debug)]
pub struct DecodedExtension<'a, 'n> {
    pub request: ExtensionRequest<'a>,
    pub reply: ExtensionReplyContext<'n>,
}

#[derive(Debug, Clone, Copy)]
pub struct ExtensionReplyContext<'a> {
    name: &'a [u8],
    mode: ExtensionMode,
    operation: Operation,
}

pub enum SecretExtensionReply<'a> {
    Failure,
    Data(ProtectedSlice<'a>),
}

/// Build reply context for a client request before it is sent.
pub fn extension_reply_context<'a>(
    name: &'a [u8],
    mode: ExtensionMode,
    request: &ExtensionRequest<'_>,
) -> Result<ExtensionReplyContext<'a>, Error> {
    let operation = operation(name, mode).ok_or(Error::UnknownExtension)?;
    if operation != request_operation(request) {
        return Err(Error::ReplyMismatch);
    }
    Ok(ExtensionReplyContext {
        name,
        mode,
        operation,
    })
}

impl ExtensionReplyContext<'_> {
    /// Decode an ECDH or rebox reply directly from a guarded frame.
    pub fn decode_secret_frame<'a, S: ProtectedView + ?Sized>(
        self,
        frame: &'a S,
    ) -> Result<SecretExtensionReply<'a>, Error> {
        if !matches!(self.operation, Operation::Ecdh | Operation::Rebox) {
            return Err(Error::ReplyMismatch);
        }
        let (body, used) = frame_body(frame)?.ok_or(Error::Malformed)?;
        if used != frame.protected_bytes().len() {
            return Err(Error::Malformed);
        }
        let bytes = body.protected_bytes();
        if bytes == [message::EXTENSION_FAILURE] {
            return Ok(SecretExtensionReply::Failure);
        }
        let mut r = Reader(bytes);
        let expected = if self.mode == ExtensionMode::Rfc9987 {
            message::EXTENSION_RESPONSE
        } else {
            message::SUCCESS
        };
        if r.byte()? != expected {
            return Err(Error::Malformed);
        }
        if self.mode == ExtensionMode::Rfc9987 && r.string()? != self.name {
            return Err(Error::Malformed);
        }
        let data = r.string()?;
        let end = bytes.len() - r.0.len();
        r.finish()?;
        let protected = ProtectedSlice::subrange(frame, 4 + end - data.len()..4 + end)
            .ok_or(Error::Malformed)?;
        Ok(SecretExtensionReply::Data(protected))
    }

    pub fn encode_into<B: ReceiveBuffer>(
        self,
        response: ExtensionResponse<'_>,
        out: &mut B,
    ) -> Result<(), Error> {
        if matches!(
            response,
            ExtensionResponse::Ecdh(_) | ExtensionResponse::Rebox(_)
        ) {
            return Err(Error::SensitiveOutput);
        }
        self.validate(&response)?;
        encode_extension_response_to(self.name, self.mode, response, out)
    }

    pub fn encode_secret_into<B: ProtectedWriter>(
        self,
        response: ExtensionResponse<'_>,
        out: &mut B,
    ) -> Result<(), Error> {
        if !matches!(
            response,
            ExtensionResponse::Ecdh(_) | ExtensionResponse::Rebox(_)
        ) {
            return Err(Error::ReplyMismatch);
        }
        self.validate(&response)?;
        encode_extension_response_to(self.name, self.mode, response, out)
    }

    fn validate(self, response: &ExtensionResponse<'_>) -> Result<(), Error> {
        if matches!(response, ExtensionResponse::Failure) {
            return Ok(());
        }
        if response_operation(response) != self.operation {
            return Err(Error::ReplyMismatch);
        }
        Ok(())
    }
}

/// Decode a request and retain the exact context needed to encode its reply.
pub fn decode_extension_with_context<'a, 'n>(
    name: &'n [u8],
    payload: &'a [u8],
    mode: ExtensionMode,
) -> Result<DecodedExtension<'a, 'n>, Error> {
    let request = decode_extension(name, payload, mode)?;
    let reply = extension_reply_context(name, mode, &request)?;
    Ok(DecodedExtension { request, reply })
}

/// Encode a complete extension request frame into guarded client storage.
/// Rebox and other potentially sensitive fields stay in the chosen buffer.
pub fn encode_extension_request_into<B: ProtectedWriter>(
    name: &[u8],
    mode: ExtensionMode,
    request: &ExtensionRequest<'_>,
    out: &mut B,
) -> Result<(), Error> {
    let op = operation(name, mode).ok_or(Error::UnknownExtension)?;
    if op != request_operation(request) {
        return Err(Error::ReplyMismatch);
    }
    let wrapped = pivy_compat::wrapped_fields(mode, op);
    encode_frame(out, |s| {
        s.bytes(&[message::EXTENSION])?;
        s.string(name)?;
        if wrapped {
            let mut inner = Count(0);
            extension_fields(request, mode, &mut inner)?;
            s.u32(u32::try_from(inner.0).map_err(|_| Error::TooLarge)?)?;
        }
        extension_fields(request, mode, s)
    })
}

fn extension_fields(
    request: &ExtensionRequest<'_>,
    mode: ExtensionMode,
    s: &mut dyn Sink,
) -> Result<(), Error> {
    match request {
        ExtensionRequest::Query if mode == ExtensionMode::Rfc9987 => Ok(()),
        ExtensionRequest::Query => s.u32(0),
        ExtensionRequest::SessionBind {
            host_key,
            session_id,
            signature,
            forwarding,
        } => {
            s.string(host_key)?;
            s.string(session_id)?;
            s.string(signature)?;
            s.bytes(&[*forwarding])
        }
        ExtensionRequest::Ecdh {
            card_key,
            partner_key,
            flags,
        } => {
            s.string(card_key)?;
            s.string(partner_key)?;
            s.u32(*flags)
        }
        ExtensionRequest::Rebox {
            box_data,
            guid,
            slot,
            partner_key,
            flags,
        } => {
            s.string(box_data)?;
            s.string(guid)?;
            s.bytes(&[*slot])?;
            s.string(partner_key)?;
            s.u32(*flags)
        }
        ExtensionRequest::X509Certificate { card_key, flags }
        | ExtensionRequest::Attestation { card_key, flags } => {
            s.string(card_key)?;
            s.u32(*flags)
        }
        ExtensionRequest::PrehashSign {
            card_key,
            digest,
            flags,
        } => {
            s.string(card_key)?;
            s.string(digest)?;
            s.u32(*flags)
        }
    }
}

fn request_operation(request: &ExtensionRequest<'_>) -> Operation {
    match request {
        ExtensionRequest::Query => Operation::Query,
        ExtensionRequest::SessionBind { .. } => Operation::SessionBind,
        ExtensionRequest::Ecdh { .. } => Operation::Ecdh,
        ExtensionRequest::Rebox { .. } => Operation::Rebox,
        ExtensionRequest::X509Certificate { .. } => Operation::X509,
        ExtensionRequest::Attestation { .. } => Operation::Attestation,
        ExtensionRequest::PrehashSign { .. } => Operation::PrehashSign,
    }
}

#[derive(strum::AsRefStr)]
pub enum ExtensionResponse<'a> {
    /// Pivy uses type 28 without an extension name in every mode.
    Failure,
    /// The caller supplies only extensions whose handlers are enabled.
    Query {
        names: &'a [&'a str],
    },
    /// Pivy returns success followed by `u32 2` in every mode.
    SessionBind,
    Ecdh(&'a [u8]),
    Rebox(&'a [u8]),
    X509Certificate(&'a [u8]),
    Attestation {
        certificate: &'a [u8],
        chain: &'a [u8],
    },
    PrehashSign(&'a [u8]),
}

impl fmt::Debug for ExtensionResponse<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Failure | Self::SessionBind => f.write_str(self.as_ref()),
            Self::Query { names } => f
                .debug_struct(self.as_ref())
                .field("name_count", &names.len())
                .finish(),
            Self::Ecdh(data)
            | Self::Rebox(data)
            | Self::X509Certificate(data)
            | Self::PrehashSign(data) => f
                .debug_struct(self.as_ref())
                .field("len", &data.len())
                .finish(),
            Self::Attestation { certificate, chain } => f
                .debug_struct(self.as_ref())
                .field("certificate_len", &certificate.len())
                .field("chain_len", &chain.len())
                .finish(),
        }
    }
}

/// Encode a public extension reply frame. Shared-secret and rebox replies
/// require [`encode_secret_extension_response_into`].
pub fn encode_extension_response_into<B: ReceiveBuffer>(
    name: &[u8],
    mode: ExtensionMode,
    response: ExtensionResponse<'_>,
    out: &mut B,
) -> Result<(), Error> {
    if matches!(
        response,
        ExtensionResponse::Ecdh(_) | ExtensionResponse::Rebox(_)
    ) {
        return Err(Error::SensitiveOutput);
    }
    encode_extension_response_to(name, mode, response, out)
}

/// Encode a shared-secret or rebox reply into guarded storage.
pub fn encode_secret_extension_response_into<B: ProtectedWriter>(
    name: &[u8],
    mode: ExtensionMode,
    response: ExtensionResponse<'_>,
    out: &mut B,
) -> Result<(), Error> {
    if !matches!(
        response,
        ExtensionResponse::Ecdh(_) | ExtensionResponse::Rebox(_)
    ) {
        return Err(Error::ReplyMismatch);
    }
    encode_extension_response_to(name, mode, response, out)
}

fn encode_extension_response_to<B: ReceiveBuffer>(
    name: &[u8],
    mode: ExtensionMode,
    response: ExtensionResponse<'_>,
    out: &mut B,
) -> Result<(), Error> {
    let op = operation(name, mode).ok_or(Error::UnknownExtension)?;
    let expected = if matches!(response, ExtensionResponse::Failure) {
        op
    } else {
        response_operation(&response)
    };
    if op != expected {
        return Err(Error::ReplyMismatch);
    }
    let header = |s: &mut dyn Sink| {
        if mode == ExtensionMode::Rfc9987 {
            s.bytes(&[message::EXTENSION_RESPONSE])?;
            s.string(name)
        } else {
            s.bytes(&[message::SUCCESS])
        }
    };
    encode_frame(out, |s| match &response {
        ExtensionResponse::Failure => s.bytes(&[message::EXTENSION_FAILURE]),
        ExtensionResponse::SessionBind => s.bytes(&pivy_compat::SESSION_BIND_REPLY),
        ExtensionResponse::Query { names } => {
            header(s)?;
            if mode != ExtensionMode::Rfc9987 {
                s.u32(u32::try_from(names.len()).map_err(|_| Error::TooLarge)?)?;
            }
            names.iter().try_for_each(|ext| s.string(ext.as_bytes()))
        }
        ExtensionResponse::Ecdh(data)
        | ExtensionResponse::Rebox(data)
        | ExtensionResponse::X509Certificate(data)
        | ExtensionResponse::PrehashSign(data) => {
            header(s)?;
            s.string(data)
        }
        ExtensionResponse::Attestation { certificate, chain } => {
            header(s)?;
            s.u32(2)?;
            s.string(certificate)?;
            s.string(chain)
        }
    })
}

fn response_operation(response: &ExtensionResponse<'_>) -> Operation {
    match response {
        ExtensionResponse::Failure => unreachable!("failure is valid for every operation"),
        ExtensionResponse::Query { .. } => Operation::Query,
        ExtensionResponse::SessionBind => Operation::SessionBind,
        ExtensionResponse::Ecdh(_) => Operation::Ecdh,
        ExtensionResponse::Rebox(_) => Operation::Rebox,
        ExtensionResponse::X509Certificate(_) => Operation::X509,
        ExtensionResponse::Attestation { .. } => Operation::Attestation,
        ExtensionResponse::PrehashSign(_) => Operation::PrehashSign,
    }
}
