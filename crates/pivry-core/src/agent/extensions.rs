// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Agent protocol extensions: query, session binding and card operations.

use super::{
    Agent, Gate, Progress, Resumed,
    connection::Binding,
    frame::{
        AgentFrame, encode_control, encode_core, encode_ext, encode_ext_ctx, encode_ext_secure_ctx,
    },
    worker::{KeyOp, Value},
};
use crate::{Connection, ProtectedSlice, ProtectedView, prompt::Operation};
use agent_proto::{
    ExtensionMode, ExtensionReplyContext, ExtensionRequest, ExtensionResponse, Response,
    control::ControlReply, decode_extension_with_context, infer_extension_mode,
};

impl Agent {
    pub(super) fn handle_extension(
        &mut self,
        connection: &mut Connection,
        name: &[u8],
        payload: ProtectedSlice<'_>,
        resumed: Option<Resumed>,
    ) -> Result<Progress, agent_proto::Error> {
        let done = |frame: Result<AgentFrame, _>| frame.map(Progress::Done);
        if self.serving.is_some()
            && let Some(request) = agent_proto::control::decode_control(name, &payload)
        {
            return Ok(match request {
                Ok(request) => self.handle_control(connection, request, resumed),
                Err(_) => Progress::Done(encode_control(&ControlReply::Refused)),
            });
        }
        // The remaining extensions carry only public fields.
        let payload = payload.protected_bytes();
        let mode = if name == b"query" {
            if payload.is_empty() {
                ExtensionMode::Rfc9987
            } else {
                ExtensionMode::Legacy
            }
        } else {
            connection
                .extension_mode
                .or_else(|| infer_extension_mode(name))
                // Session binding has the same fields and reply in all modes.
                .unwrap_or(ExtensionMode::Rfc9987)
        };
        let decoded = match decode_extension_with_context(name, payload, mode) {
            Ok(decoded) => decoded,
            Err(agent_proto::Error::UnknownExtension) => {
                tracing::debug!("extension_unknown");
                return done(encode_core(Response::Failure));
            }
            Err(_) => {
                tracing::debug!("malformed agent extension");
                return done(encode_ext(name, mode, ExtensionResponse::Failure));
            }
        };
        let reply = decoded.reply;
        match decoded.request {
            ExtensionRequest::Query => {
                connection.extension_mode = Some(mode);
                let control = self.advertised_control(connection);
                let names: Vec<_> = mode.advertised().iter().chain(control).copied().collect();
                done(encode_ext_ctx(
                    reply,
                    ExtensionResponse::Query { names: &names },
                ))
            }
            ExtensionRequest::SessionBind {
                host_key,
                session_id,
                signature,
                forwarding,
            } => {
                use signature::Verifier;
                let valid = ssh_key::PublicKey::from_bytes(host_key)
                    .ok()
                    .zip(ssh_key::Signature::try_from(signature).ok())
                    .is_some_and(|(key, signature)| {
                        Verifier::verify(&key, session_id, &signature).is_ok()
                    });
                // A forwarding claim restricts the socket even when its
                // signature cannot be checked. Never let failed verification
                // leave a forwarded socket classified as unbound.
                if forwarding == 0 && !valid {
                    return done(encode_ext_ctx(reply, ExtensionResponse::Failure));
                }
                let new_binding = if forwarding == 0 {
                    Binding::Authentication
                } else {
                    Binding::Forwarding
                };
                if connection.binding == Binding::None {
                    connection.binding = new_binding;
                    if new_binding == Binding::Forwarding {
                        connection.extension_mode = None;
                    }
                } else if connection.binding == Binding::Authentication
                    && new_binding == Binding::Forwarding
                {
                    connection.binding = new_binding;
                    connection.denied = true;
                }
                done(encode_ext_ctx(
                    reply,
                    if valid {
                        ExtensionResponse::SessionBind
                    } else {
                        ExtensionResponse::Failure
                    },
                ))
            }
            operation => {
                if connection.extension_mode.is_none() {
                    connection.extension_mode = Some(mode);
                }
                self.handle_card_extension(connection, reply, operation, resumed)
            }
        }
    }

    fn handle_card_extension(
        &mut self,
        connection: &mut Connection,
        reply: ExtensionReplyContext<'_>,
        operation: ExtensionRequest<'_>,
        resumed: Option<Resumed>,
    ) -> Result<Progress, agent_proto::Error> {
        let kind = match &operation {
            ExtensionRequest::Ecdh { .. } => "ecdh",
            ExtensionRequest::X509Certificate { .. } => "certificate",
            ExtensionRequest::Attestation { .. } => "attestation",
            ExtensionRequest::PrehashSign { .. } => "prehash_sign",
            ExtensionRequest::Rebox { .. } => "rebox",
            _ => "other",
        };
        let _span = tracing::debug_span!("agent_card_extension", kind).entered();
        let failure = || encode_ext_ctx(reply, ExtensionResponse::Failure).map(Progress::Done);
        let (key, flags) = match &operation {
            ExtensionRequest::Ecdh {
                card_key, flags, ..
            }
            | ExtensionRequest::X509Certificate { card_key, flags }
            | ExtensionRequest::Attestation { card_key, flags }
            | ExtensionRequest::PrehashSign {
                card_key, flags, ..
            } => (*card_key, *flags),
            ExtensionRequest::Rebox { .. } => return failure(),
            _ => unreachable!("query and session bind handled above"),
        };
        if flags != 0 {
            return failure();
        }
        // An unusable or off-curve peer fails before any prompt or card job.
        if matches!(&operation, ExtensionRequest::Ecdh { partner_key, .. }
            if crate::ssh::ecdh_peer(partner_key).is_err())
        {
            return failure();
        }
        let private = match operation {
            ExtensionRequest::Ecdh { .. } => Some(Operation::Ecdh),
            ExtensionRequest::PrehashSign { .. } => Some(Operation::PrehashSign),
            _ => None,
        };
        let op = match operation {
            ExtensionRequest::Ecdh { partner_key, .. } => KeyOp::Ecdh(partner_key.to_vec()),
            ExtensionRequest::PrehashSign { digest, .. } => KeyOp::SignPrehash(digest.to_vec()),
            ExtensionRequest::Attestation { .. } => KeyOp::Attest,
            _ => KeyOp::Certificate,
        };
        match self.key_operation(connection, key, private, resumed, op) {
            Gate::Pass(Value::Secret(secret)) => {
                encode_ext_secure_ctx(&self.arena, reply, secret.expose()).map(Progress::Done)
            }
            // Certificates are the one non-private operation replying with bytes.
            Gate::Pass(Value::Bytes(der)) if private.is_none() => {
                encode_ext_ctx(reply, ExtensionResponse::X509Certificate(&der)).map(Progress::Done)
            }
            Gate::Pass(Value::Bytes(signature)) => {
                encode_ext_ctx(reply, ExtensionResponse::PrehashSign(&signature))
                    .map(Progress::Done)
            }
            Gate::Pass(Value::Attestation(attestation)) => encode_ext_ctx(
                reply,
                ExtensionResponse::Attestation {
                    certificate: &attestation.slot,
                    chain: &attestation.device,
                },
            )
            .map(Progress::Done),
            Gate::Pass(_) | Gate::Fail => failure(),
            Gate::Wait(suspended) => Ok(Progress::Pending(suspended)),
        }
    }
}
