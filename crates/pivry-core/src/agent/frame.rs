// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Agent reply frames and their encoders.

use agent_proto::{
    ExtensionMode, ExtensionResponse, Response, encode_extension_response_into,
    encode_identities_into, encode_response_into,
};
use buffers::{Arena, ByteView, HeapBuffer, SecretBuffer};

/// Encoded reply frame. ECDH replies retain guarded storage through socket write.
pub enum AgentFrame {
    Heap(HeapBuffer),
    Secure(SecretBuffer),
}
impl ByteView for AgentFrame {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Heap(frame) => frame.bytes(),
            Self::Secure(frame) => frame.expose(),
        }
    }
}
impl std::fmt::Debug for AgentFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentFrame")
            .field("len", &self.bytes().len())
            .field("secure", &matches!(self, Self::Secure(_)))
            .finish()
    }
}

/// A public reply frame, written by one of agent-proto's `_into` encoders.
fn heap(
    encode: impl FnOnce(&mut HeapBuffer) -> Result<(), agent_proto::Error>,
) -> Result<AgentFrame, agent_proto::Error> {
    let mut frame = HeapBuffer::with_capacity(0);
    encode(&mut frame)?;
    Ok(AgentFrame::Heap(frame))
}
pub(super) fn encode_core(response: Response<'_>) -> Result<AgentFrame, agent_proto::Error> {
    heap(|frame| encode_response_into(response, frame))
}
pub(super) fn encode_identities<'a, I>(identities: I) -> Result<AgentFrame, agent_proto::Error>
where
    I: Clone + ExactSizeIterator<Item = agent_proto::ListedIdentity<'a>>,
{
    heap(|frame| encode_identities_into(identities, frame))
}
/// A control extension reply; one too large for a frame is a failure.
pub(super) fn encode_control(reply: &agent_proto::control::ControlReply<'_>) -> AgentFrame {
    heap(|frame| agent_proto::control::encode_control_reply_into(reply, frame))
        .unwrap_or_else(|_| failure())
}
pub(super) fn failure() -> AgentFrame {
    encode_core(Response::Failure).expect("failure fits")
}
/// The body of a complete length-prefixed frame.
pub(super) fn frame_body(
    frame: &impl buffers::ProtectedView,
) -> Option<buffers::ProtectedSlice<'_>> {
    agent_proto::frame_body(frame)
        .ok()
        .flatten()
        .and_then(|(body, used)| (used == frame.protected_bytes().len()).then_some(body))
}
pub(super) fn encode_ext(
    name: &[u8],
    mode: ExtensionMode,
    response: ExtensionResponse<'_>,
) -> Result<AgentFrame, agent_proto::Error> {
    heap(|frame| encode_extension_response_into(name, mode, response, frame))
}
pub(super) fn encode_ext_ctx(
    context: agent_proto::ExtensionReplyContext<'_>,
    response: ExtensionResponse<'_>,
) -> Result<AgentFrame, agent_proto::Error> {
    heap(|frame| context.encode_into(response, frame))
}
pub(super) fn encode_ext_secure_ctx(
    arena: &Arena,
    context: agent_proto::ExtensionReplyContext<'_>,
    secret: &[u8],
) -> Result<AgentFrame, agent_proto::Error> {
    let mut frame = SecretBuffer::new(arena, 512).map_err(|_| agent_proto::Error::TooLarge)?;
    context.encode_secret_into(ExtensionResponse::Ecdh(secret), &mut frame)?;
    Ok(AgentFrame::Secure(frame))
}
