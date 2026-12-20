// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use agent_proto::{ExtensionMode, Request};
use buffers::{Arena, ByteView, ProtectedSlice, SecretBuffer};
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use piv::{
    EcdhAlgorithm, Session, Slot,
    test_support::{SimCard, SimKey},
};
use pivry::{
    Agent, AgentConfig, AgentFrame, ConfirmationMode, Connection, Error,
    agent::backend::PivAgentBackend,
    card::CardSource,
    prompt::{ConfirmRequest, PromptError, PromptProvider, Reply, SecretReply, SecretRequest},
};
use sha2::{Digest, Sha256};
use signature::{Signer, Verifier};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

/// A simulated card, never swapped; each session is one transaction.
struct Sim(SimCard, Arena);
impl CardSource for Sim {
    type Transport<'t> = &'t mut SimCard;
    fn probe_presence(&mut self) -> Result<(), Error> {
        Ok(())
    }
    fn with_tracked_session<R>(
        &mut self,
        f: impl FnOnce(&mut Session<&mut SimCard>, bool) -> Result<R, Error>,
    ) -> Result<R, Error> {
        let mut session = Session::select(&mut self.0, &self.1)?;
        let result = f(&mut session, false);
        session.finish().end_transaction();
        result
    }
}

/// Answers confirmations with a fixed decision and counts them.
struct Confirm {
    allow: bool,
    asked: AtomicUsize,
}
impl Confirm {
    fn new(allow: bool) -> Arc<Self> {
        Arc::new(Self {
            allow,
            asked: AtomicUsize::new(0),
        })
    }
    fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }
}
impl PromptProvider for Confirm {
    fn secret(&self, _: SecretRequest, reply: SecretReply) {
        reply.fail(PromptError::Unavailable);
    }
    fn confirm(&self, req: ConfirmRequest, reply: Reply<Result<(), PromptError>>) {
        assert_eq!(req.slot, Slot::CARD_AUTHENTICATION);
        self.asked.fetch_add(1, Ordering::SeqCst);
        reply.send(if self.allow {
            Ok(())
        } else {
            Err(PromptError::Denied)
        });
    }
}

fn string(bytes: &[u8]) -> Vec<u8> {
    let mut out = (bytes.len() as u32).to_be_bytes().to_vec();
    out.extend(bytes);
    out
}
/// The SSH string ending a reply.
fn last_string(reply: &[u8]) -> &[u8] {
    (5..reply.len() - 4)
        .find_map(|i| {
            let len = u32::from_be_bytes(reply[i..i + 4].try_into().unwrap()) as usize;
            (i + 4 + len == reply.len()).then(|| &reply[i + 4..])
        })
        .unwrap()
}
fn extension(name: &[u8], fields: &[u8]) -> Vec<u8> {
    let mut body = vec![27];
    body.extend(string(name));
    body.extend(fields);
    body
}

fn send_body(agent: &mut Agent, connection: &mut Connection, body: &[u8]) -> AgentFrame {
    let mut frame = (body.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(body);
    let guarded = SecretBuffer::copy_from(&Arena::new().unwrap(), &frame).unwrap();
    agent.handle_protected_frame_with_connection(connection, &guarded)
}

fn send_request(
    agent: &mut Agent,
    connection: &mut Connection,
    request: Request<'_>,
) -> AgentFrame {
    let mut frame =
        SecretBuffer::new(&Arena::new().unwrap(), agent_proto::MAX_FRAME_LEN + 4).unwrap();
    agent_proto::encode_request_into(&request, &mut frame).unwrap();
    agent.handle_protected_frame_with_connection(connection, &frame)
}

fn listed_key(agent: &mut Agent) -> Vec<u8> {
    let frame = send_request(agent, &mut Connection::default(), Request::Identities);
    assert_eq!(frame.bytes()[4], 12);
    assert!(u32::from_be_bytes(frame.bytes()[5..9].try_into().unwrap()) > 0);
    let size = u32::from_be_bytes(frame.bytes()[9..13].try_into().unwrap()) as usize;
    frame.bytes()[13..13 + size].to_vec()
}

fn session_bind(forwarding: u8) -> Vec<u8> {
    let signer = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    let host = ssh_key::PublicKey::from(ssh_key::public::Ed25519PublicKey(
        signer.verifying_key().to_bytes(),
    ))
    .to_bytes()
    .unwrap();
    let raw = signer.sign(b"session");
    let signature = ssh_key::Signature::new(ssh_key::Algorithm::Ed25519, raw.to_bytes()).unwrap();
    let mut bind = string(&host);
    bind.extend(string(b"session"));
    bind.extend(string(&Vec::<u8>::try_from(signature).unwrap()));
    bind.push(forwarding);
    bind
}

/// An agent over a card with a P-256 key in 9E (no PIN), its SSH key blob,
/// and the card and attestation certificates.
fn agent() -> (Agent, Vec<u8>, Vec<u8>, Vec<u8>) {
    agent_with_config(AgentConfig::default())
}

fn agent_with_config(config: AgentConfig) -> (Agent, Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut card = SimCard::new();
    let cert = card.insert(Slot::CARD_AUTHENTICATION, SimKey::p256(1));
    let chain = card.insert(Slot::ATTESTATION, SimKey::p256(2));
    let arena = Arena::new().unwrap();
    let mut agent = Agent::new(&arena, Sim(card, arena.clone()), config);
    let key = listed_key(&mut agent);
    (agent, key, cert, chain)
}
fn sign(key: &[u8]) -> Request<'_> {
    Request::Sign {
        key,
        data: b"d",
        flags: agent_proto::SignFlags::from_bits(0),
    }
}
fn signed(reply: &AgentFrame, key: &[u8]) -> bool {
    let key = ssh_key::PublicKey::from_bytes(key).unwrap();
    let reply = reply.bytes();
    reply[4] == 14
        && ssh_key::Signature::try_from(&reply[9..])
            .is_ok_and(|signature| Verifier::verify(&key, b"d", &signature).is_ok())
}

#[test]
fn query_advertises_handlers_and_tracks_mode_per_connection() {
    let (mut agent, ..) = agent();
    let mut first = Connection::default();
    let mut second = Connection::default();
    let modern = send_body(&mut agent, &mut first, &extension(b"query", b""));
    assert_eq!(first.extension_mode(), Some(ExtensionMode::Rfc9987));
    let mut expected = vec![29];
    expected.extend(string(b"query"));
    for name in [
        "session-bind@openssh.com",
        "ecdh@arekinath.github.io",
        "ykpiv-attest@arekinath.github.io",
        "x509-certs@arekinath.github.io",
        "sign-prehash-v2@arekinath.github.io",
    ] {
        expected.extend(string(name.as_bytes()));
    }
    assert_eq!(&modern.bytes()[4..], expected);
    assert!(!String::from_utf8_lossy(modern.bytes()).contains("ecdh-rebox"));

    let legacy = send_body(&mut agent, &mut second, &extension(b"query", &[0; 4]));
    assert_eq!(second.extension_mode(), Some(ExtensionMode::Legacy));
    let mut expected = vec![6, 0, 0, 0, 5];
    for name in [
        "session-bind@openssh.com",
        "ecdh@joyent.com",
        "ykpiv-attest@joyent.com",
        "x509-certs@joyent.com",
        "sign-prehash@arekinath.github.io",
    ] {
        expected.extend(string(name.as_bytes()));
    }
    assert_eq!(&legacy.bytes()[4..], expected);
    assert_eq!(first.extension_mode(), Some(ExtensionMode::Rfc9987));

    let unknown = send_body(&mut agent, &mut first, &extension(b"unknown", b""));
    assert_eq!(unknown.bytes(), [0, 0, 0, 1, 5]);
    let unlisted = send_body(
        &mut agent,
        &mut second,
        &extension(b"ecdh@joyent.com", &string(&[0; 12])),
    );
    assert_eq!(unlisted.bytes(), [0, 0, 0, 1, 28]);
}

#[test]
fn session_binding_resets_forwarded_mode_and_denies_auth_to_forward_transition() {
    let (mut agent, key, ..) = agent();
    let mut connection = Connection::default();
    let mut bind = session_bind(0);
    assert_eq!(
        send_body(
            &mut agent,
            &mut connection,
            &extension(b"session-bind@openssh.com", &bind)
        )
        .bytes(),
        [0, 0, 0, 5, 6, 0, 0, 0, 2]
    );
    assert_eq!(connection.extension_mode(), None);
    let mut forged = session_bind(0);
    // Break the signature without changing any framing fields.
    let len = forged.len();
    forged[len - 2] ^= 1;
    assert_eq!(
        send_body(
            &mut agent,
            &mut Connection::default(),
            &extension(b"session-bind@openssh.com", &forged)
        )
        .bytes(),
        [0, 0, 0, 1, 28]
    );
    *forged.last_mut().unwrap() = 1;
    let mut bad_forward = Connection::default();
    assert_eq!(
        send_body(
            &mut agent,
            &mut bad_forward,
            &extension(b"session-bind@openssh.com", &forged)
        )
        .bytes(),
        [0, 0, 0, 1, 28]
    );
    assert_eq!(
        send_request(&mut agent, &mut bad_forward, Request::RemoveAll).bytes(),
        [0, 0, 0, 1, 5]
    );
    let pin = SecretBuffer::copy_from(&Arena::new().unwrap(), b"123456").unwrap();
    assert_eq!(
        send_request(
            &mut agent,
            &mut Connection::default(),
            Request::Unlock(ProtectedSlice::full(&pin))
        )
        .bytes(),
        [0, 0, 0, 1, 6]
    );
    assert!(signed(
        &send_request(&mut agent, &mut connection, sign(&key)),
        &key
    ));
    *bind.last_mut().unwrap() = 1;
    assert_eq!(
        send_body(
            &mut agent,
            &mut connection,
            &extension(b"session-bind@openssh.com", &bind)
        )
        .bytes(),
        [0, 0, 0, 5, 6, 0, 0, 0, 2]
    );
    assert_eq!(
        send_request(&mut agent, &mut connection, sign(&key)).bytes(),
        [0, 0, 0, 1, 5]
    );

    let mut forwarded = Connection::default();
    send_body(&mut agent, &mut forwarded, &extension(b"query", b""));
    assert_eq!(forwarded.extension_mode(), Some(ExtensionMode::Rfc9987));
    send_body(
        &mut agent,
        &mut forwarded,
        &extension(b"session-bind@openssh.com", &bind),
    );
    assert_eq!(forwarded.extension_mode(), None);
    let invalid = send_body(
        &mut agent,
        &mut Connection::default(),
        &extension(b"session-bind@openssh.com", &string(b"invalid")),
    );
    assert_eq!(invalid.bytes(), [0, 0, 0, 1, 28]);
}

#[test]
fn card_extension_handlers_encode_wire_replies_and_reject_flags() {
    let (mut agent, key, cert, chain) = agent();
    let mut connection = Connection::default();
    send_body(&mut agent, &mut connection, &extension(b"query", b""));

    // The peer computes the same secret with its own card key.
    let mut peer = SimCard::new();
    peer.insert(Slot::CARD_AUTHENTICATION, SimKey::p256(3));
    let arena = Arena::new().unwrap();
    let mut peer = PivAgentBackend::new(Sim(peer, arena.clone()));
    let peer_key = peer.identities().unwrap()[0].key_blob.clone();
    let (_, point) = pivry::ssh::ecdh_peer(&key).unwrap();
    let expected = peer
        .source_mut()
        .with_session(|s| Ok(s.ecdh(Slot::CARD_AUTHENTICATION, EcdhAlgorithm::EcP256, &point)?))
        .unwrap();
    let mut ecdh = string(&key);
    ecdh.extend(string(&peer_key));
    ecdh.extend(0u32.to_be_bytes());
    let reply = send_body(
        &mut agent,
        &mut connection,
        &extension(b"ecdh@arekinath.github.io", &ecdh),
    );
    assert!(matches!(reply, AgentFrame::Secure(_)));
    assert_eq!(reply.bytes()[4], 29);
    assert!(reply.bytes().ends_with(&string(expected.expose())));

    let mut key_flags = string(&key);
    key_flags.extend(0u32.to_be_bytes());
    let reply = send_body(
        &mut agent,
        &mut connection,
        &extension(b"x509-certs@arekinath.github.io", &key_flags),
    );
    assert_eq!(reply.bytes()[4], 29);
    assert!(reply.bytes().ends_with(&string(&cert)));
    let attest = send_body(
        &mut agent,
        &mut connection,
        &extension(b"ykpiv-attest@arekinath.github.io", &key_flags),
    );
    assert_eq!(attest.bytes()[4], 29);
    let mut attest_suffix = 2u32.to_be_bytes().to_vec();
    attest_suffix.extend(string(&cert));
    attest_suffix.extend(string(&chain));
    assert!(attest.bytes().ends_with(&attest_suffix));

    let digest = Sha256::digest(b"message");
    let mut prehash = string(&key);
    prehash.extend(string(&digest));
    prehash.extend(0u32.to_be_bytes());
    let raw = send_body(
        &mut agent,
        &mut connection,
        &extension(b"sign-prehash-v2@arekinath.github.io", &prehash),
    );
    assert_eq!(raw.bytes()[4], 29);
    let ssh_key::public::KeyData::Ecdsa(public) = ssh_key::PublicKey::from_bytes(&key)
        .unwrap()
        .key_data()
        .clone()
    else {
        panic!("P-256 key");
    };
    let signature = p256::ecdsa::Signature::from_der(last_string(raw.bytes())).unwrap();
    p256::ecdsa::VerifyingKey::try_from(&public)
        .unwrap()
        .verify_prehash(&digest, &signature)
        .unwrap();
    *prehash.last_mut().unwrap() = 1;
    assert_eq!(
        send_body(
            &mut agent,
            &mut connection,
            &extension(b"sign-prehash-v2@arekinath.github.io", &prehash)
        )
        .bytes(),
        [0, 0, 0, 1, 28]
    );

    let mut legacy = Connection::default();
    send_body(&mut agent, &mut legacy, &extension(b"query", &[0; 4]));
    let reply = send_body(
        &mut agent,
        &mut legacy,
        &extension(b"ecdh@joyent.com", &string(&ecdh)),
    );
    assert!(matches!(reply, AgentFrame::Secure(_)));
    assert_eq!(reply.bytes()[4], 6);
    assert!(reply.bytes().ends_with(&string(expected.expose())));
}

#[test]
fn confirmation_is_scoped_to_client_and_session_binding() {
    let prompts = Confirm::new(true);
    let (mut agent, key, ..) = agent_with_config(AgentConfig {
        prompts: prompts.clone(),
        policy: pivry::CardPolicy {
            confirm: ConfirmationMode::Cached,
            ..Default::default()
        },
        ..AgentConfig::default()
    });
    let mut first = Connection::default();
    assert!(signed(
        &send_request(&mut agent, &mut first, sign(&key)),
        &key
    ));
    assert!(signed(
        &send_request(&mut agent, &mut first, sign(&key)),
        &key
    ));
    assert_eq!(prompts.asked(), 1);

    let mut second = Connection::default();
    assert!(signed(
        &send_request(&mut agent, &mut second, sign(&key)),
        &key
    ));
    assert_eq!(prompts.asked(), 2);

    let mut bind = session_bind(0);
    let mut local = Connection::default();
    send_body(
        &mut agent,
        &mut local,
        &extension(b"session-bind@openssh.com", &bind),
    );
    assert!(signed(
        &send_request(&mut agent, &mut local, sign(&key)),
        &key
    ));
    assert_eq!(prompts.asked(), 3);

    *bind.last_mut().unwrap() = 1;
    let mut forwarded = Connection::default();
    send_body(
        &mut agent,
        &mut forwarded,
        &extension(b"session-bind@openssh.com", &bind),
    );
    assert!(signed(
        &send_request(&mut agent, &mut forwarded, sign(&key)),
        &key
    ));
    assert_eq!(prompts.asked(), 4);
}

#[test]
fn confirmation_denial_prevents_private_operations() {
    let prompts = Confirm::new(false);
    let (mut agent, key, ..) = agent_with_config(AgentConfig {
        prompts: prompts.clone(),
        policy: pivry::CardPolicy {
            confirm: ConfirmationMode::Always,
            ..Default::default()
        },
        ..AgentConfig::default()
    });
    let mut connection = Connection::default();
    assert_eq!(
        send_request(&mut agent, &mut connection, sign(&key)).bytes(),
        [0, 0, 0, 1, 5]
    );
    assert_eq!(prompts.asked(), 1);

    let mut ecdh = string(&key);
    ecdh.extend(string(&key));
    ecdh.extend(0u32.to_be_bytes());
    assert_eq!(
        send_body(
            &mut agent,
            &mut connection,
            &extension(b"ecdh@arekinath.github.io", &ecdh)
        )
        .bytes(),
        [0, 0, 0, 1, 28]
    );
    let mut prehash = string(&key);
    prehash.extend(string(&[0; 32]));
    prehash.extend(0u32.to_be_bytes());
    assert_eq!(
        send_body(
            &mut agent,
            &mut connection,
            &extension(b"sign-prehash-v2@arekinath.github.io", &prehash)
        )
        .bytes(),
        [0, 0, 0, 1, 28]
    );
    assert_eq!(prompts.asked(), 3);

    let mut cert = string(&key);
    cert.extend(0u32.to_be_bytes());
    let reply = send_body(
        &mut agent,
        &mut connection,
        &extension(b"x509-certs@arekinath.github.io", &cert),
    );
    assert_eq!(reply.bytes()[4], 29, "expected extension success");
    assert_eq!(
        u32::from_be_bytes(reply.bytes()[..4].try_into().unwrap()) as usize,
        reply.bytes().len() - 4
    );
    assert_eq!(prompts.asked(), 3);
}
