// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Agent fixtures, and tests of prompting, suspension and resume.

use super::{
    worker::{JobPin, Op},
    *,
};
use crate::{
    Slot,
    card::sim::{SharedSim, SimSource, wait},
    prompt::{ConfirmRequest, PromptError, Reply, SecretKind, SecretReply, SecretRequest},
};
use buffers::{ByteView, ProtectedSlice, SecretBuffer};
use piv::test_support::{SimCard, SimKey};
use signature::Verifier;
use std::{
    any::Any,
    collections::VecDeque,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
};
pub(super) const OK: &[u8] = &[0, 0, 0, 1, 6];
pub(super) const FAIL: &[u8] = &[0, 0, 0, 1, 5];
pub(super) const PIN: &[u8] = b"123456";

/// Answers every prompt with a fixed result and counts prompts.
pub(super) struct Scripted {
    pin: PinScript,
    confirm: fn() -> Result<(), PromptError>,
    asked: AtomicUsize,
}
type PinScript = fn() -> Result<&'static [u8], PromptError>;
impl Scripted {
    pub(super) fn new(pin: PinScript, confirm: fn() -> Result<(), PromptError>) -> Arc<Self> {
        Arc::new(Self {
            pin,
            confirm,
            asked: AtomicUsize::new(0),
        })
    }
    pub(super) fn confirming(confirm: fn() -> Result<(), PromptError>) -> Arc<Self> {
        Self::new(|| Err(PromptError::Unavailable), confirm)
    }
    pub(super) fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }
}
impl PromptProvider for Scripted {
    fn secret(&self, req: SecretRequest, reply: SecretReply) {
        assert_eq!(req.kind, SecretKind::Pin);
        self.asked.fetch_add(1, Ordering::SeqCst);
        match (self.pin)() {
            Ok(input) => type_into(reply, input),
            Err(error) => reply.fail(error),
        }
    }
    fn confirm(&self, _: ConfirmRequest, reply: Reply<Result<(), PromptError>>) {
        self.asked.fetch_add(1, Ordering::SeqCst);
        reply.send((self.confirm)());
    }
}
pub(super) fn type_into(mut reply: SecretReply, input: &[u8]) {
    let buffer = reply.buffer_mut();
    buffer.spare_mut()[..input.len()].copy_from_slice(input);
    buffer.commit(input.len()).unwrap();
    reply.finish();
}

/// Holds prompts for the test to answer. Without `hold_pins`, PIN
/// prompts are unavailable.
#[derive(Default)]
pub(super) struct Deferred {
    hold_pins: bool,
    confirms: Mutex<VecDeque<Reply<Result<(), PromptError>>>>,
    secrets: Mutex<VecDeque<SecretReply>>,
}
impl Deferred {
    pub(super) fn install(agent: &mut Agent, hold_pins: bool) -> Arc<Self> {
        let prompts = Arc::new(Self {
            hold_pins,
            ..Self::default()
        });
        agent.set_prompts(prompts.clone());
        prompts
    }
    pub(super) fn confirm(&self) -> Reply<Result<(), PromptError>> {
        self.confirms
            .lock()
            .unwrap()
            .pop_front()
            .expect("held confirmation")
    }
    pub(super) fn secret(&self) -> SecretReply {
        self.secrets
            .lock()
            .unwrap()
            .pop_front()
            .expect("held PIN prompt")
    }
    pub(super) fn held(&self) -> (usize, usize) {
        let confirms = self.confirms.lock().unwrap().len();
        (confirms, self.secrets.lock().unwrap().len())
    }
}
impl PromptProvider for Deferred {
    fn secret(&self, _: SecretRequest, reply: SecretReply) {
        if self.hold_pins {
            self.secrets.lock().unwrap().push_back(reply);
        } else {
            reply.fail(PromptError::Unavailable);
        }
    }
    fn confirm(&self, _: ConfirmRequest, reply: Reply<Result<(), PromptError>>) {
        self.confirms.lock().unwrap().push_back(reply);
    }
}

pub(super) fn sign_frame(key: &[u8]) -> SecretBuffer {
    let mut body = vec![13];
    for field in [key, b"s"] {
        body.extend((field.len() as u32).to_be_bytes());
        body.extend(field);
    }
    body.extend([0; 4]);
    frame(&body)
}
pub(super) fn pending(progress: Progress) -> Suspended {
    match progress {
        Progress::Pending(suspended) => suspended,
        Progress::Done(frame) => panic!("unexpected reply {frame:?}"),
    }
}
pub(super) fn done(progress: Progress) -> Vec<u8> {
    match progress {
        Progress::Done(frame) => frame.bytes().to_vec(),
        Progress::Pending(suspended) => panic!("unexpected suspension {suspended:?}"),
    }
}
/// Resume with the delivered answer, as the socket loop does.
pub(super) fn next(
    agent: &mut Agent,
    connection: &mut Connection,
    frame: &SecretBuffer,
    suspended: Suspended,
) -> Progress {
    let completion = agent.completions().take(suspended.ticket).expect("answer");
    let progress = agent.resume(connection, frame, suspended, completion);
    drive(agent, connection, frame, progress)
}

/// A factory-PIN card with P-256 keys in 9A and 9D.
pub(super) fn agent(allow: bool) -> Agent {
    let mut card = SimCard::new();
    card.insert(Slot::AUTHENTICATION, SimKey::p256(1));
    card.insert(Slot::KEY_MANAGEMENT, SimKey::p256(2));
    Agent::new(
        &Arena::new().unwrap(),
        SimSource::new(card),
        AgentConfig {
            policy: CardPolicy {
                allow_9d: allow,
                ..CardPolicy::default()
            },
            ..AgentConfig::default()
        },
    )
}
impl Agent {
    /// Run `f` on the first card's backend and wait for it.
    pub(super) fn on_card<R: Send + 'static>(
        &mut self,
        f: impl FnOnce(&mut dyn Any) -> R + Send + 'static,
    ) -> R {
        let (send, receive) = std::sync::mpsc::channel();
        let run = move |backend: &mut dyn Any| {
            let _ = send.send(f(backend));
        };
        let job = self.submit(self.cards.first(), Op::Run(Box::new(run)), JobPin::None);
        let progress = Progress::Pending(job);
        self.block(progress, |agent, suspended, completion| {
            agent.discard(suspended.ticket, completion);
            Progress::Done(failure())
        });
        wait(&receive, "a test card job")
    }
}
/// The backend of an agent over a `SimSource`, as [`agent`] makes.
pub(super) fn sim_backend(backend: &mut dyn Any) -> &mut PivAgentBackend<SimSource> {
    backend.downcast_mut().expect("a SimSource backend")
}
/// Run `f` on the first card's sim, a `SimSource` or `SharedSim`, on its
/// worker.
pub(super) fn source<R: Send + 'static>(
    agent: &mut Agent,
    f: impl FnOnce(&mut SimSource) -> R + Send + 'static,
) -> R {
    agent.on_card(
        |backend| match backend.downcast_mut::<PivAgentBackend<SharedSim>>() {
            Some(shared) => f(&mut shared.source_mut().lock()),
            None => f(sim_backend(backend).source_mut()),
        },
    )
}
pub(super) fn insert(agent: &mut Agent, slot: Slot, key: SimKey) {
    source(agent, move |s| drop(s.card.insert(slot, key)));
}
/// Hold each later session until released; `entered` hears of each one.
pub(super) fn hold(agent: &mut Agent) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
    let ((entered, held), (release, released)) = (mpsc::channel(), mpsc::channel());
    source(agent, |s| s.hold = Some((entered, released)));
    (held, release)
}
pub(super) fn frame(body: &[u8]) -> SecretBuffer {
    let mut frame = (body.len() as u32).to_be_bytes().to_vec();
    frame.extend(body);
    SecretBuffer::copy_from(&Arena::new().unwrap(), &frame).unwrap()
}
/// Wait for the worker's answer to `ticket`, or a listing's cards'.
pub(super) fn card_answer(agent: &mut Agent, ticket: Ticket) -> Completion {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        assert!(Instant::now() < deadline, "no card answer");
        if let Some(answer) = agent.completions().take(ticket) {
            return answer;
        }
        let parts = agent.listings.get(&ticket).into_iter().flatten();
        for part in parts.map(|job| job.0).collect::<Vec<_>>() {
            if let Some(answer) = agent.completions().take(part) {
                agent.discard(part, answer);
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}
pub(super) fn change_pin(agent: &mut Agent) {
    source(agent, |source| {
        source.with_session(|s| {
            let new = PinCode::from_buffer(SecretBuffer::copy_from(s.arena(), b"654321")?)?;
            let old = PinCode::from_buffer(SecretBuffer::copy_from(s.arena(), PIN)?)?;
            Ok(s.change_pin(piv::PinCodeRef::Application, &old, &new)?)
        })
    })
    .unwrap();
}
const PROBES: CardProbes = CardProbes {
    with_cached_pin: Duration::from_secs(30),
    without_cached_pin: Duration::from_secs(120),
    card_auth_max_age: Duration::from_secs(600),
};
/// Start a request and run its card jobs until it awaits a prompt or replies.
pub(super) fn start(
    agent: &mut Agent,
    connection: &mut Connection,
    frame: &SecretBuffer,
) -> Progress {
    let progress = agent.handle_frame(connection, frame);
    drive(agent, connection, frame, progress)
}
pub(super) fn drive(
    agent: &mut Agent,
    connection: &mut Connection,
    frame: &SecretBuffer,
    progress: Progress,
) -> Progress {
    match progress {
        Progress::Pending(s)
            if matches!(s.stage, Stage::Resolve(_) | Stage::List | Stage::Card(_)) =>
        {
            let completion = card_answer(agent, s.ticket);
            let progress = agent.resume(connection, frame, s, completion);
            drive(agent, connection, frame, progress)
        }
        progress => progress,
    }
}
pub(super) fn retries(agent: &mut Agent) -> u8 {
    source(agent, |s| s.card.pin_retries())
}
pub(super) fn key(agent: &mut Agent, slot: Slot) -> Vec<u8> {
    let ids = agent.on_card(|b| match b.downcast_mut::<PivAgentBackend<SharedSim>>() {
        Some(shared) => shared.identities().map(<[_]>::to_vec),
        None => sim_backend(b).identities().map(<[_]>::to_vec),
    });
    let ids = ids.unwrap();
    let id = ids.iter().find(|id| id.slot == slot).unwrap();
    id.key_blob.clone()
}
pub(super) fn sign(agent: &mut Agent, key: &[u8]) -> Vec<u8> {
    agent
        .handle(Request::Sign {
            key,
            data: b"s",
            flags: agent_proto::SignFlags::from_bits(0),
        })
        .bytes()
        .to_vec()
}
pub(super) fn assert_identities(reply: &impl ByteView, expected_count: usize) {
    let bytes = reply.bytes();
    assert!(bytes.len() >= 9);
    assert_eq!(
        u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize,
        bytes.len() - 4
    );
    assert_eq!(bytes[4], 12, "expected SSH_AGENT_IDENTITIES_ANSWER");
    assert_eq!(
        u32::from_be_bytes(bytes[5..9].try_into().unwrap()) as usize,
        expected_count
    );
    let mut rest = &bytes[9..];
    for _ in 0..expected_count {
        for _ in 0..2 {
            assert!(rest.len() >= 4);
            let len = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
            assert!(rest.len() >= 4 + len);
            rest = &rest[4 + len..];
        }
    }
    assert!(rest.is_empty());
}
/// A reply holding a valid signature of "s" by `key`.
pub(super) fn signed(reply: &impl ByteView, key: &[u8]) -> bool {
    let reply = reply.bytes();
    let key = ssh_key::PublicKey::from_bytes(key).unwrap();
    reply.get(4) == Some(&14)
        && ssh_key::Signature::try_from(&reply[9..])
            .is_ok_and(|signature| Verifier::verify(&key, b"s", &signature).is_ok())
}
pub(super) fn unlock(agent: &mut Agent, pin: &[u8]) -> Vec<u8> {
    let pin = SecretBuffer::copy_from(&agent.arena, pin).unwrap();
    agent
        .handle(Request::Unlock(ProtectedSlice::full(&pin)))
        .bytes()
        .to_vec()
}

/// Pin `slot`'s key as the card-authentication key; the next session is a
/// reconnect.
pub(super) fn pin_card_auth(agent: &mut Agent, slot: Slot) {
    let key = key(agent, slot);
    agent.on_card(|backend| sim_backend(backend).set_card_auth(key));
    source(agent, |s| s.reconnect = true);
}

#[test]
fn card_auth_challenges_9e_after_reconnect() {
    let mut a = agent(false);
    for key in [SimKey::p256(3), SimKey::ed25519(3), SimKey::rsa2048()] {
        insert(&mut a, Slot::CARD_AUTHENTICATION, key);
        pin_card_auth(&mut a, Slot::CARD_AUTHENTICATION);
        assert_identities(&a.handle(Request::Identities), 3);
    }

    source(&mut a, |s| s.reconnect = true);
    let before = source(&mut a, |s| s.card.apdu_log().len());
    assert_eq!(unlock(&mut a, PIN), OK);
    let commands = &source(&mut a, |s| s.card.apdu_log().to_vec())[before..];
    let challenge = commands
        .iter()
        .position(|&(ins, _, p2)| ins == 0x87 && p2 == Slot::CARD_AUTHENTICATION.id())
        .expect("9E card-authentication challenge");
    let verify = commands
        .iter()
        .position(|&(ins, _, _)| ins == 0x20)
        .expect("PIN VERIFY");
    assert!(challenge < verify, "9E challenge must precede PIN delivery");

    // A different 9E key fails every session until it is the pinned one.
    pin_card_auth(&mut a, Slot::AUTHENTICATION);
    for _ in 0..2 {
        assert_eq!(a.handle(Request::Identities).bytes(), FAIL);
    }
    insert(&mut a, Slot::CARD_AUTHENTICATION, SimKey::p256(1));
    assert_identities(&a.handle(Request::Identities), 3);

    // A pinned card-authentication key must also fail when 9E is absent.
    let mut a = agent(false);
    pin_card_auth(&mut a, Slot::AUTHENTICATION);
    assert_eq!(a.handle(Request::Identities).bytes(), FAIL);
}

#[test]
fn status_probe_discards_cached_pin_on_change_or_uncertainty() {
    use std::time::{Duration, Instant};

    let mut a = agent(false);
    a.card_probes = Some(PROBES);
    assert_eq!(unlock(&mut a, PIN), OK);
    assert!(a.next_presence_probe().unwrap() <= Instant::now() + Duration::from_secs(30));
    source(&mut a, |s| s.presence_changed = true);
    a.probe_presence_if_due(Instant::now() + Duration::from_secs(31));
    assert_eq!(unlock(&mut a, b""), FAIL);

    assert_eq!(unlock(&mut a, PIN), OK);
    source(&mut a, |s| s.presence_uncertain = true);
    assert_eq!(unlock(&mut a, b""), FAIL);
}

#[test]
fn changed_reader_never_receives_a_cached_pin() {
    let mut a = agent(false);
    let authentication = key(&mut a, Slot::AUTHENTICATION);
    assert_eq!(unlock(&mut a, PIN), OK);
    source(&mut a, |s| s.presence_changed = true);
    let before = source(&mut a, |s| s.card.apdu_log().len());
    assert_eq!(sign(&mut a, &authentication), FAIL);
    assert!(
        !source(&mut a, |s| s.card.apdu_log().to_vec())[before..]
            .iter()
            .any(|&(ins, _, _)| ins == 0x20)
    );
    assert_eq!(unlock(&mut a, b""), FAIL);
}

#[test]
fn card_auth_age_is_checked_on_use_before_cached_pin() {
    use std::time::{Duration, Instant};

    let mut a = agent(false);
    insert(&mut a, Slot::CARD_AUTHENTICATION, SimKey::p256(3));
    pin_card_auth(&mut a, Slot::CARD_AUTHENTICATION);
    a.on_card(|backend| sim_backend(backend).set_card_auth_max_age(Duration::from_secs(600)));
    a.card_probes = Some(PROBES);
    let authentication = key(&mut a, Slot::AUTHENTICATION);
    assert_eq!(unlock(&mut a, PIN), OK);
    let before = source(&mut a, |s| s.card.apdu_log().len());
    a.probe_presence_if_due(Instant::now() + Duration::from_secs(31));
    assert_eq!(source(&mut a, |s| s.card.apdu_log().len()), before);
    assert!(signed(&sign(&mut a, &authentication), &authentication));
    assert!(
        !source(&mut a, |s| s.card.apdu_log().to_vec())[before..]
            .iter()
            .any(|&(ins, _, p2)| ins == 0x87 && p2 == Slot::CARD_AUTHENTICATION.id())
    );

    a.on_card(|backend| sim_backend(backend).set_card_auth_max_age(Duration::ZERO));
    let before = source(&mut a, |s| s.card.apdu_log().len());
    assert!(signed(&sign(&mut a, &authentication), &authentication));
    let commands = &source(&mut a, |s| s.card.apdu_log().to_vec())[before..];
    let challenge = commands
        .iter()
        .position(|&(ins, _, p2)| ins == 0x87 && p2 == Slot::CARD_AUTHENTICATION.id())
        .expect("9E challenge after authentication age expired");
    let verify = commands
        .iter()
        .position(|&(ins, _, _)| ins == 0x20)
        .expect("cached PIN VERIFY");
    assert!(challenge < verify);
}

#[test]
fn forwarded_connections_cannot_lock_unlock_or_remove_all() {
    let mut a = agent(false);
    let pin = SecretBuffer::copy_from(&a.arena, b"999999").unwrap();
    let forwarded = || Connection {
        binding: connection::Binding::Forwarding,
        ..Connection::default()
    };
    let denied = || Connection {
        denied: true,
        ..Connection::default()
    };
    for mut connection in [forwarded(), denied()] {
        let unlock = Request::Unlock(ProtectedSlice::full(&pin));
        assert_eq!(
            a.handle_with_connection(&mut connection, unlock).bytes(),
            FAIL
        );
        let lock = Request::Lock(ProtectedSlice::full(&pin));
        assert_eq!(
            a.handle_with_connection(&mut connection, lock).bytes(),
            FAIL
        );
        let remove = Request::RemoveAll;
        assert_eq!(
            a.handle_with_connection(&mut connection, remove).bytes(),
            FAIL
        );
    }
    assert_eq!(retries(&mut a), 3);
    let lock = Request::Lock(ProtectedSlice::full(&pin));
    assert_eq!(a.handle(lock).bytes(), OK);
    assert_eq!(a.handle(Request::RemoveAll).bytes(), OK);
}

#[test]
fn unlock_refuses_the_last_pin_attempt() {
    let mut a = agent(false);
    for _ in 0..2 {
        assert_eq!(unlock(&mut a, b"999999"), FAIL);
    }
    assert_eq!(retries(&mut a), 1);
    // The right PIN would reset the counter had it been sent.
    assert_eq!(unlock(&mut a, PIN), FAIL);
    assert_eq!(retries(&mut a), 1);
}

#[test]
fn no_cache_prompts_for_each_private_operation() {
    let mut a = agent(false);
    let auth = key(&mut a, Slot::AUTHENTICATION);
    a.set_pin_cache(false);
    let prompts = Scripted::new(|| Ok(b"123456\n"), || Ok(()));
    a.set_prompts(prompts.clone());
    assert_eq!(unlock(&mut a, PIN), OK);
    assert_eq!(unlock(&mut a, b""), FAIL);
    for _ in 0..2 {
        assert!(signed(&sign(&mut a, &auth), &auth));
    }
    assert_eq!(prompts.asked(), 2);
    assert_eq!(unlock(&mut a, b""), FAIL);
    a.set_prompts(Scripted::new(|| Err(PromptError::Cancelled), || Ok(())));
    assert_eq!(sign(&mut a, &auth), FAIL);
}

#[test]
fn empty_cache_prompts_once_and_shares_verified_pin_with_waiters() {
    let mut a = agent(false);
    let auth = key(&mut a, Slot::AUTHENTICATION);
    let prompts = Deferred::install(&mut a, true);
    let frame = sign_frame(&auth);
    let [mut first, mut second, mut third] = [(); 3].map(|()| Connection::default());
    let owner = pending(start(&mut a, &mut first, &frame));
    let waiter = pending(start(&mut a, &mut second, &frame));
    let late = pending(a.handle_frame(&mut third, &frame));
    assert_eq!(prompts.held(), (0, 1));
    type_into(prompts.secret(), PIN);
    // As over the socket: the owner's card job is still running when the
    // waiter and a later request reach the PIN gate.
    let completion = a.completions().take(owner.ticket).unwrap();
    let signing = pending(a.resume(&mut first, &frame, owner, completion));
    let completion = card_answer(&mut a, late.ticket);
    let late = pending(a.resume(&mut third, &frame, late, completion));
    assert!(a.completions().take(waiter.ticket).is_none());
    assert_eq!(prompts.held(), (0, 0));
    let signing = drive(&mut a, &mut first, &frame, Progress::Pending(signing));
    assert!(signed(&done(signing), &auth));
    for (c, suspended) in [(&mut second, waiter), (&mut third, late)] {
        assert!(signed(&done(next(&mut a, c, &frame, suspended)), &auth));
    }
    assert_eq!(prompts.held(), (0, 0));
    assert_eq!(unlock(&mut a, b""), OK);
}

#[test]
fn rejected_prompted_pin_is_not_cached() {
    let mut a = agent(false);
    let auth = key(&mut a, Slot::AUTHENTICATION);
    let prompts = Scripted::new(|| Ok(b"999999"), || Ok(()));
    a.set_prompts(prompts.clone());
    assert_eq!(sign(&mut a, &auth), FAIL);
    assert_eq!(prompts.asked(), 1);
    assert_eq!(retries(&mut a), 2);
    assert_eq!(unlock(&mut a, b""), FAIL);
}

#[test]
fn prompted_pin_policy() {
    let mut a = agent(false);
    let auth = key(&mut a, Slot::AUTHENTICATION);
    a.set_pin_cache(false);
    let failing: [PinScript; 6] = [
        || Ok(b""),
        || Ok(b"123"),
        || Ok(b"123456789"),
        || Err(PromptError::Timeout),
        || Err(PromptError::Invalid),
        || Err(PromptError::Denied),
    ];
    for prompt in failing {
        a.set_prompts(Scripted::new(prompt, || Ok(())));
        assert_eq!(sign(&mut a, &auth), FAIL);
    }
    // Unavailable runs the operation without a PIN; the card refuses.
    a.set_prompts(Scripted::new(|| Err(PromptError::Unavailable), || Ok(())));
    assert_eq!(sign(&mut a, &auth), FAIL);
    assert_eq!(retries(&mut a), 3);
    a.set_prompts(Scripted::new(|| Ok(b"12345678\n"), || Ok(())));
    assert_eq!(sign(&mut a, &auth), FAIL);
    assert_eq!(retries(&mut a), 2);
    a.set_prompts(Scripted::new(|| Ok(b"123456\n"), || Ok(())));
    assert!(signed(&sign(&mut a, &auth), &auth));
}

#[test]
fn unlock_rejects_invalid_pin_without_apdu() {
    let mut a = agent(false);
    let before = source(&mut a, |s| s.card.apdu_log().len());
    for pin in [&b"123"[..], b"123456789", b"12-34"] {
        assert_eq!(unlock(&mut a, pin), FAIL);
    }
    assert_eq!(source(&mut a, |s| s.card.apdu_log().len()), before);
}

#[test]
fn prompted_pin_refuses_the_last_attempt() {
    let mut a = agent(false);
    let auth = key(&mut a, Slot::AUTHENTICATION);
    a.set_pin_cache(false);
    for _ in 0..2 {
        assert_eq!(unlock(&mut a, b"999999"), FAIL);
    }
    assert_eq!(retries(&mut a), 1);
    a.set_prompts(Scripted::new(|| Ok(b"12345678\n"), || Ok(())));
    assert_eq!(sign(&mut a, &auth), FAIL);
    assert_eq!(retries(&mut a), 1);
}

#[test]
fn prompt_capacity_counts_distinct_prompts_not_waiters() {
    use super::shared_prompt::MAX_PROMPTS;

    let mut a = agent(false);
    let slot = Slot::AUTHENTICATION;
    let auth = key(&mut a, slot);
    let prompts = Deferred::install(&mut a, true);
    let id = a.cards.first();
    let owner = match a.pin_gate(id, slot, None) {
        Gate::Wait(suspended) => suspended,
        _ => panic!("PIN prompt should suspend"),
    };
    for _ in 0..MAX_PROMPTS + 1 {
        assert!(matches!(a.pin_gate(id, slot, None), Gate::Wait(_)));
    }
    assert_eq!(a.active_prompts.len(), 1);
    a.set_confirmation(ConfirmationMode::Always);
    for _ in 1..MAX_PROMPTS {
        assert!(matches!(
            a.confirm_gate(&mut Connection::default(), id, slot, Operation::Sign, None),
            Gate::Wait(_)
        ));
    }
    assert_eq!(a.active_prompts.len(), MAX_PROMPTS);
    assert!(matches!(
        a.confirm_gate(&mut Connection::default(), id, slot, Operation::Sign, None),
        Gate::Fail
    ));
    assert_eq!(
        done(start(&mut a, &mut Default::default(), &sign_frame(&auth))),
        FAIL
    );
    assert_eq!(prompts.held(), (MAX_PROMPTS - 1, 1));
    // The PIN prompt remains active while waiters still need its answer.
    a.abandon(owner.ticket);
    assert_eq!(a.active_prompts.len(), MAX_PROMPTS);
}

#[test]
fn prompts_suspend_and_resume() {
    let mut a = agent(false);
    let auth = key(&mut a, Slot::AUTHENTICATION);
    a.set_pin_cache(false);
    a.set_confirmation(ConfirmationMode::Always);
    let prompts = Deferred::install(&mut a, true);
    let mut connection = Connection::default();
    let frame = sign_frame(&auth);
    let suspended = pending(start(&mut a, &mut connection, &frame));
    prompts.confirm().send(Ok(()));
    let suspended = pending(next(&mut a, &mut connection, &frame, suspended));
    type_into(prompts.secret(), PIN);
    let reply = done(next(&mut a, &mut connection, &frame, suspended));
    assert!(signed(&reply, &auth));

    let suspended = pending(start(&mut a, &mut connection, &frame));
    prompts.confirm().send(Err(PromptError::Denied));
    assert_eq!(done(next(&mut a, &mut connection, &frame, suspended)), FAIL);
    assert_eq!(prompts.held(), (0, 0));
}

#[test]
fn inline_answers_never_suspend() {
    let mut a = agent(false);
    let auth = key(&mut a, Slot::AUTHENTICATION);
    a.set_pin_cache(false);
    a.set_confirmation(ConfirmationMode::Always);
    a.set_prompts(Scripted::new(|| Ok(b"123456\n"), || Ok(())));
    let reply = done(start(&mut a, &mut Default::default(), &sign_frame(&auth)));
    assert!(signed(&reply, &auth));
}

/// Two requests needing a PIN, the second waiting on the first's prompt.
fn pin_waiters() -> (Agent, Arc<Deferred>, Vec<u8>, [Suspended; 2]) {
    let mut a = agent(false);
    let auth = key(&mut a, Slot::AUTHENTICATION);
    a.set_pin_cache(false);
    let prompts = Deferred::install(&mut a, true);
    let frame = sign_frame(&auth);
    let s1 = pending(start(&mut a, &mut Connection::default(), &frame));
    let s2 = pending(start(&mut a, &mut Connection::default(), &frame));
    assert_eq!(prompts.held(), (0, 1));
    (a, prompts, auth, [s1, s2])
}

#[test]
fn uncached_pin_serves_its_requester_and_waiter_prompts_again() {
    let (mut a, prompts, auth, [s1, s2]) = pin_waiters();
    let frame = sign_frame(&auth);
    let mut connection = Connection::default();
    type_into(prompts.secret(), PIN);
    assert!(signed(
        &done(next(&mut a, &mut connection, &frame, s1)),
        &auth
    ));
    let s2 = pending(next(&mut a, &mut connection, &frame, s2));
    type_into(prompts.secret(), PIN);
    assert!(signed(
        &done(next(&mut a, &mut connection, &frame, s2)),
        &auth
    ));
    assert_eq!(prompts.held(), (0, 0));
}

#[test]
fn pin_prompt_error_fails_every_waiter() {
    let (mut a, prompts, auth, [s1, s2]) = pin_waiters();
    let frame = sign_frame(&auth);
    let mut connection = Connection::default();
    prompts.secret().fail(PromptError::Timeout);
    assert_eq!(done(next(&mut a, &mut connection, &frame, s1)), FAIL);
    assert_eq!(done(next(&mut a, &mut connection, &frame, s2)), FAIL);
    assert_eq!(prompts.held(), (0, 0));
    assert_eq!(retries(&mut a), 3);
}

#[test]
fn departed_requester_does_not_hand_pin_to_waiter() {
    let (mut a, prompts, auth, [s1, s2]) = pin_waiters();
    let frame = sign_frame(&auth);
    a.abandon(s1.ticket);
    let reply = prompts.secret();
    assert!(!reply.is_abandoned());
    type_into(reply, PIN);
    // The socket loop no longer knows the requester's ticket.
    let completion = a.completions().take(s1.ticket).unwrap();
    a.discard(s1.ticket, completion);
    let s2 = pending(next(&mut a, &mut Connection::default(), &frame, s2));
    type_into(prompts.secret(), PIN);
    let reply = done(next(&mut a, &mut Connection::default(), &frame, s2));
    assert!(signed(&reply, &auth));
    assert_eq!(prompts.held(), (0, 0));

    // Once nobody waits, the prompt is abandoned and its answer dropped.
    let s3 = pending(start(&mut a, &mut Connection::default(), &frame));
    a.abandon(s3.ticket);
    let reply = prompts.secret();
    assert!(reply.is_abandoned());
    type_into(reply, PIN);
    assert!(a.completions().drain().is_empty());

    let pin = PinCode::from_buffer(SecretBuffer::copy_from(&a.arena, PIN).unwrap()).unwrap();
    let unknown = a.completions().ticket();
    a.discard(unknown, Completion::Secret(Ok(pin)));
    assert!(a.completions().drain().is_empty());
}

#[test]
fn lock_and_non_card_requests_never_wait_on_the_card() {
    let mut a = agent(false);
    let (entered, release) = hold(&mut a);
    let (listing, mut connection) = (frame(&[11]), Connection::default());
    let suspended = a.handle_frame(&mut connection, &listing);
    wait(&entered, "a held card session");
    let ignored = SecretBuffer::copy_from(&a.arena, b"x").unwrap();
    assert_eq!(
        a.handle(Request::Lock(ProtectedSlice::full(&ignored)))
            .bytes(),
        OK
    );
    assert_eq!(a.handle(Request::RemoveAll).bytes(), OK);
    drop(release);
    let reply = done(drive(&mut a, &mut connection, &listing, suspended));
    assert_identities(&reply, 2);
}

#[test]
fn lock_withholds_the_cached_pin_from_queued_jobs() {
    let mut a = agent(false);
    let auth = key(&mut a, Slot::AUTHENTICATION);
    assert_eq!(unlock(&mut a, PIN), OK);
    let (entered, release) = hold(&mut a);
    let (frame, listing, mut c) = (sign_frame(&auth), frame(&[11]), Connection::default());
    let resolve = pending(a.handle_frame(&mut c, &frame));
    let busy = pending(a.handle_frame(&mut Connection::default(), &listing));
    let completion = card_answer(&mut a, resolve.ticket);
    let queued = a.resume(&mut c, &frame, resolve, completion);
    wait(&entered, "a held card session");
    assert_eq!(a.handle(Request::RemoveAll).bytes(), OK);
    drop(release);
    let answer = card_answer(&mut a, busy.ticket);
    a.discard(busy.ticket, answer);
    assert_eq!(done(drive(&mut a, &mut c, &frame, queued)), FAIL);

    // A PIN entered before the lock is used, not cached.
    let prompts = Deferred::install(&mut a, true);
    let suspended = pending(start(&mut a, &mut c, &frame));
    type_into(prompts.secret(), PIN);
    let completion = a.completions().take(suspended.ticket).unwrap();
    let signing = a.resume(&mut c, &frame, suspended, completion);
    assert_eq!(a.handle(Request::RemoveAll).bytes(), OK);
    assert!(signed(&done(drive(&mut a, &mut c, &frame, signing)), &auth));
    assert_eq!(unlock(&mut a, b""), FAIL);
}

#[test]
fn pin_entered_after_a_reconnect_is_cached() {
    let mut a = agent(false);
    assert_eq!(unlock(&mut a, PIN), OK);
    source(&mut a, |s| s.reconnect = true);
    assert_eq!(unlock(&mut a, PIN), OK);
    assert_eq!(unlock(&mut a, b""), OK);
}

#[test]
fn rejected_cached_pin_is_revoked_before_the_next_job() {
    let mut a = agent(false);
    let auth = key(&mut a, Slot::AUTHENTICATION);
    assert_eq!(unlock(&mut a, PIN), OK);
    change_pin(&mut a);
    let prompts = Scripted::new(|| Ok(b"654321"), || Ok(()));
    a.set_prompts(prompts.clone());
    assert_eq!(sign(&mut a, &auth), FAIL);
    assert!(signed(&sign(&mut a, &auth), &auth));
    assert_eq!(prompts.asked(), 1);
}

#[test]
fn card_requests_are_answered_once() {
    let mut a = agent(false);
    let listing = frame(&[11]);
    let (entered, release) = hold(&mut a);
    let running = pending(a.handle_frame(&mut Connection::default(), &listing));
    wait(&entered, "a held card session");
    let queued = pending(a.handle_frame(&mut Connection::default(), &listing));
    let job = (a.cards.first_mut().running.as_ref())
        .expect("the listing's job")
        .ticket;
    // A queued job leaves with its client; a running one finishes unheard.
    a.abandon(queued.ticket);
    a.abandon(running.ticket);
    drop(release);
    let answer = card_answer(&mut a, job);
    a.discard(job, answer);
    assert_identities(&a.handle(Request::Identities), 2);
    assert_eq!(entered.try_iter().count(), 1, "the queued job never ran");
}

#[test]
fn operation_uses_the_key_its_request_resolved() {
    for replaced in [true, false] {
        let mut a = agent(false);
        let auth = key(&mut a, Slot::AUTHENTICATION);
        let prompts = Deferred::install(&mut a, true);
        let (frame, mut c) = (sign_frame(&auth), Connection::default());
        let suspended = pending(start(&mut a, &mut c, &frame));
        if replaced {
            insert(&mut a, Slot::AUTHENTICATION, SimKey::p256(5));
        }
        assert_identities(&a.handle(Request::Identities), 2);
        let before = source(&mut a, |s| s.card.apdu_log().len());
        type_into(prompts.secret(), PIN);
        let reply = done(next(&mut a, &mut c, &frame, suspended));
        assert_eq!(signed(&reply, &auth), !replaced);
        let log = source(&mut a, |s| s.card.apdu_log().to_vec());
        let signs = log[before..].iter().filter(|&&(ins, ..)| ins == 0x87);
        assert_eq!(signs.count(), usize::from(!replaced));
    }
}

#[test]
fn every_failed_presence_probe_revokes_the_cached_pin() {
    type Probe = fn(&mut Agent, &[u8]);
    let probes: [Probe; 3] = [
        |a, _| {
            a.card_probes = Some(PROBES);
            a.probe_presence_if_due(Instant::now() + Duration::from_secs(31));
            // Queued behind the probe, so the probe's reply is applied first.
            a.on_card(|_| ());
        },
        |a, _| assert_eq!(unlock(a, b""), FAIL),
        |a, auth| assert_eq!(sign(a, auth), FAIL),
    ];
    for probe in probes {
        let mut a = agent(false);
        let auth = key(&mut a, Slot::AUTHENTICATION);
        assert_eq!(unlock(&mut a, PIN), OK);
        source(&mut a, |s| s.presence_uncertain = true);
        probe(&mut a, &auth);
        assert!(a.cards.first_mut().pin_cache.get().is_none());
    }
}

#[test]
fn busy_worker_defers_presence_probes() {
    let mut a = agent(false);
    a.card_probes = Some(PROBES);
    a.cards.first_mut().last_presence_probe -= PROBES.without_cached_pin;
    let (entered, release) = hold(&mut a);
    let busy = pending(a.handle_frame(&mut Connection::default(), &frame(&[11])));
    wait(&entered, "a held card session");
    assert_eq!(a.next_presence_probe(), None);
    drop(release);
    let answer = card_answer(&mut a, busy.ticket);
    a.discard(busy.ticket, answer);
    assert!(a.next_presence_probe().unwrap() <= Instant::now());
    for _ in 0..2 {
        a.probe_presence_if_due(Instant::now());
    }
    let card = a.cards.first_mut();
    assert!(card.running.is_some() && card.queue.is_empty());
}

#[test]
fn ecdh_off_curve_peer_fails_before_any_card_command() {
    let mut a = agent(false);
    let peer = key(&mut a, Slot::AUTHENTICATION);
    let key = key(&mut a, Slot::KEY_MANAGEMENT);
    assert_eq!(unlock(&mut a, PIN), OK);
    let ecdh = |peer: &[u8]| {
        let mut body = vec![27];
        for field in [b"ecdh@arekinath.github.io".as_slice(), &key, peer] {
            body.extend((field.len() as u32).to_be_bytes());
            body.extend(field);
        }
        body.extend([0; 4]);
        frame(&body)
    };
    let mut off_curve = peer.clone();
    *off_curve.last_mut().unwrap() ^= 1;
    let before = source(&mut a, |s| s.card.apdu_log().len());
    let reply = done(start(&mut a, &mut Connection::default(), &ecdh(&off_curve)));
    assert_eq!(reply, [0, 0, 0, 1, 28]);
    assert_eq!(source(&mut a, |s| s.card.apdu_log().len()), before);
    // The same request with the real point reaches the card.
    let reply = done(start(&mut a, &mut Connection::default(), &ecdh(&peer)));
    assert_eq!(reply[4], 29);
    assert!(source(&mut a, |s| s.card.apdu_log().len()) > before);
}
