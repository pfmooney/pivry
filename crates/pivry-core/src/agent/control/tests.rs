// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use super::*;
use crate::{
    Arena, ConfirmationMode, Guid, ProtectedSlice, Slot,
    agent::{AgentConfig, Gate, backend::PivAgentBackend, tests::*},
    card::sim::{SharedSim, wait},
    prompt::{
        CardName, ConfirmRequest, Operation, PromptProvider, Reply, SecretReply, SecretRequest,
    },
};
use agent_proto::{
    Request,
    control::{decode_control_reply, encode_control_request_into},
};
use buffers::ByteView;
use piv::test_support::{SimCard, SimKey};
use std::{
    ffi::CString,
    sync::{Arc, Mutex, PoisonError},
};

const A: &str = "0123456789ABCDEF0123456789ABCDEF";
const B: &str = "FEDCBA9876543210FEDCBA9876543210";
const C: &str = "ABCDEF0123456789ABCDEF0123456789";
const BOTH: &str = "0123456789ABCDEF0123456789ABCDEF work none\n\
                    FEDCBA9876543210FEDCBA9876543210 backup none\n";
const LOCAL: &str = "control = \"local\"";

fn guid(hex: &str) -> Guid {
    Guid(crate::decode_hex(hex).unwrap().try_into().unwrap())
}

/// Replace a file by rename, as enroll does, so its inode changes.
fn write(dir: &tempfile::TempDir, name: &str, text: &str) {
    let temp = dir.path().join("new");
    std::fs::write(&temp, text).unwrap();
    std::fs::rename(temp, dir.path().join(name)).unwrap();
}

/// A card with P-256 keys `seeds` in 9A and 9D.
fn sim(hex: &str, seeds: [u8; 2]) -> SharedSim {
    let mut card = SimCard::new();
    card.insert(Slot::AUTHENTICATION, SimKey::p256(seeds[0]));
    card.insert(Slot::KEY_MANAGEMENT, SimKey::p256(seeds[1]));
    SharedSim::new(card, guid(hex))
}

type Fixture = (tempfile::TempDir, Agent, SharedSim, SharedSim);

/// An agent serving `known_cards` = `BOTH` under `config`, over cards
/// `work` (GUID A) and `backup` (GUID B), neither reported present yet.
fn fixture_with(config: &str, backup: SharedSim) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    write(&dir, "agent.toml", config);
    write(&dir, "known_cards", BOTH);
    let path = |name| dir.path().join(name);
    let flags = RunFlags::default();
    let managed = Managed::load(&path("agent.toml"), true, &path("known_cards"), flags);
    let work = sim(A, [1, 2]);
    let (w, b) = (work.clone(), backup.clone());
    let open = move |g| if g == guid(A) { w.open() } else { b.open() };
    let config = AgentConfig::default();
    let agent = Agent::serving(&Arena::new().unwrap(), managed.unwrap(), open, config);
    (dir, agent, work, backup)
}

fn fixture(config: &str) -> Fixture {
    fixture_with(config, sim(B, [3, 4]))
}

/// As [`fixture`], with `work` present in reader `r0`.
fn served(config: &str) -> (tempfile::TempDir, Agent) {
    let (dir, mut agent, ..) = fixture(config);
    report(&mut agent, &[("r0", A)]);
    (dir, agent)
}

/// The reader monitor reports these (reader, card, insertion) present.
fn report_seen(a: &mut Agent, cards: &[(&str, Seen, u16)]) {
    let present = |&(reader, card, insertion): &(&str, Seen, u16)| Present {
        reader: CString::new(reader).unwrap(),
        insertion,
        card,
    };
    let sink = a.reader_sink();
    assert!(sink.report(cards.iter().map(present).collect()));
    let completion = a.completions().take(sink.ticket).unwrap();
    a.discard(sink.ticket, completion);
}

/// The monitor reports these (reader, GUID) present.
fn report(a: &mut Agent, cards: &[(&str, &str)]) {
    let cards: Vec<_> = (cards.iter())
        .map(|(reader, hex)| (*reader, Seen::Guid(guid(hex)), 1))
        .collect();
    report_seen(a, &cards);
}

/// `Ok(text)` when done, `Err(None)` when refused, `Err(Some(text))` when
/// it failed.
type Answer = Result<String, Option<String>>;

fn control_frame(agent: &Agent, request: &ControlRequest<'_>) -> SecretBuffer {
    let mut frame = SecretBuffer::new(&agent.arena, 256).unwrap();
    encode_control_request_into(request, &mut frame).unwrap();
    frame
}

fn unlock_frame(agent: &Agent, card: &[u8], pin: &[u8]) -> SecretBuffer {
    let pin = SecretBuffer::copy_from(&agent.arena, pin).unwrap();
    let pin = ProtectedSlice::full(&pin);
    control_frame(agent, &ControlRequest::Unlock { card, pin })
}

fn answer(reply: &[u8]) -> Answer {
    let text = |t: &[u8]| String::from_utf8_lossy(t).into_owned();
    match decode_control_reply(&reply[4..]).unwrap() {
        ControlReply::Done(t) => Ok(text(t)),
        ControlReply::Failed(t) => Err(Some(text(t))),
        ControlReply::Refused => Err(None),
    }
}

fn control(agent: &mut Agent, c: &mut Connection, request: ControlRequest<'_>) -> Answer {
    let frame = control_frame(agent, &request);
    answer(
        agent
            .handle_protected_frame_with_connection(c, &frame)
            .bytes(),
    )
}

fn local(agent: &mut Agent, request: ControlRequest<'_>) -> Answer {
    control(agent, &mut Connection::default(), request)
}

fn unlock_card(agent: &mut Agent, card: &str, pin: &[u8]) -> Answer {
    let frame = unlock_frame(agent, card.as_bytes(), pin);
    let reply = agent.handle_protected_frame_with_connection(&mut Connection::default(), &frame);
    answer(reply.bytes())
}

fn full_status(agent: &mut Agent) -> Status {
    basic_toml::from_str(&local(agent, ControlRequest::Status).unwrap()).unwrap()
}

/// The note, and each served card's label and flags (present 1, unlocked 2).
fn status(agent: &mut Agent) -> (String, Vec<(String, u8)>) {
    let status = full_status(agent);
    let flags = |c: &CardStatus| match c.state {
        CardState::Absent => Some(0),
        CardState::Locked => Some(1),
        CardState::Unlocked => Some(3),
        CardState::Unserved(_) => None,
    };
    let served = status.cards.iter().filter_map(|c| Some((c, flags(c)?)));
    (
        status.note,
        served.map(|(c, flags)| (c.label.clone(), flags)).collect(),
    )
}

fn listed(agent: &mut Agent) -> Vec<u8> {
    agent.handle(Request::Identities).bytes().to_vec()
}

/// The comments of an identities answer.
fn comments(reply: &[u8]) -> Vec<String> {
    let mut rest = &reply[9..];
    let mut field = || {
        let len = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
        let value = rest[4..4 + len].to_vec();
        rest = &rest[4 + len..];
        value
    };
    let count = u32::from_be_bytes(reply[5..9].try_into().unwrap());
    (0..count)
        .map(|_| {
            field();
            String::from_utf8(field()).unwrap()
        })
        .collect()
}

/// `slot`'s key on `sim`, read without the agent.
fn key_of(sim: &SharedSim, slot: Slot) -> Vec<u8> {
    let ids = PivAgentBackend::new(sim.clone())
        .identities()
        .unwrap()
        .to_vec();
    sim.lock().reconnect = true;
    ids.iter()
        .find(|id| id.slot == slot)
        .unwrap()
        .key_blob
        .clone()
}

fn signs_on(sim: &SharedSim) -> usize {
    let log = sim.lock().card.apdu_log().to_vec();
    log.iter().filter(|&&(ins, ..)| ins == 0x87).count()
}

/// Each later session on `sim` reports, then waits until released.
fn hold_sim(sim: &SharedSim) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
    let ((entered, held), (release, released)) =
        (std::sync::mpsc::channel(), std::sync::mpsc::channel());
    sim.lock().hold = Some((entered, released));
    (held, release)
}

fn query_lists_control(agent: &mut Agent, c: &mut Connection) -> bool {
    let reply = agent.handle_protected_frame_with_connection(c, &frame(b"\x1b\0\0\0\x05query"));
    let status = b"status@pivry.org";
    reply.bytes().windows(status.len()).any(|w| w == status)
}

/// What `f` logs on this thread.
fn captured(f: impl FnOnce()) -> String {
    #[derive(Clone)]
    struct Capture(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    static SERIAL: Mutex<()> = Mutex::new(());
    let _serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    let writer = Capture(Arc::default());
    let output = writer.0.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .without_time()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, f);
    String::from_utf8(output.lock().unwrap().clone()).unwrap()
}

#[test]
fn control_extensions_follow_the_policy_and_binding() {
    let (dir, mut a) = served(LOCAL);
    let mut forwarded = Connection {
        binding: Binding::Forwarding,
        ..Connection::default()
    };
    let mut denied = Connection {
        denied: true,
        ..Connection::default()
    };
    assert!(local(&mut a, ControlRequest::Status).is_ok());
    assert!(query_lists_control(&mut a, &mut Connection::default()));
    for connection in [&mut forwarded, &mut denied] {
        assert_eq!(
            control(&mut a, connection, ControlRequest::Status),
            Err(None)
        );
        assert!(!query_lists_control(&mut a, connection));
    }
    write(&dir, "agent.toml", "control = \"any\"");
    assert_eq!(local(&mut a, ControlRequest::Reload), Ok(String::new()));
    assert!(control(&mut a, &mut forwarded, ControlRequest::Status).is_ok());
    if cfg!(target_os = "linux") {
        write(&dir, "agent.toml", "control = \"pivry\"");
        assert!(local(&mut a, ControlRequest::Reload).is_ok());
        assert_eq!(local(&mut a, ControlRequest::Status), Err(None));
        let mut same = Connection::default().with_exe(Ok(()));
        assert!(control(&mut a, &mut same, ControlRequest::Status).is_ok());
        assert!(query_lists_control(&mut a, &mut same));
        let mut upgraded = Connection::default().with_exe(Err(Refusal::Replaced));
        let reply = control(&mut a, &mut upgraded, ControlRequest::Status);
        assert_eq!(reply, Err(Some(peer::REPLACED.into())));
        assert!(!query_lists_control(&mut a, &mut upgraded));
    }
    // Without agent.toml the names are unknown, as in pivy.
    let mut plain = agent(false);
    let frame = control_frame(&plain, &ControlRequest::Status);
    let reply = plain.handle_protected_frame_with_connection(&mut Connection::default(), &frame);
    assert_eq!(reply.bytes(), FAIL);
}

#[test]
fn unlock_names_the_card_and_keeps_the_retry_floor() {
    let (_dir, mut a) = served(LOCAL);
    for (card, pin, error) in [
        ("backup", PIN, "backup is not present"),
        ("nope", PIN, "no enrolled card"),
        ("work", b"12", "4 to 8"),
    ] {
        let reply = unlock_card(&mut a, card, pin).unwrap_err().unwrap();
        assert!(reply.contains(error), "{card}: {reply}");
    }
    assert_eq!(retries(&mut a), 3, "no PIN reached the card");
    assert_eq!(unlock_card(&mut a, "work", PIN), Ok(String::new()));
    assert_eq!(status(&mut a).1, [("work".into(), 3), ("backup".into(), 0)]);
    assert!(local(&mut a, ControlRequest::Lock { card: b"backup" }).is_ok());
    assert_eq!(status(&mut a).1[0].1, 3);
    assert!(local(&mut a, ControlRequest::Lock { card: b"" }).is_ok());
    assert_eq!(status(&mut a).1[0].1, 1);
    for left in [2, 1] {
        assert!(unlock_card(&mut a, "0123", b"000000").is_err());
        assert_eq!(retries(&mut a), left);
    }
    let floor = unlock_card(&mut a, "work", PIN).unwrap_err().unwrap();
    assert!(floor.contains("at most one PIN attempt"), "{floor}");
    assert_eq!(retries(&mut a), 1);
}

#[test]
fn trust_changes_retire_the_card_and_fail_closed() {
    let (dir, mut a) = served(LOCAL);
    assert!(unlock_card(&mut a, "work", PIN).is_ok());
    write(&dir, "known_cards", "garbage\n");
    let (note, cards) = status(&mut a);
    assert!(
        note.contains("known_cards: line 1") && cards.is_empty(),
        "{note}"
    );
    assert!(comments(&listed(&mut a)).is_empty());
    write(&dir, "known_cards", BOTH);
    assert_identities(&listed(&mut a), 1);
    assert_eq!(status(&mut a).1[0].1, 1, "the PIN stays dropped");
    // An insecure file counts as unreadable.
    use std::os::unix::fs::PermissionsExt;
    let path = dir.path().join("known_cards");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert!(comments(&listed(&mut a)).is_empty());
    assert!(status(&mut a).0.contains("writable by others"));
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    // A revoked card is no longer served, here or anywhere else.
    assert!(unlock_card(&mut a, "work", PIN).is_ok());
    write(&dir, "known_cards", &format!("@revoked {BOTH}"));
    assert!(comments(&listed(&mut a)).is_empty());
    assert_eq!(status(&mut a).1, [("backup".into(), 0)]);
    let present = full_status(&mut a).cards.pop().unwrap();
    assert_eq!(
        (present.label.as_str(), present.state),
        ("work", CardState::Unserved("revoked, refused".into()))
    );
}

#[test]
fn trust_read_retries_a_replacement_between_load_and_stamp() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("known_cards");
    write(&dir, "known_cards", BOTH);
    let mut reads = 0;
    let (stamp, trust) = read_trust_with(&path, || {
        let cards = known_cards::load(&path).map_err(|e| e.to_string())?;
        reads += 1;
        if reads == 1 {
            write(&dir, "known_cards", "");
        }
        Ok(cards)
    });
    assert!(reads >= 2);
    assert!(trust.unwrap().active_entries().next().is_none());
    assert_eq!(stamp, super::stamp(&path));
}

#[test]
fn reload_keeps_the_old_config_but_applies_trust() {
    let (dir, mut a) = served("control = \"local\"\n[defaults]\nslots = \"9a,9d\"");
    assert!(unlock_card(&mut a, "work", PIN).is_ok());
    for (config, error) in [
        ("slots = 1", "unknown field"),
        ("state_dir = \"/elsewhere\"", "state_dir cannot change"),
        ("[card.nosuch]", "not enrolled, or revoked: nosuch"),
    ] {
        write(&dir, "agent.toml", &format!("{LOCAL}\n{config}"));
        let reply = local(&mut a, ControlRequest::Reload).unwrap_err().unwrap();
        assert!(
            reply.contains(error) && reply.contains("previous config"),
            "{reply}"
        );
        assert_identities(&listed(&mut a), 2);
    }
    // Retiring another card leaves this one's PIN.
    write(&dir, "agent.toml", LOCAL);
    write(&dir, "known_cards", &BOTH[..BOTH.find('\n').unwrap() + 1]);
    assert_eq!(
        local(&mut a, ControlRequest::Reload),
        Ok("retired: backup".into())
    );
    assert_identities(&listed(&mut a), 1);
    assert_eq!(status(&mut a).1, [("work".into(), 3)]);
}

#[test]
fn a_card_retired_mid_job_never_answers() {
    let (dir, mut a) = served(LOCAL);
    let (entered, release) = hold(&mut a);
    let frame = unlock_frame(&a, b"work", PIN);
    let mut connection = Connection::default();
    let job = pending(a.handle_frame(&mut connection, &frame));
    wait(&entered, "a held card session");
    write(&dir, "known_cards", "");
    assert_eq!(a.recheck_trust(), ["work", "backup"]);
    // The retired job stays running until it answers, so nothing else
    // reaches its worker's one-job mailbox; the card takes no new job.
    let card = a.cards.first_mut();
    assert!(card.retired && card.running.as_ref().map(|r| r.ticket) == Some(job.ticket));
    assert!(comments(&listed(&mut a)).is_empty());
    assert!(a.cards.first_mut().queue.is_empty());
    drop(release);
    let completion = card_answer(&mut a, job.ticket);
    let reply = done(a.resume(&mut connection, &frame, job, completion));
    assert!(answer(&reply).is_err());
    assert!(a.cards.is_empty(), "the retired card went with its reply");
}

#[test]
fn a_reload_fails_requests_authorized_under_the_old_policy() {
    let reload = |dir: &tempfile::TempDir, a: &mut Agent, config: &str| {
        write(dir, "agent.toml", &format!("{LOCAL}\n{config}"));
        assert_eq!(local(a, ControlRequest::Reload), Ok(String::new()));
    };
    let prompted = |config: &str, change: &str| {
        let config = format!("cards = [\"work\", \"backup\"]\n{config}");
        let (dir, mut a) = served(&format!("{LOCAL}\n{config}"));
        report(&mut a, &[("r0", A), ("r1", B)]);
        assert_identities(&listed(&mut a), 2);
        let auth = key(&mut a, Slot::AUTHENTICATION);
        let prompts = Deferred::install(&mut a, true);
        let (signing, mut c) = (sign_frame(&auth), Connection::default());
        let prompted = pending(start(&mut a, &mut c, &signing));
        reload(&dir, &mut a, &format!("{config}\n{change}"));
        type_into(prompts.secret(), PIN);
        let reply = done(next(&mut a, &mut c, &signing, prompted));
        assert_eq!(prompts.held(), (0, 0));
        (signed(&reply, &auth), retries(&mut a))
    };
    // A PIN prompted under confirm = "never" does not skip a confirmation
    // a reload now requires.
    let none = "[defaults]\npin_cache = \"disabled\"";
    let always = "[card.work]\nconfirm = \"always\"";
    assert_eq!(
        prompted(none, always),
        (false, 3),
        "no PIN reached the card"
    );
    // Another card's policy is not this card's.
    let backup = "[card.backup]\nconfirm = \"always\"";
    assert_eq!(prompted(none, backup), (true, 3));

    // A key job queued behind another runs only under the policy it
    // passed: here the reload drops its slot.
    let (dir, mut a) = served(LOCAL);
    let auth = key(&mut a, Slot::AUTHENTICATION); // listed, so the resolve runs no session
    let (signing, mut c) = (sign_frame(&auth), Connection::default());
    assert!(unlock_card(&mut a, "work", PIN).is_ok());
    let (entered, release) = hold(&mut a);
    let (listing, mut busy) = (frame(&[11]), Connection::default());
    let resolve = pending(a.handle_frame(&mut c, &signing));
    let running = pending(a.handle_frame(&mut busy, &listing));
    let completion = card_answer(&mut a, resolve.ticket);
    let queued = a.resume(&mut c, &signing, resolve, completion);
    wait(&entered, "a held card session");
    reload(&dir, &mut a, "[defaults]\nslots = \"9c\"");
    drop(release);
    let completion = card_answer(&mut a, running.ticket);
    a.discard(running.ticket, completion);
    assert_eq!(done(drive(&mut a, &mut c, &signing, queued)), FAIL);
}

/// Records the card each prompt names; approves and offers no PIN.
#[derive(Default)]
struct Naming(Mutex<Vec<Option<CardName>>>);
impl PromptProvider for Naming {
    fn secret(&self, req: SecretRequest, reply: SecretReply) {
        self.0.lock().unwrap().push(req.card);
        reply.fail(crate::prompt::PromptError::Unavailable);
    }
    fn confirm(&self, req: ConfirmRequest, reply: Reply<Result<(), crate::prompt::PromptError>>) {
        self.0.lock().unwrap().push(req.card);
        reply.send(Ok(()));
    }
}

const PEER: crate::agent::PeerIdentity = crate::agent::PeerIdentity {
    uid: 501,
    pid: 1234,
};

/// The cards prompts name for a 9A, 9A and 9D confirmation in turn.
fn prompted(a: &mut Agent) -> Vec<Option<CardName>> {
    let naming = Arc::new(Naming::default());
    a.set_prompts(naming.clone());
    a.set_confirmation(ConfirmationMode::Cached);
    let mut connection = Connection::with_peer(Some(PEER));
    for slot in [
        Slot::AUTHENTICATION,
        Slot::AUTHENTICATION,
        Slot::KEY_MANAGEMENT,
    ] {
        let id = a.cards.first();
        let gate = a.confirm_gate(&mut connection, id, slot, Operation::Sign, None);
        assert!(matches!(gate, Gate::Pass(())));
    }
    std::mem::take(&mut *naming.0.lock().unwrap())
}

#[test]
fn cached_confirmation_covers_one_card_and_slot() {
    let (_dir, mut a) = served(LOCAL);
    assert_identities(&listed(&mut a), 1);
    let work = Some(CardName {
        label: "work".into(),
        serial: Some(12345678),
    });
    assert_eq!(prompted(&mut a), [work.clone(), work]);
    // An agent without agent.toml keys by peer alone, as pivy does.
    let mut plain = agent(false);
    assert_eq!(prompted(&mut plain), [None]);
}

#[test]
fn a_targeted_lock_beats_an_unlock_in_flight() {
    let (_dir, mut a) = served(LOCAL);
    let (entered, release) = hold(&mut a);
    let frame = unlock_frame(&a, b"work", PIN);
    let mut connection = Connection::default();
    let job = pending(a.handle_frame(&mut connection, &frame));
    wait(&entered, "a held card session");
    let lock = ControlRequest::Lock { card: b"work" };
    assert_eq!(local(&mut a, lock), Ok(String::new()));
    drop(release);
    let completion = card_answer(&mut a, job.ticket);
    let reply = done(a.resume(&mut connection, &frame, job, completion));
    assert_eq!(answer(&reply), Ok(String::new()), "verified, not cached");
    assert!(a.cards.first_mut().pin_cache.get().is_none());
}

#[test]
fn reload_refuses_a_config_it_cannot_check() {
    let (dir, mut a) = served(LOCAL);
    write(&dir, "known_cards", "garbage\n");
    write(
        &dir,
        "agent.toml",
        &format!("{LOCAL}\ncards = [\"nosuch\"]"),
    );
    let reply = local(&mut a, ControlRequest::Reload).unwrap_err().unwrap();
    assert!(reply.contains("cannot check the cards"), "{reply}");
    // Once known_cards is repaired, the previous config still serves.
    write(&dir, "known_cards", BOTH);
    assert_identities(&listed(&mut a), 1);
}

#[test]
fn an_unresolved_config_name_shows_in_status_only() {
    // A prefix of work's GUID; it stops matching when work is forgotten.
    let (dir, mut a) = served("control = \"local\"\n[card.0123]");
    write(&dir, "known_cards", &BOTH[BOTH.find('\n').unwrap() + 1..]);
    let (note, cards) = status(&mut a);
    assert_eq!(note, "not enrolled, or revoked: 0123");
    assert!(cards.is_empty(), "the sections name the served set");
}

#[test]
fn a_prompt_for_one_card_never_signs_on_another() {
    let config = "control = \"local\"\n[defaults]\nconfirm = \"always\"\npin_cache = \"disabled\"";
    let (_dir, mut a, work, backup) = fixture_with(config, sim(B, [1, 4]));
    report(&mut a, &[("r0", A)]);
    let auth = key_of(&work, Slot::AUTHENTICATION);
    assert_identities(&listed(&mut a), 1);
    let prompts = Deferred::install(&mut a, true);
    let (signing, mut c) = (sign_frame(&auth), Connection::default());
    let confirming = pending(start(&mut a, &mut c, &signing));
    // work leaves and backup, holding the same key, arrives.
    report(&mut a, &[("r0", B)]);
    prompts.confirm().send(Ok(()));
    assert_eq!(done(next(&mut a, &mut c, &signing, confirming)), FAIL);
    assert_eq!(prompts.held(), (0, 0));
    assert_eq!(
        (signs_on(&backup), backup.lock().card.pin_retries()),
        (0, 3)
    );
}

#[test]
fn retiring_a_card_fails_only_its_own_running_job() {
    let (dir, mut a, _work, backup) = fixture(LOCAL);
    report(&mut a, &[("r0", A), ("r1", B)]);
    let unlocking = |a: &mut Agent, retire: &str| {
        let (entered, release) = hold_sim(&backup);
        let (frame, mut c) = (unlock_frame(a, b"backup", PIN), Connection::default());
        let job = pending(a.handle_frame(&mut c, &frame));
        wait(&entered, "a held card session");
        write(&dir, "known_cards", retire);
        assert_eq!(a.recheck_trust().len(), 1);
        drop(release);
        let completion = card_answer(a, job.ticket);
        answer(&done(a.resume(&mut c, &frame, job, completion)))
    };
    // work retires while backup's unlock runs: backup's job stands.
    let backup_only = &BOTH[BOTH.find('\n').unwrap() + 1..];
    assert_eq!(unlocking(&mut a, backup_only), Ok(String::new()));
    assert_eq!(status(&mut a).1, [("backup".into(), 3)]);
    // backup retires while its own unlock runs: that one fails.
    assert!(unlocking(&mut a, "").is_err());
}

#[test]
fn a_re_enrolled_card_starts_afresh() {
    let (dir, mut a) = served(LOCAL);
    let auth = key(&mut a, Slot::AUTHENTICATION);
    let (entered, release) = hold(&mut a);
    let (frame, mut c) = (unlock_frame(&a, b"work", PIN), Connection::default());
    let job = pending(a.handle_frame(&mut c, &frame));
    wait(&entered, "a held card session");
    // work is enrolled again under its GUID, with a 9E key now.
    let key = ssh_key::PublicKey::from_bytes(&auth).unwrap();
    let backup = &BOTH[BOTH.find('\n').unwrap() + 1..];
    let entry = format!("{A} work {}\n{backup}", key.to_openssh().unwrap());
    write(&dir, "known_cards", &entry);
    assert_eq!(a.recheck_trust(), ["work"]);
    // A new worker serves it at once.
    let work = &full_status(&mut a).cards[0];
    assert!(work.state == CardState::Locked, "{work:?}");
    drop(release);
    let completion = card_answer(&mut a, job.ticket);
    assert!(answer(&done(a.resume(&mut c, &frame, job, completion))).is_err());
    assert_eq!(status(&mut a).1[0], ("work".into(), 1), "not adopted");
}

#[test]
fn a_retired_identity_loses_its_cached_approval() {
    let (dir, mut a) = served("control = \"local\"\n[defaults]\nconfirm = \"cached\"");
    assert_identities(&listed(&mut a), 1);
    let naming = Arc::new(Naming::default());
    a.set_prompts(naming.clone());
    let mut connection = Connection::with_peer(Some(PEER));
    let mut confirm = |a: &mut Agent| {
        let gate = a.confirm_gate(
            &mut connection,
            a.cards.first(),
            Slot::AUTHENTICATION,
            Operation::Sign,
            None,
        );
        assert!(matches!(gate, Gate::Pass(())));
        naming.0.lock().unwrap().len()
    };
    assert_eq!((confirm(&mut a), confirm(&mut a)), (1, 1), "cached");
    // work is enrolled again under its GUID, with a 9E key now.
    let key = ssh_key::PublicKey::from_bytes(&key(&mut a, Slot::AUTHENTICATION));
    let key = key.unwrap().to_openssh().unwrap();
    let backup = &BOTH[BOTH.find('\n').unwrap() + 1..];
    write(&dir, "known_cards", &format!("{A} work {key}\n{backup}"));
    assert_eq!(a.recheck_trust(), ["work"]);
    assert_eq!(confirm(&mut a), 2, "prompted again");
}

#[test]
fn cards_are_listed_in_config_order_and_signs_routed() {
    let config = "control = \"local\"\ncards = [\"backup\", \"work\"]\n[defaults]\nslots = \"9a\"";
    let (_dir, mut a, work, backup) = fixture(config);
    report(&mut a, &[("r0", A)]);
    assert_eq!(comments(&listed(&mut a)), ["work/9a"]);
    report(&mut a, &[("r0", A), ("r1", B)]);
    assert_eq!(comments(&listed(&mut a)), ["backup/9a", "work/9a"]);
    a.set_prompts(Scripted::new(|| Ok(b"123456"), || Ok(())));
    for (sim, other, before) in [(&backup, &work, 0), (&work, &backup, 1)] {
        let key = key_of(sim, Slot::AUTHENTICATION);
        assert!(signed(&sign(&mut a, &key), &key));
        assert_eq!((signs_on(sim), signs_on(other)), (1, before));
    }
}

#[test]
fn a_known_key_routes_without_a_prior_identities_request() {
    let (_dir, mut a, work, backup) = fixture(LOCAL);
    let key = key_of(&backup, Slot::AUTHENTICATION);
    report(&mut a, &[("r0", A), ("r1", B)]);
    a.set_prompts(Scripted::new(|| Ok(b"123456"), || Ok(())));
    assert!(signed(&sign(&mut a, &key), &key));
    assert_eq!((signs_on(&work), signs_on(&backup)), (0, 1));
}

#[test]
fn a_failed_listing_does_not_block_a_known_key_on_another_card() {
    let (_dir, mut a, work, backup) = fixture(LOCAL);
    let key = key_of(&work, Slot::AUTHENTICATION);
    backup.lock().present = false;
    report(&mut a, &[("r0", A), ("r1", B)]);
    a.set_prompts(Scripted::new(|| Ok(b"123456"), || Ok(())));
    assert!(signed(&sign(&mut a, &key), &key));
    assert!(signed(&sign(&mut a, &key), &key));
    assert_eq!(signs_on(&work), 2);
}

#[test]
fn a_listing_started_mid_route_does_not_hide_the_holder() {
    let (_dir, mut a, work, backup) = fixture(LOCAL);
    let key = key_of(&work, Slot::AUTHENTICATION);
    report(&mut a, &[("r0", A), ("r1", B)]);
    a.set_prompts(Scripted::new(|| Ok(b"123456"), || Ok(())));
    // A sign's routing listing has work's part; backup's is held.
    let (entered, release) = hold_sim(&backup);
    let (signing, mut signer) = (sign_frame(&key), Connection::default());
    let routing = pending(a.handle_frame(&mut signer, &signing));
    wait(&entered, "backup's routing listing");
    let work_id = a.cards.live(guid(A)).unwrap();
    let parts = &a.listings[&routing.ticket];
    let part = parts.iter().find(|job| job.1 == work_id).unwrap().0;
    let answer = card_answer(&mut a, part);
    a.discard(part, answer);
    // Another client's listing starts on both cards before the sign resumes.
    let (listing, mut lister) = (frame(&[11]), Connection::default());
    let listed = pending(a.handle_frame(&mut lister, &listing));
    drop(release);
    let answer = card_answer(&mut a, routing.ticket);
    let routed = a.resume(&mut signer, &signing, routing, answer);
    let answer = card_answer(&mut a, listed.ticket);
    done(a.resume(&mut lister, &listing, listed, answer));
    let reply = done(drive(&mut a, &mut signer, &signing, routed));
    assert!(signed(&reply, &key));
    assert_eq!((signs_on(&work), signs_on(&backup)), (1, 0));
}

#[test]
fn a_key_in_a_hidden_slot_does_not_hide_the_exposed_copy() {
    let (_dir, mut a, work, backup) = fixture_with(LOCAL, sim(B, [3, 1]));
    report(&mut a, &[("r0", A), ("r1", B)]);
    assert_eq!(comments(&listed(&mut a)), ["work/9a", "backup/9a"]);
    a.set_prompts(Scripted::new(|| Ok(b"123456"), || Ok(())));
    let key = key_of(&work, Slot::AUTHENTICATION);
    assert!(signed(&sign(&mut a, &key), &key));
    assert_eq!((signs_on(&work), signs_on(&backup)), (1, 0));
}

#[test]
fn a_key_in_a_hidden_slot_of_the_same_card_uses_its_exposed_slot() {
    let config = "control = \"local\"\n[card.work]\nslots = \"9d\"\nallow_9d = true";
    let (_dir, mut a, work, ..) = fixture(config);
    work.lock()
        .card
        .insert(Slot::KEY_MANAGEMENT, SimKey::p256(1));
    report(&mut a, &[("r0", A)]);
    let key = key_of(&work, Slot::KEY_MANAGEMENT);
    assert_eq!(comments(&listed(&mut a)), ["work/9d"]);
    a.set_prompts(Scripted::new(|| Ok(b"123456"), || Ok(())));
    assert!(signed(&sign(&mut a, &key), &key));
}

#[test]
fn no_present_card_returns_an_empty_identities_list() {
    let (_dir, mut a, ..) = fixture(LOCAL);
    assert_eq!(comments(&listed(&mut a)), Vec::<String>::new());
}

#[test]
fn a_key_on_two_present_cards_is_neither_offered_nor_used() {
    let config = "control = \"local\"\n[defaults]\nslots = \"9a,9d\"\nallow_9d = true";
    let (_dir, mut a, work, backup) = fixture_with(config, sim(B, [1, 4]));
    report(&mut a, &[("r0", A), ("r1", B)]);
    let mut reply = Vec::new();
    let log = captured(|| reply = listed(&mut a));
    assert_eq!(comments(&reply), ["work/9d", "backup/9d"]);
    assert!(log.contains("cards=work, backup"), "{log}");
    a.set_prompts(Scripted::new(|| Ok(b"123456"), || Ok(())));
    let shared = key_of(&work, Slot::AUTHENTICATION);
    let log = captured(|| assert_eq!(sign(&mut a, &shared), FAIL));
    assert!(log.contains("cards=work, backup"), "{log}");
    assert_eq!((signs_on(&work), signs_on(&backup)), (0, 0));
    assert!(!log.contains(A) && !log.contains(B) && !log.contains("r1"));
    // Once backup leaves, work alone holds it.
    report(&mut a, &[("r0", A)]);
    assert!(signed(&sign(&mut a, &shared), &shared));
}

#[test]
fn plain_unlock_needs_exactly_one_locked_card_and_lock_locks_all() {
    let (_dir, mut a, _work, backup) = fixture(LOCAL);
    report(&mut a, &[("r0", A), ("r1", B)]);
    let retries = |a: &mut Agent| (retries(a), backup.lock().card.pin_retries());
    assert_eq!(unlock(&mut a, b"000000"), FAIL);
    assert_eq!(retries(&mut a), (3, 3), "two locked cards: no PIN sent");
    assert!(unlock_card(&mut a, "backup", PIN).is_ok());
    assert_eq!(unlock(&mut a, b""), OK, "backup alone is unlocked");
    assert_eq!(unlock(&mut a, PIN), OK);
    assert_eq!(status(&mut a).1, [("work".into(), 3), ("backup".into(), 3)]);
    assert_eq!(unlock(&mut a, b""), FAIL, "two unlocked cards");
    // ssh-add -x locks every card, including a PIN being verified.
    let (entered, release) = hold_sim(&backup);
    let (frame, mut c) = (unlock_frame(&a, b"backup", PIN), Connection::default());
    let job = pending(a.handle_frame(&mut c, &frame));
    wait(&entered, "a held card session");
    assert_eq!(a.handle(Request::RemoveAll).bytes(), OK);
    drop(release);
    let completion = card_answer(&mut a, job.ticket);
    assert!(answer(&done(a.resume(&mut c, &frame, job, completion))).is_ok());
    assert_eq!(status(&mut a).1, [("work".into(), 1), ("backup".into(), 1)]);
    // A lone present card takes a plain unlock even when already unlocked.
    report(&mut a, &[("r1", B)]);
    assert_eq!(unlock(&mut a, PIN), OK);
    assert_eq!(unlock(&mut a, PIN), OK, "again, while unlocked");
}

#[test]
fn a_targeted_lock_spares_other_cards() {
    let (_dir, mut a, _work, backup) = fixture(LOCAL);
    report(&mut a, &[("r0", A), ("r1", B)]);
    assert!(unlock_card(&mut a, "work", PIN).is_ok());
    let (entered, release) = hold_sim(&backup);
    let (frame, mut c) = (unlock_frame(&a, b"backup", PIN), Connection::default());
    let job = pending(a.handle_frame(&mut c, &frame));
    wait(&entered, "a held card session");
    // A stuck card stalls only its own requests.
    assert!(unlock_card(&mut a, "work", PIN).is_ok());
    assert!(local(&mut a, ControlRequest::Lock { card: b"work" }).is_ok());
    drop(release);
    let completion = card_answer(&mut a, job.ticket);
    assert!(answer(&done(a.resume(&mut c, &frame, job, completion))).is_ok());
    assert_eq!(status(&mut a).1, [("work".into(), 1), ("backup".into(), 3)]);
}

#[test]
fn removal_drops_the_pin_and_reinsertion_serves_afresh() {
    let (_dir, mut a, ..) = fixture(LOCAL);
    report(&mut a, &[("r0", A)]);
    assert!(unlock_card(&mut a, "work", PIN).is_ok());
    report(&mut a, &[("r1", B)]);
    assert_eq!(status(&mut a).1, [("work".into(), 0), ("backup".into(), 1)]);
    assert_identities(&listed(&mut a), 1);
    report(&mut a, &[("r2", A), ("r1", B)]);
    assert_eq!(status(&mut a).1, [("work".into(), 1), ("backup".into(), 1)]);
    assert_eq!(comments(&listed(&mut a)), ["work/9a", "backup/9a"]);
    // A card claimed by two readers is used in neither.
    assert!(unlock_card(&mut a, "work", PIN).is_ok());
    report(&mut a, &[("r0", A), ("r2", A), ("r1", B)]);
    assert_eq!(status(&mut a).1[0], ("work".into(), 0));
    assert_eq!(comments(&listed(&mut a)), ["backup/9a"]);
}

#[test]
fn reinsertion_in_the_same_reader_clears_the_cached_pin() {
    let (_dir, mut a, ..) = fixture(LOCAL);
    report_seen(&mut a, &[("r0", Seen::Guid(guid(A)), 1)]);
    assert!(unlock_card(&mut a, "work", PIN).is_ok());
    assert_eq!(status(&mut a).1[0], ("work".into(), 3));
    let old_id = a.cards.live(guid(A)).unwrap();
    let old_generation = a.cards[old_id].generation;
    report_seen(&mut a, &[("r0", Seen::Guid(guid(A)), 2)]);
    assert_eq!(status(&mut a).1[0], ("work".into(), 1));
    assert_ne!(a.cards.live(guid(A)).unwrap(), old_id);
    assert!(a.cards.by_generation(old_generation).is_none());
    assert!(unlock_card(&mut a, "work", PIN).is_ok());
}

#[test]
fn reinsertion_retires_a_running_job_and_uses_a_fresh_worker() {
    let (_dir, mut a, work, ..) = fixture(LOCAL);
    report_seen(&mut a, &[("r0", Seen::Guid(guid(A)), 1)]);
    let (entered, release) = hold_sim(&work);
    let frame = unlock_frame(&a, b"work", PIN);
    let mut connection = Connection::default();
    let job = pending(a.handle_frame(&mut connection, &frame));
    wait(&entered, "the old card worker");
    let old_id = a.cards.live(guid(A)).unwrap();
    report_seen(&mut a, &[("r0", Seen::Guid(guid(A)), 2)]);
    assert!(a.cards[old_id].retired);
    assert_ne!(a.cards.live(guid(A)).unwrap(), old_id);
    drop(release);
    let completion = card_answer(&mut a, job.ticket);
    let reply = done(a.resume(&mut connection, &frame, job, completion));
    assert!(answer(&reply).is_err());
    assert!(unlock_card(&mut a, "work", PIN).is_ok());
}

#[test]
fn a_completed_listing_omits_a_card_retired_before_delivery() {
    let (_dir, mut a, work, ..) = fixture(LOCAL);
    report(&mut a, &[("r0", A)]);
    let (listing, mut listing_connection) = (frame(&[11]), Connection::default());
    let listed = pending(a.handle_frame(&mut listing_connection, &listing));
    let listing_answer = card_answer(&mut a, listed.ticket);

    let (entered, release) = hold_sim(&work);
    let (unlocking, mut unlock_connection) =
        (unlock_frame(&a, b"work", PIN), Connection::default());
    let job = pending(a.handle_frame(&mut unlock_connection, &unlocking));
    wait(&entered, "a held card session");
    report(&mut a, &[]);
    assert!(a.cards.values().any(|card| card.retired));

    let reply = done(a.resume(&mut listing_connection, &listing, listed, listing_answer));
    assert!(comments(reply.bytes()).is_empty());
    drop(release);
    let job_answer = card_answer(&mut a, job.ticket);
    let reply = done(a.resume(&mut unlock_connection, &unlocking, job, job_answer));
    assert!(answer(&reply).is_err());
}

#[test]
fn unknown_cards_are_logged_once_per_insertion_and_shown() {
    let (dir, mut a) = served(LOCAL);
    write(
        &dir,
        "known_cards",
        &format!("{BOTH}@revoked {B} old none\n"),
    );
    let cards = |insertion| {
        [
            ("r0", Seen::Guid(guid(A)), 1),
            ("reader one", Seen::Guid(guid(C)), insertion),
            ("r2", Seen::Unreadable, 1),
        ]
    };
    let log = captured(|| report_seen(&mut a, &cards(1)));
    assert!(
        log.contains("unknown card; run `pivry agent enroll LABEL`"),
        "{log}"
    );
    assert!(log.contains("card unreadable, not served"), "{log}");
    for secret in [C, &C[..8], "reader one", A] {
        assert!(!log.contains(secret), "{log}");
    }
    let log = captured(|| report_seen(&mut a, &cards(1)));
    assert!(!log.contains("unknown card"), "the same insertion: {log}");
    let log = captured(|| report_seen(&mut a, &cards(2)));
    assert!(log.contains("unknown card"), "inserted again: {log}");
    let status = full_status(&mut a);
    let shown: Vec<_> = (status.cards.iter())
        .map(|c| (c.guid.as_str(), &c.state))
        .collect();
    let unserved = |why: &str| CardState::Unserved(why.into());
    assert_eq!(
        shown,
        [
            (A, &CardState::Locked),
            (B, &CardState::Absent),
            (&C[..8], &unserved(UNKNOWN)),
            ("", &unserved("unreadable, not served")),
        ]
    );
    // The unreadable card does not stop the readable one.
    assert_identities(&listed(&mut a), 1);
}
