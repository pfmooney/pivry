// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#![cfg(unix)]

use buffers::ByteView;
use piv::{
    Session, Slot,
    test_support::{SimCard, SimKey},
};
use pivry::{
    Agent, Arena, ConfirmationMode, Connection, Error, SecretBuffer,
    agent::socket::{Stopper, serve_until_ready},
    card::{CardSource, NoCard},
    prompt::{ConfirmRequest, PromptError, PromptProvider, Reply, SecretReply, SecretRequest},
};
use std::io::{
    ErrorKind::{BrokenPipe, ConnectionReset, NotConnected},
    Read, Write,
};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

fn run(input: &[u8]) -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("agent.sock");
    let stop = Stopper::new();
    let worker_stop = stop.clone();
    let worker_path = path.clone();
    let (ready, started) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        let agent = Agent::new(
            &Arena::new().unwrap(),
            NoCard,
            pivry::AgentConfig::default(),
        );
        serve_until_ready(&worker_path, agent, &worker_stop, || {
            ready.send(()).unwrap()
        })
        .unwrap();
    });
    started.recv_timeout(Duration::from_secs(2)).unwrap();
    let mut client = UnixStream::connect(&path).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    // The server may close first; the client then sees EPIPE/ECONNRESET on
    // write, ENOTCONN on shutdown (macOS) or ECONNRESET on read (Linux).
    for chunk in input.chunks(2) {
        if let Err(error) = client.write_all(chunk) {
            assert!(matches!(error.kind(), BrokenPipe | ConnectionReset));
            break;
        }
    }
    if let Err(error) = client.shutdown(std::net::Shutdown::Write) {
        assert_eq!(error.kind(), NotConnected);
    }
    let mut result = Vec::new();
    if let Err(error) = client.read_to_end(&mut result) {
        assert_eq!(error.kind(), ConnectionReset);
    }
    stop.stop();
    worker.join().unwrap();
    result
}

#[test]
fn split_coalesced_and_malformed_bodies() {
    let mut input = Vec::new();
    input.extend_from_slice(&[0, 0, 0, 1, 11]);
    input.extend_from_slice(&[0, 0, 0, 1, 13]);
    input.extend_from_slice(&[0, 0, 0, 1, 19]);
    assert_eq!(run(&input), [0, 0, 0, 1, 5, 0, 0, 0, 1, 5, 0, 0, 0, 1, 6,]);
}

#[test]
fn invalid_lengths_close_without_response() {
    for header in [[0, 0, 0, 0], [0, 4, 0, 1]] {
        let mut input = Vec::from(header);
        input.extend_from_slice(&[0, 0, 0, 1, 19]);
        assert!(run(&input).is_empty());
    }
    assert!(run(&[0, 0, 0, 3, 11]).is_empty());
}

#[test]
fn configured_client_limit_rejects_excess_connections() {
    let server = Server::start(Agent::new(
        &Arena::new().unwrap(),
        NoCard,
        pivry::AgentConfig {
            max_clients: std::num::NonZeroUsize::new(1).unwrap(),
            ..pivry::AgentConfig::default()
        },
    ));
    let mut first = server.connect();
    first.write_all(&[0, 0, 0, 1, 19]).unwrap();
    assert_eq!(reply_type(&mut first), 6);

    let mut excess = server.connect();
    excess.write_all(&[0, 0, 0, 1, 19]).unwrap();
    match excess.read(&mut [0; 1]) {
        Ok(0) => {}
        Err(error) if error.kind() == ConnectionReset => {}
        other => panic!("expected the excess client to be closed: {other:?}"),
    }

    first.write_all(&[0, 0, 0, 1, 19]).unwrap();
    assert_eq!(reply_type(&mut first), 6);
    server.stop();
}

#[test]
fn mio_loop_handles_idle_clients_large_frames_and_cleanup() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("agent.sock");
    let stop = Stopper::new();
    let stop_for_thread = stop.clone();
    let socket = path.clone();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        serve_until_ready(
            &socket,
            Agent::new(
                &Arena::new().unwrap(),
                NoCard,
                pivry::AgentConfig::default(),
            ),
            &stop_for_thread,
            || ready_tx.send(()).unwrap(),
        )
        .unwrap();
    });
    ready_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(path.exists());
    let mut idle = UnixStream::connect(&path).unwrap();
    let mut active = UnixStream::connect(&path).unwrap();
    active
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    active.write_all(&[0, 0]).unwrap();
    active.write_all(&[0, 1, 19, 0, 0, 0, 1, 11]).unwrap();
    let mut replies = [0; 10];
    active.read_exact(&mut replies).unwrap();
    assert_eq!(replies, [0, 0, 0, 1, 6, 0, 0, 0, 1, 5]);

    // This unknown request forces protected ingress to grow beyond one page.
    let mut frame = vec![0; 8192 + 4];
    frame[..4].copy_from_slice(&(8192u32).to_be_bytes());
    frame[4] = 255;
    active.write_all(&frame).unwrap();
    let mut failure = [0; 5];
    active.read_exact(&mut failure).unwrap();
    assert_eq!(failure, [0, 0, 0, 1, 5]);

    idle.write_all(&[0, 0, 0, 1, 19]).unwrap();
    idle.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut success = [0; 5];
    idle.read_exact(&mut success).unwrap();
    assert_eq!(success, [0, 0, 0, 1, 6]);
    stop.stop();
    worker.join().unwrap();
    assert!(!path.exists());
}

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

/// Holds confirmations for the test to answer; PIN prompts are unavailable.
struct Held {
    send: mpsc::Sender<Reply<Result<(), PromptError>>>,
    receive: Mutex<mpsc::Receiver<Reply<Result<(), PromptError>>>>,
}
impl Default for Held {
    fn default() -> Self {
        let (send, receive) = mpsc::channel();
        Self {
            send,
            receive: Mutex::new(receive),
        }
    }
}
impl Held {
    fn next(&self) -> Reply<Result<(), PromptError>> {
        self.receive
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(5))
            .expect("no confirmation requested")
    }
}
impl PromptProvider for Held {
    fn secret(&self, _: SecretRequest, reply: SecretReply) {
        reply.fail(PromptError::Unavailable);
    }
    fn confirm(&self, _: ConfirmRequest, reply: Reply<Result<(), PromptError>>) {
        self.send.send(reply).unwrap();
    }
}

struct Server {
    _dir: tempfile::TempDir,
    path: PathBuf,
    stop: Stopper,
    stopped: mpsc::Receiver<()>,
}

impl Server {
    /// Serve a 9E key that needs every use confirmed by `prompts`.
    fn confirming(prompts: Arc<Held>) -> (Self, Vec<u8>) {
        let mut card = SimCard::new();
        card.insert(Slot::CARD_AUTHENTICATION, SimKey::p256(1));
        let arena = Arena::new().unwrap();
        let mut agent = Agent::new(
            &arena,
            Sim(card, arena.clone()),
            pivry::AgentConfig {
                prompts,
                policy: pivry::CardPolicy {
                    confirm: ConfirmationMode::Always,
                    ..Default::default()
                },
                ..pivry::AgentConfig::default()
            },
        );
        let mut request = SecretBuffer::new(&arena, 16).unwrap();
        agent_proto::encode_request_into(&agent_proto::Request::Identities, &mut request).unwrap();
        let listing =
            agent.handle_protected_frame_with_connection(&mut Connection::default(), &request);
        assert_eq!(listing.bytes()[4], 12);
        let size = u32::from_be_bytes(listing.bytes()[9..13].try_into().unwrap()) as usize;
        let key = listing.bytes()[13..13 + size].to_vec();
        (Self::start(agent), key)
    }

    fn start(agent: Agent) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.sock");
        let stop = Stopper::new();
        let (ready, started) = mpsc::channel();
        let (done, stopped) = mpsc::channel();
        let (socket, stopper) = (path.clone(), stop.clone());
        std::thread::spawn(move || {
            serve_until_ready(&socket, agent, &stopper, || ready.send(()).unwrap()).unwrap();
            done.send(()).unwrap();
        });
        started.recv_timeout(Duration::from_secs(2)).unwrap();
        Self {
            _dir: dir,
            path,
            stop,
            stopped,
        }
    }

    fn connect(&self) -> UnixStream {
        let stream = UnixStream::connect(&self.path).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream
    }

    fn stop(self) {
        self.stop.stop();
        self.stopped.recv_timeout(Duration::from_secs(2)).unwrap();
    }
}

fn sign_frame(key: &[u8]) -> Vec<u8> {
    let mut body = vec![13];
    for field in [key, b"d"] {
        body.extend((field.len() as u32).to_be_bytes());
        body.extend(field);
    }
    body.extend([0; 4]);
    let mut frame = (body.len() as u32).to_be_bytes().to_vec();
    frame.extend(body);
    frame
}

/// The message type of the next reply.
fn reply_type(stream: &mut UnixStream) -> u8 {
    let mut len = [0; 4];
    stream.read_exact(&mut len).unwrap();
    let mut body = vec![0; u32::from_be_bytes(len) as usize];
    stream.read_exact(&mut body).unwrap();
    body[0]
}

const IDENTITIES: [u8; 5] = [0, 0, 0, 1, 11];

#[test]
fn prompt_suspends_only_its_client() {
    let prompts = Arc::new(Held::default());
    let (server, key) = Server::confirming(prompts.clone());
    let mut waiting = server.connect();
    // The pipelined request is read only after the first is answered.
    let mut requests = sign_frame(&key);
    requests.extend(IDENTITIES);
    waiting.write_all(&requests).unwrap();
    let reply = prompts.next();

    let mut other = server.connect();
    other.write_all(&IDENTITIES).unwrap();
    assert_eq!(reply_type(&mut other), 12);

    reply.send(Ok(()));
    assert_eq!(reply_type(&mut waiting), 14);
    assert_eq!(reply_type(&mut waiting), 12);
    server.stop();
}

#[test]
fn half_closed_client_receives_prompted_reply() {
    let prompts = Arc::new(Held::default());
    let (server, key) = Server::confirming(prompts.clone());
    let mut client = server.connect();
    client.write_all(&sign_frame(&key)).unwrap();
    let reply = prompts.next();
    client.shutdown(std::net::Shutdown::Write).unwrap();
    let mut other = server.connect();
    other.write_all(&IDENTITIES).unwrap();
    assert_eq!(reply_type(&mut other), 12);
    assert!(!reply.is_abandoned());
    reply.send(Ok(()));
    assert_eq!(reply_type(&mut client), 14);
    let mut rest = Vec::new();
    client.read_to_end(&mut rest).unwrap();
    assert!(rest.is_empty());
    server.stop();
}

#[test]
fn full_hangup_does_not_block_other_clients() {
    let prompts = Arc::new(Held::default());
    let (server, key) = Server::confirming(prompts.clone());
    let mut leaving = server.connect();
    leaving.write_all(&sign_frame(&key)).unwrap();
    let reply = prompts.next();
    drop(leaving);
    // Abandonment is asynchronous and Reply has no notification; poll this
    // state with a deadline while the socket loop observes the hangup.
    let deadline = Instant::now() + Duration::from_secs(2);
    while !reply.is_abandoned() {
        assert!(
            Instant::now() < deadline,
            "hung-up client was not abandoned"
        );
        std::thread::sleep(Duration::from_millis(5));
    }

    let mut other = server.connect();
    other.write_all(&IDENTITIES).unwrap();
    assert_eq!(reply_type(&mut other), 12);
    reply.send(Ok(()));
    server.stop();
}

#[test]
fn socket_is_owner_only_without_an_allow_list() {
    use std::os::unix::fs::PermissionsExt;
    let server = Server::start(Agent::new(
        &Arena::new().unwrap(),
        NoCard,
        pivry::AgentConfig::default(),
    ));
    let mode = std::fs::metadata(&server.path)
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o077, 0, "socket mode {mode:o} is not owner-only");
    server.stop();
}

#[test]
fn stop_wakes_an_idle_loop() {
    let server = Server::start(Agent::new(
        &Arena::new().unwrap(),
        NoCard,
        pivry::AgentConfig::default(),
    ));
    server.stop();
}
