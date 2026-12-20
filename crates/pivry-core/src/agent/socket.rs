// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Unix socket transport for the SSH agent protocol.
//!
//! Every request frame, including its header, is read directly into guarded
//! memory. Each card's work runs on that card's worker thread, one job at a
//! time; a request waiting for a card or a prompt suspends only its own
//! client, and `Lock` and other non-card requests never wait.
//!
//! The server refuses peers outside the agent's [`UidPolicy`](super::UidPolicy)
//! at accept. It disconnects clients after 5 minutes idle or 10 seconds
//! spent sending a started request or reading a reply. Each wait for a
//! card job or prompt has its own 120-second deadline. Disconnecting a
//! client cannot cancel a running card job.
//!
//! Each client gets 4 KiB of guarded request storage. All clients share
//! another 1 MiB, for a total of 1.5 MiB at the default limit of 128
//! clients. The server disconnects a client that would exceed the budget.

#[cfg(test)]
use super::AgentConfig;
use super::{
    Agent, AgentFrame, Connection, PeerIdentity, Progress, Suspended,
    completions::{Completion, Ticket},
};
use agent_proto::MAX_FRAME_LEN;
use buffers::{Arena, ByteView, SecretBuffer};
use mio::{
    Events, Interest, Poll, Registry, Token, Waker,
    event::Event,
    net::{UnixListener as MioListener, UnixStream as MioStream},
};
use std::cell::Cell;
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::num::NonZeroUsize;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

const LISTENER: Token = Token(0);
const WAKER: Token = Token(usize::MAX);
const MIN_BACKOFF: Duration = Duration::from_millis(100);
const MAX_BACKOFF: Duration = Duration::from_secs(1);

const INITIAL_CAPACITY: usize = 4096;
/// Room for four maximal frames at once.
const FRAME_BUDGET: usize = 4 * MAX_FRAME_LEN;
/// Between requests.
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// From a request's first byte to its last, and from a reply's first byte
/// written to its last.
const FRAME_TIMEOUT: Duration = Duration::from_secs(10);
const PROMPT_TIMEOUT: Duration = Duration::from_secs(120);

fn own_euid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// Return credentials only when the kernel supplies both UID and PID. A
/// missing or failed lookup leaves the client unclassified for authorization.
#[cfg(target_os = "macos")]
fn peer_identity(fd: BorrowedFd<'_>) -> Option<PeerIdentity> {
    let mut pid: libc::pid_t = 0;
    let mut size = std::mem::size_of_val(&pid) as libc::socklen_t;
    // SAFETY: `pid` is writable for exactly `size` bytes and `fd` is the
    // accepted Unix socket owned by the caller.
    let status = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEEREPID,
            (&mut pid as *mut libc::pid_t).cast(),
            &mut size,
        )
    };
    if status != 0 || size as usize != std::mem::size_of_val(&pid) || pid <= 0 {
        return None;
    }
    let (mut uid, mut gid): (libc::uid_t, libc::gid_t) = (0, 0);
    // SAFETY: both output pointers are valid and `fd` is an accepted socket.
    if unsafe { libc::getpeereid(fd.as_raw_fd(), &mut uid, &mut gid) } != 0 {
        return None;
    }
    Some(PeerIdentity {
        uid,
        pid: pid as u32,
    })
}

#[cfg(target_os = "linux")]
fn peer_identity(fd: BorrowedFd<'_>) -> Option<PeerIdentity> {
    // SAFETY: `libc::ucred` is plain integer fields, for which zero is valid.
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut size = std::mem::size_of_val(&cred) as libc::socklen_t;
    // SAFETY: `cred` is writable for exactly `size` bytes and `fd` is the
    // accepted Unix socket owned by the caller.
    let status = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut size,
        )
    };
    if status != 0 || size as usize != std::mem::size_of_val(&cred) || cred.pid <= 0 {
        return None;
    }
    Some(PeerIdentity {
        uid: cred.uid,
        pid: cred.pid as u32,
    })
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn peer_identity(_fd: BorrowedFd<'_>) -> Option<PeerIdentity> {
    None
}

/// Request storage beyond the initial buffers, shared by one server's clients.
#[derive(Clone)]
struct Budget(Rc<Cell<usize>>);

impl Budget {
    fn new(bytes: usize) -> Self {
        Self(Rc::new(Cell::new(bytes)))
    }

    fn reserve(&self, bytes: usize) -> bool {
        self.0
            .get()
            .checked_sub(bytes)
            .map(|left| self.0.set(left))
            .is_some()
    }

    fn release(&self, bytes: usize) {
        self.0.set(self.0.get() + bytes);
    }
}

struct Incoming {
    bytes: SecretBuffer,
    expected: Option<usize>,
    budget: Budget,
    /// Taken from `budget` for `bytes`.
    reserved: usize,
}

enum Advance {
    Progress,
    Ready,
    WouldBlock,
    Closed,
}

impl Incoming {
    fn new(arena: &Arena, budget: &Budget) -> io::Result<Self> {
        Ok(Self {
            bytes: SecretBuffer::new(arena, INITIAL_CAPACITY)?,
            expected: None,
            budget: budget.clone(),
            reserved: 0,
        })
    }

    fn grow(&mut self, required: usize) -> io::Result<()> {
        let capacity = self.bytes.capacity();
        let next_capacity = required.min(capacity.saturating_mul(2));
        let extra = next_capacity.saturating_sub(capacity);
        if !self.budget.reserve(extra) {
            return Err(io::Error::new(
                io::ErrorKind::OutOfMemory,
                "agent request storage exhausted",
            ));
        }
        self.reserved += extra;
        self.bytes.grow_to(next_capacity)
    }

    fn advance(&mut self, stream: &mut impl Read) -> io::Result<Advance> {
        let target = self.expected.unwrap_or(4);
        if self.bytes.len() == target {
            return Ok(Advance::Ready);
        }
        if self.bytes.len() == self.bytes.capacity() {
            self.grow(target)?;
        }
        let wanted = (target - self.bytes.len()).min(self.bytes.capacity() - self.bytes.len());
        match stream.read(&mut self.bytes.spare_mut()[..wanted]) {
            Ok(0) => return Ok(Advance::Closed),
            Ok(n) => self
                .bytes
                .commit(n)
                .expect("socket read within guarded capacity"),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                return Ok(Advance::WouldBlock);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                return Ok(Advance::Progress);
            }
            Err(error) => return Err(error),
        }
        if self.expected.is_none() && self.bytes.len() == 4 {
            let len = agent_proto::frame_len(self.bytes.expose())
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?
                .expect("four bytes read");
            self.expected = Some(len + 4);
        }
        if self.expected == Some(self.bytes.len()) {
            Ok(Advance::Ready)
        } else {
            Ok(Advance::Progress)
        }
    }

    fn complete(&self) -> bool {
        self.expected == Some(self.bytes.len())
    }

    fn reset(&mut self) -> io::Result<()> {
        self.bytes.clear();
        if self.reserved > 0 {
            self.bytes = SecretBuffer::new(self.bytes.arena(), INITIAL_CAPACITY)?;
            self.budget.release(std::mem::take(&mut self.reserved));
        }
        self.expected = None;
        Ok(())
    }
}

impl Drop for Incoming {
    fn drop(&mut self) {
        self.budget.release(self.reserved);
    }
}

enum State {
    Reading,
    /// The request waits for a prompt. Its bytes stay in `incoming`; later
    /// input stays in the kernel.
    Awaiting(Suspended),
    Writing {
        frame: AgentFrame,
        written: usize,
    },
}

struct Client {
    stream: MioStream,
    connection: Connection,
    incoming: Incoming,
    state: State,
    registered: Interest,
    /// Start of the current idle period, request or reply.
    since: Instant,
}

impl Client {
    fn new(
        stream: MioStream,
        connection: Connection,
        arena: &Arena,
        budget: &Budget,
    ) -> io::Result<Self> {
        Ok(Self {
            stream,
            connection,
            incoming: Incoming::new(arena, budget)?,
            state: State::Reading,
            registered: Interest::READABLE,
            since: Instant::now(),
        })
    }

    fn deadline(&self) -> Option<Instant> {
        match self.state {
            State::Awaiting(_) => Some(self.since + PROMPT_TIMEOUT),
            State::Reading if self.incoming.bytes.is_empty() => Some(self.since + IDLE_TIMEOUT),
            State::Reading | State::Writing { .. } => Some(self.since + FRAME_TIMEOUT),
        }
    }

    /// Watch both directions while awaiting: a peer may close its write side
    /// yet still expect a reply, while closing its read side ends the request.
    fn interest(&self) -> Interest {
        match self.state {
            State::Writing { .. } => Interest::WRITABLE,
            State::Reading => Interest::READABLE,
            State::Awaiting(_) => Interest::READABLE.add(Interest::WRITABLE),
        }
    }

    fn awaiting(&self) -> Option<Ticket> {
        match &self.state {
            State::Awaiting(suspended) => Some(suspended.ticket),
            _ => None,
        }
    }

    /// Read, dispatch and write until the socket would block or a request
    /// suspends. Returns false on EOF, an invalid frame length or an I/O
    /// failure, which close only this client.
    fn drive(&mut self, agent: &mut Agent, token: usize) -> bool {
        let _span = tracing::debug_span!("agent_client", token).entered();
        loop {
            match &mut self.state {
                State::Awaiting(_) => return true,
                State::Writing { frame, written } => {
                    match flush(&mut self.stream, frame, written) {
                        Ok(true) => {
                            self.state = State::Reading;
                            self.since = Instant::now();
                        }
                        Ok(false) => return true,
                        Err(error) => {
                            tracing::debug!(kind = ?error.kind(), "client write failed");
                            return false;
                        }
                    }
                }
                State::Reading => match self.read() {
                    Ok(Advance::Progress) => {}
                    Ok(Advance::WouldBlock) => return true,
                    Ok(Advance::Closed) => {
                        tracing::trace!("client closed connection");
                        return false;
                    }
                    Err(error) => {
                        tracing::debug!(kind = ?error.kind(), "client read or frame failed");
                        return false;
                    }
                    Ok(Advance::Ready) => {
                        let started = Instant::now();
                        let progress =
                            agent.handle_frame(&mut self.connection, &self.incoming.bytes);
                        tracing::debug!(
                            elapsed_us = started.elapsed().as_micros() as u64,
                            "agent request dispatched"
                        );
                        if self.apply(progress).is_err() {
                            return false;
                        }
                    }
                },
            }
        }
    }

    /// Advance the request; its first byte starts the frame deadline.
    fn read(&mut self) -> io::Result<Advance> {
        let idle = self.incoming.bytes.is_empty();
        let advance = self.incoming.advance(&mut self.stream);
        if idle && !self.incoming.bytes.is_empty() {
            self.since = Instant::now();
        }
        advance
    }

    fn apply(&mut self, progress: Progress) -> io::Result<()> {
        self.state = match progress {
            Progress::Done(frame) => {
                self.incoming.reset()?;
                self.since = Instant::now();
                State::Writing { frame, written: 0 }
            }
            Progress::Pending(suspended) => {
                self.since = Instant::now();
                State::Awaiting(suspended)
            }
        };
        Ok(())
    }

    /// Continue the suspended request with its answer, then serve on: input
    /// that arrived meanwhile raised no new readiness edge.
    fn resume(&mut self, agent: &mut Agent, token: usize, completion: Completion) -> bool {
        let State::Awaiting(suspended) = std::mem::replace(&mut self.state, State::Reading) else {
            unreachable!("only awaiting clients resume");
        };
        debug_assert!(self.incoming.complete(), "request kept while awaiting");
        let progress = agent.resume(
            &mut self.connection,
            &self.incoming.bytes,
            suspended,
            completion,
        );
        self.apply(progress).is_ok() && self.drive(agent, token)
    }
}

/// Write the rest of `frame`: true when done, false when the socket would
/// block.
fn flush(stream: &mut MioStream, frame: &AgentFrame, written: &mut usize) -> io::Result<bool> {
    while *written < frame.bytes().len() {
        match stream.write(&frame.bytes()[*written..]) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => *written += n,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(true)
}

/// The client slab (token = index + 1) and the tickets its clients await.
struct Clients {
    slots: Vec<Option<Client>>,
    pending: HashMap<Ticket, usize>,
    budget: Budget,
}

impl Clients {
    fn new(max_clients: NonZeroUsize) -> io::Result<Self> {
        let mut slots = Vec::new();
        slots
            .try_reserve_exact(max_clients.get())
            .map_err(|error| io::Error::new(io::ErrorKind::OutOfMemory, error))?;
        slots.resize_with(max_clients.get(), || None);
        Ok(Self {
            slots,
            pending: HashMap::new(),
            budget: Budget::new(FRAME_BUDGET),
        })
    }

    fn get_mut(&mut self, token: usize) -> Option<&mut Client> {
        self.slots.get_mut(token.checked_sub(1)?)?.as_mut()
    }

    fn next_deadline(&self) -> Option<Instant> {
        self.slots
            .iter()
            .flatten()
            .filter_map(Client::deadline)
            .min()
    }

    /// Close clients whose deadline passed by `now`.
    fn expire(&mut self, agent: &mut Agent, registry: &Registry, now: Instant) {
        for token in 1..=self.slots.len() {
            if self.slots[token - 1]
                .as_ref()
                .and_then(Client::deadline)
                .is_some_and(|deadline| deadline <= now)
            {
                tracing::debug!(token, "agent client timed out");
                self.update(agent, registry, token, false);
            }
        }
    }

    fn event(&mut self, agent: &mut Agent, registry: &Registry, event: &Event) {
        let token = event.token().0;
        let Some(client) = self.get_mut(token) else {
            return;
        };
        let open = if client.awaiting().is_some() {
            !(event.is_write_closed() || event.is_error())
        } else {
            client.drive(agent, token)
        };
        self.update(agent, registry, token, open);
    }

    fn complete(
        &mut self,
        agent: &mut Agent,
        registry: &Registry,
        ticket: Ticket,
        completion: Completion,
    ) {
        let token = self.pending.remove(&ticket);
        let Some((token, client)) = token
            .and_then(|token| Some((token, self.get_mut(token)?)))
            .filter(|(_, client)| client.awaiting() == Some(ticket))
        else {
            return agent.discard(ticket, completion);
        };
        let open = client.resume(agent, token, completion);
        self.update(agent, registry, token, open);
    }

    /// Close a failed client, abandoning its prompt; otherwise track its
    /// prompt and register its new interest.
    fn update(&mut self, agent: &mut Agent, registry: &Registry, token: usize, open: bool) {
        let Some(slot) = token.checked_sub(1).and_then(|i| self.slots.get_mut(i)) else {
            return;
        };
        let Some(client) = slot else {
            return;
        };
        let interest = client.interest();
        let open = open
            && (interest == client.registered
                || match registry.reregister(&mut client.stream, Token(token), interest) {
                    Ok(()) => {
                        client.registered = interest;
                        true
                    }
                    Err(error) => {
                        tracing::debug!(token, %error, "agent client registration failed");
                        false
                    }
                });
        match client.awaiting() {
            Some(ticket) if !open => {
                self.pending.remove(&ticket);
                agent.abandon(ticket);
            }
            Some(ticket) => {
                self.pending.insert(ticket, token);
            }
            None => {}
        }
        if !open {
            *slot = None;
            tracing::debug!(token, "agent client closed");
        }
    }
}

struct SocketGuard {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

impl SocketGuard {
    /// Records the path's dev/ino just after bind. fstat on the listener
    /// would report the socket's sockfs inode, not the path's, so this
    /// stats the path.
    fn new(path: &Path) -> io::Result<Self> {
        let metadata = path.symlink_metadata()?;
        Ok(Self {
            path: path.to_owned(),
            dev: metadata.dev(),
            ino: metadata.ino(),
        })
    }
}

impl Drop for SocketGuard {
    fn drop(&mut self) {
        if let Ok(metadata) = self.path.symlink_metadata()
            && metadata.dev() == self.dev
            && metadata.ino() == self.ino
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Stops [`serve_until_ready`] from another thread and wakes its loop. Not
/// async-signal-safe: call it from a thread (e.g. a signal-hook iterator),
/// not from a signal handler.
#[derive(Debug, Clone, Default)]
pub struct Stopper(Arc<Mutex<StopState>>);

#[derive(Debug, Default)]
struct StopState {
    stopped: bool,
    waker: Option<Arc<Waker>>,
}

impl Stopper {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn stop(&self) {
        let mut state = self.state();
        state.stopped = true;
        if let Some(waker) = &state.waker
            && let Err(error) = waker.wake()
        {
            tracing::warn!(%error, "agent stop wake failed");
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, StopState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Bind `path`. A socket file there that refuses connections is left over
/// from an agent that died: replace it. One that vanished meanwhile needs
/// no unlink. Either way bind is retried once; anything else at the path,
/// including a live listener, fails naming the path.
fn bind(path: &Path) -> io::Result<MioListener> {
    use std::os::unix::fs::FileTypeExt;
    let in_use = |error: io::Error| match error.kind() {
        io::ErrorKind::AddrInUse => io::Error::new(
            error.kind(),
            format!("cannot bind {}: Address already in use", path.display()),
        ),
        _ => error,
    };
    let error = match MioListener::bind(path) {
        Err(error) if error.kind() == io::ErrorKind::AddrInUse => error,
        bound => return bound,
    };
    let probe = match path.symlink_metadata() {
        Ok(m) if m.file_type().is_socket() => UnixStream::connect(path).map(drop),
        Ok(_) => return Err(in_use(error)),
        Err(missing) => Err(missing),
    };
    match probe.map_err(|e| e.kind()) {
        Err(io::ErrorKind::ConnectionRefused) => drop(std::fs::remove_file(path)),
        Err(io::ErrorKind::NotFound) => {}
        _ => return Err(in_use(error)),
    }
    MioListener::bind(path).map_err(in_use)
}

/// Bind a Unix socket and serve clients on one `mio` loop until `stop`.
/// `ready` runs after bind and registration succeed.
pub fn serve_until_ready(
    path: &Path,
    mut agent: Agent,
    stop: &Stopper,
    ready: impl FnOnce(),
) -> io::Result<()> {
    let _span = tracing::info_span!("agent_socket_server").entered();
    let mut listener = if agent.uids.owner_only() {
        // Create the socket owner-only atomically rather than chmod by path,
        // which follows a link swapped in after bind. umask is process-wide,
        // so the lock keeps concurrent servers from restoring each other's
        // saved mask mid-bind; 0077 only narrows other threads' files.
        static UMASK: Mutex<()> = Mutex::new(());
        let _umask = UMASK.lock().unwrap_or_else(PoisonError::into_inner);
        // SAFETY: umask cannot fail.
        let saved = unsafe { libc::umask(0o077) };
        let bound = bind(path);
        // SAFETY: as above.
        unsafe { libc::umask(saved) };
        bound?
    } else {
        bind(path)?
    };
    let _socket = SocketGuard::new(path)?;
    let mut poll = Poll::new()?;
    poll.registry()
        .register(&mut listener, LISTENER, Interest::READABLE)?;
    let waker = Arc::new(Waker::new(poll.registry(), WAKER)?);
    agent.completions().set_waker(Arc::clone(&waker));
    stop.state().waker = Some(waker);
    let mut events = Events::with_capacity(128);
    let mut clients = Clients::new(agent.max_clients)?;
    let mut backoff = MIN_BACKOFF;
    let mut paused_until: Option<Instant> = None;
    tracing::info!("agent socket ready");
    ready();
    while !stop.state().stopped {
        // Prompts and stop wake the poll.
        let timeout = [
            paused_until,
            clients.next_deadline(),
            agent.next_presence_probe(),
        ]
        .into_iter()
        .flatten()
        .min()
        .map(|until| until.saturating_duration_since(Instant::now()));
        match poll.poll(&mut events, timeout) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
        // Edge-triggered: after a pause, retry accept without waiting for readiness.
        let mut accept = paused_until.is_some_and(|until| Instant::now() >= until);
        let mut woken = false;
        for event in events.iter() {
            match event.token() {
                LISTENER => accept |= paused_until.is_none(),
                WAKER => woken = true,
                _ => clients.event(&mut agent, poll.registry(), event),
            }
        }
        if woken {
            for (ticket, completion) in agent.completions().drain() {
                clients.complete(&mut agent, poll.registry(), ticket, completion);
            }
        }
        clients.expire(&mut agent, poll.registry(), Instant::now());
        agent.probe_presence_if_due(Instant::now());
        if accept {
            paused_until = None;
            match accept_clients(&listener, poll.registry(), &mut clients, &mut agent) {
                Ok(()) => backoff = MIN_BACKOFF,
                Err(error) => {
                    tracing::warn!(
                        %error,
                        backoff_ms = backoff.as_millis() as u64,
                        "agent accept paused"
                    );
                    paused_until = Some(Instant::now() + backoff);
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                }
            }
        }
    }
    tracing::info!("agent socket stopped");
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum AcceptAction {
    Stop,
    Skip,
    Pause,
}

fn accept_action(error: &io::Error) -> AcceptAction {
    match (error.kind(), error.raw_os_error()) {
        (io::ErrorKind::WouldBlock, _) => AcceptAction::Stop,
        (io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted, _)
        | (_, Some(libc::EPROTO | libc::EPERM)) => AcceptAction::Skip,
        _ => AcceptAction::Pause,
    }
}

/// Whether the agent's UID policy admits `peer`; logs a refusal.
fn admitted(agent: &Agent, peer: Option<PeerIdentity>) -> bool {
    let uid = peer.map(|peer| peer.uid);
    let admitted = agent.uids.allows(uid, own_euid());
    if !admitted {
        tracing::warn!(?uid, "agent client refused: peer UID not allowed");
    }
    admitted
}

/// Accept until the backlog drains. Returns an error only when accepting
/// should pause, e.g. on descriptor or memory exhaustion.
fn accept_clients(
    listener: &MioListener,
    registry: &Registry,
    clients: &mut Clients,
    agent: &mut Agent,
) -> io::Result<()> {
    loop {
        let stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(error) => match accept_action(&error) {
                AcceptAction::Stop => return Ok(()),
                AcceptAction::Skip => {
                    tracing::debug!(%error, "agent accept skipped");
                    continue;
                }
                AcceptAction::Pause => return Err(error),
            },
        };
        let peer = peer_identity(stream.as_fd());
        if !admitted(agent, peer) {
            continue;
        }
        let Some(index) = clients.slots.iter().position(Option::is_none) else {
            tracing::debug!(limit = clients.slots.len(), "agent client capacity reached");
            continue;
        };
        // A served agent rechecks trust on every connection, and reads the
        // peer's executable now, while the peer is surely the connecting one.
        let mut connection = Connection::with_peer(peer);
        if agent.serving.is_some() {
            agent.recheck_trust();
            let exe = super::peer::check(stream.as_fd(), peer.map(|peer| peer.pid));
            connection = connection.with_exe(exe);
        }
        let Ok(mut client) = Client::new(stream, connection, &agent.arena, &clients.budget) else {
            continue;
        };
        let token = index + 1;
        if let Err(error) = registry.register(&mut client.stream, Token(token), Interest::READABLE)
        {
            tracing::debug!(token, %error, "agent client registration failed");
            continue;
        }
        clients.slots[index] = Some(client);
        tracing::debug!(token, "agent client accepted");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Slot, agent::Generation, agent::Stage, card::NoCard, card::sim::wait};

    #[test]
    fn client_capacity_allocation_failure_is_reported() {
        assert!(Clients::new(NonZeroUsize::new(usize::MAX).unwrap()).is_err());
    }
    use buffers::ProtectedView;

    const DEFAULT_FUZZ_SEED: u64 = 0x50_49_56_52_59;

    struct Chunks<'a> {
        bytes: &'a [u8],
        step: usize,
    }
    impl Read for Chunks<'_> {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            let n = out.len().min(self.step).min(self.bytes.len());
            out[..n].copy_from_slice(&self.bytes[..n]);
            self.bytes = &self.bytes[n..];
            Ok(n)
        }
    }

    #[test]
    fn fuzz_framing_split_reads_match_codec_and_restore_budget() {
        let seed = std::env::var("PIVRY_FUZZ_SEED")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(DEFAULT_FUZZ_SEED);
        let seed = if seed == 0 { DEFAULT_FUZZ_SEED } else { seed };
        let mut state = seed;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let arena = Arena::new().unwrap();
        let budget = Budget::new(FRAME_BUDGET);
        for _ in 0..600 {
            let len = 1 + (next() as usize) % 12_000;
            let step = 1 + (next() as usize) % 97;
            let mut frame = (len as u32).to_be_bytes().to_vec();
            frame.extend((0..len).map(|_| next() as u8));
            let expected = agent_proto::decode_frame(&frame).unwrap().unwrap().0;
            let mut incoming = Incoming::new(&arena, &budget).unwrap();
            let mut reader = Chunks {
                bytes: &frame,
                step,
            };
            loop {
                match incoming.advance(&mut reader).unwrap() {
                    Advance::Progress => {}
                    Advance::Ready => break,
                    Advance::WouldBlock | Advance::Closed => panic!("incomplete frame"),
                }
            }
            assert!(reader.bytes.is_empty());
            assert!(incoming.complete());
            assert_eq!(incoming.bytes.expose(), frame);
            assert_eq!(
                crate::agent::frame::frame_body(&incoming.bytes)
                    .unwrap()
                    .protected_bytes(),
                expected,
            );
            assert_eq!(budget.0.get() + incoming.reserved, FRAME_BUDGET);
            if next() & 1 == 0 {
                incoming.reset().unwrap();
            }
            drop(incoming);
            assert_eq!(budget.0.get(), FRAME_BUDGET);
        }
        for len in [0_u32, (MAX_FRAME_LEN + 1) as u32] {
            let header = len.to_be_bytes();
            assert!(agent_proto::decode_frame(&header).is_err());
            let mut incoming = Incoming::new(&arena, &budget).unwrap();
            let error = incoming.advance(&mut &header[..]).err();
            assert_eq!(error.unwrap().kind(), io::ErrorKind::InvalidData);
        }
        assert_eq!(budget.0.get(), FRAME_BUDGET);
    }

    /// Read one whole `frame` into `incoming`.
    fn receive(incoming: &mut Incoming, mut frame: &[u8]) -> io::Result<()> {
        loop {
            match incoming.advance(&mut frame)? {
                Advance::Progress => {}
                Advance::Ready => return Ok(()),
                Advance::WouldBlock | Advance::Closed => unreachable!(),
            }
        }
    }

    #[test]
    fn request_storage_is_bounded_by_the_shared_budget() {
        let arena = Arena::new().unwrap();
        let budget = Budget::new(INITIAL_CAPACITY);
        let mut frame = (2 * INITIAL_CAPACITY as u32 - 4).to_be_bytes().to_vec();
        frame.resize(2 * INITIAL_CAPACITY, 0);
        let mut first = Incoming::new(&arena, &budget).unwrap();
        receive(&mut first, &frame).unwrap();
        let mut second = Incoming::new(&arena, &budget).unwrap();
        let error = receive(&mut second, &frame).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::OutOfMemory);
        first.reset().unwrap();
        let mut third = Incoming::new(&arena, &budget).unwrap();
        receive(&mut third, &frame).unwrap();
        drop(third);
        receive(&mut first, &frame).unwrap();
    }

    #[test]
    fn clients_time_out_including_awaiting_a_prompt() {
        let poll = Poll::new().unwrap();
        let arena = Arena::new().unwrap();
        let mut agent = Agent::new(&arena, NoCard, AgentConfig::default());
        let mut clients = Clients::new(AgentConfig::default().max_clients).unwrap();
        let mut peers = Vec::new();
        for token in 1..=3 {
            let (peer, stream) = UnixStream::pair().unwrap();
            stream.set_nonblocking(true).unwrap();
            let stream = MioStream::from_std(stream);
            let mut client =
                Client::new(stream, Connection::default(), &arena, &clients.budget).unwrap();
            poll.registry()
                .register(&mut client.stream, Token(token), Interest::READABLE)
                .unwrap();
            clients.slots[token - 1] = Some(client);
            peers.push(peer);
        }
        peers[1].write_all(&[0, 0]).unwrap();
        assert!(clients.get_mut(2).unwrap().drive(&mut agent, 2));
        let waiting = clients.get_mut(3).unwrap();
        waiting.since = Instant::now() - FRAME_TIMEOUT;
        let before_prompt = Instant::now();
        waiting
            .apply(Progress::Pending(Suspended {
                ticket: agent.completions().ticket(),
                stage: Stage::Pin(Slot::AUTHENTICATION, Generation(0)),
            }))
            .unwrap();
        assert!(waiting.since >= before_prompt);
        let first_prompt = waiting.since;
        waiting.since -= FRAME_TIMEOUT;
        waiting
            .apply(Progress::Pending(Suspended {
                ticket: agent.completions().ticket(),
                stage: Stage::Confirm(Slot::AUTHENTICATION, Generation(0)),
            }))
            .unwrap();
        assert!(waiting.since >= first_prompt);
        let start = Instant::now();
        let open = |clients: &Clients| -> Vec<bool> {
            clients.slots[..3].iter().map(Option::is_some).collect()
        };
        clients.expire(&mut agent, poll.registry(), start + FRAME_TIMEOUT / 2);
        assert_eq!(open(&clients), [true, true, true]);
        clients.expire(&mut agent, poll.registry(), start + FRAME_TIMEOUT);
        assert_eq!(open(&clients), [true, false, true]);
        assert!(clients.next_deadline().unwrap() <= start + IDLE_TIMEOUT);
        clients.expire(&mut agent, poll.registry(), start + PROMPT_TIMEOUT);
        assert_eq!(open(&clients), [true, false, false]);
        clients.expire(&mut agent, poll.registry(), start + IDLE_TIMEOUT);
        assert_eq!(open(&clients), [false, false, false]);
        assert_eq!(clients.next_deadline(), None);
    }

    #[test]
    fn pending_clients_do_not_block_unrelated_requests() {
        let mut poll = Poll::new().unwrap();
        let arena = Arena::new().unwrap();
        let mut agent = Agent::new(&arena, NoCard, AgentConfig::default());
        let mut clients = Clients::new(AgentConfig::default().max_clients).unwrap();
        let mut peers = Vec::new();
        let pending_clients = clients.slots.len() / 4;
        for token in 1..=pending_clients {
            let (peer, stream) = UnixStream::pair().unwrap();
            stream.set_nonblocking(true).unwrap();
            let stream = MioStream::from_std(stream);
            let mut client =
                Client::new(stream, Connection::default(), &arena, &clients.budget).unwrap();
            poll.registry()
                .register(&mut client.stream, Token(token), Interest::READABLE)
                .unwrap();
            client.state = State::Awaiting(Suspended {
                ticket: agent.completions().ticket(),
                stage: Stage::Pin(Slot::AUTHENTICATION, Generation(0)),
            });
            clients.slots[token - 1] = Some(client);
            clients.update(&mut agent, poll.registry(), token, true);
            peers.push(peer);
        }
        assert_eq!(clients.pending.len(), pending_clients);
        let token = pending_clients + 1;
        let (mut peer, stream) = UnixStream::pair().unwrap();
        stream.set_nonblocking(true).unwrap();
        let mut client = Client::new(
            MioStream::from_std(stream),
            Connection::default(),
            &arena,
            &clients.budget,
        )
        .unwrap();
        poll.registry()
            .register(&mut client.stream, Token(token), Interest::READABLE)
            .unwrap();
        clients.slots[token - 1] = Some(client);
        peer.write_all(&[0, 0, 0, 1, 255]).unwrap();
        let mut events = Events::with_capacity(8);
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut dispatched = false;
        while !dispatched && Instant::now() < deadline {
            events.clear();
            poll.poll(
                &mut events,
                Some(deadline.saturating_duration_since(Instant::now())),
            )
            .unwrap();
            for event in events.iter() {
                dispatched |= event.token() == Token(token);
                clients.event(&mut agent, poll.registry(), event);
            }
        }
        assert!(dispatched);
        assert!(clients.get_mut(token).is_some());
        peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let mut reply = [0; 5];
        peer.read_exact(&mut reply).unwrap();
        assert_eq!(reply, [0, 0, 0, 1, 5]);

        // A pending prompt elsewhere must not close this persistent client
        // during its next, partially received request.
        peer.write_all(&[0, 0]).unwrap();
        events.clear();
        poll.poll(&mut events, Some(Duration::from_secs(1)))
            .unwrap();
        for event in events.iter().filter(|event| event.token() == Token(token)) {
            clients.event(&mut agent, poll.registry(), event);
        }
        assert!(clients.get_mut(token).is_some());
        peer.write_all(&[0, 1, 255]).unwrap();
        events.clear();
        poll.poll(&mut events, Some(Duration::from_secs(1)))
            .unwrap();
        for event in events.iter().filter(|event| event.token() == Token(token)) {
            clients.event(&mut agent, poll.registry(), event);
        }
        peer.read_exact(&mut reply).unwrap();
        assert_eq!(reply, [0, 0, 0, 1, 5]);
    }

    #[test]
    fn lock_is_answered_while_the_card_is_blocked() {
        let mut agent = crate::agent::tests::agent(false);
        let (entered, release) = crate::agent::tests::hold(&mut agent);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.sock");
        let (stop, (ready, started)) = (Stopper::new(), std::sync::mpsc::channel());
        let (socket, stopper) = (path.clone(), stop.clone());
        let server = std::thread::spawn(move || {
            serve_until_ready(&socket, agent, &stopper, || ready.send(()).unwrap())
        });
        wait(&started, "the agent socket");
        let send = |request: &[u8]| {
            let mut stream = UnixStream::connect(&path).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            stream.write_all(request).unwrap();
            stream
        };
        let mut listing = send(&[0, 0, 0, 1, 11]);
        wait(&entered, "a held card session");
        let mut reply = [0; 5];
        let mut lock = send(&[0, 0, 0, 5, 22, 0, 0, 0, 0]);
        lock.read_exact(&mut reply).unwrap();
        assert_eq!(reply, [0, 0, 0, 1, 6]);
        drop(release);
        listing.read_exact(&mut reply).unwrap();
        assert_eq!(reply[4], 12);
        stop.stop();
        server.join().unwrap().unwrap();
    }

    #[test]
    fn accept_error_classification() {
        let raw = |errno| accept_action(&io::Error::from_raw_os_error(errno));
        assert_eq!(raw(libc::EAGAIN), AcceptAction::Stop);
        assert_eq!(
            accept_action(&io::ErrorKind::WouldBlock.into()),
            AcceptAction::Stop
        );
        for errno in [libc::EINTR, libc::ECONNABORTED, libc::EPROTO, libc::EPERM] {
            assert_eq!(raw(errno), AcceptAction::Skip, "errno {errno}");
        }
        for errno in [
            libc::EMFILE,
            libc::ENFILE,
            libc::ENOBUFS,
            libc::ENOMEM,
            libc::EINVAL,
        ] {
            assert_eq!(raw(errno), AcceptAction::Pause, "errno {errno}");
        }
        assert_eq!(
            accept_action(&io::Error::other("unknown")),
            AcceptAction::Pause
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn peer_identity_from_local_socket() {
        let (client, server) = UnixStream::pair().unwrap();
        let expected = PeerIdentity {
            uid: unsafe { libc::geteuid() },
            pid: std::process::id(),
        };
        assert_eq!(peer_identity(server.as_fd()), Some(expected));
        drop(client);
    }

    /// Forks a child that connects to `path` and holds the connection
    /// until it reads one byte, then exits.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn fork_peer(path: &Path) -> libc::pid_t {
        // SAFETY: libtest is multithreaded, so the child may only do what is
        // safe after fork: no allocation and no std-internal locks, since a
        // thread that no longer exists in the child may have held them.
        // `UnixStream::connect` (stack-built sockaddr_un, const errors) and
        // `read_exact` meet that in current std, but it is not a documented
        // guarantee; if this test starts hanging, suspect that first. The
        // child must also never panic or return into the harness, and leaves
        // via `_exit` so no exit handlers or stdout flushes run.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork: {}", io::Error::last_os_error());
        if pid == 0 {
            let code = match UnixStream::connect(path) {
                Ok(mut stream) => {
                    if stream.read_exact(&mut [0]).is_ok() {
                        0
                    } else {
                        3
                    }
                }
                Err(_) => 2,
            };
            unsafe { libc::_exit(code) };
        }
        pid
    }

    #[test]
    fn bind_replaces_only_a_stale_socket() {
        use std::os::unix::net::UnixListener;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.sock");
        drop(UnixListener::bind(&path).unwrap());
        assert!(path.exists(), "a stale socket file");
        let replaced = bind(&path).unwrap();
        let in_use = |path: &Path| {
            let error = bind(path).expect_err("in use");
            let message = format!("cannot bind {}: Address already in use", path.display());
            assert_eq!(error.to_string(), message);
        };
        in_use(&path);
        assert!(path.exists(), "a live listener's socket stays");
        drop(replaced);
        let file = dir.path().join("file");
        std::fs::write(&file, "kept").unwrap();
        in_use(&file);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "kept");
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn peer_identity_distinguishes_processes() {
        use std::os::unix::net::UnixListener;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peer.sock");
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let child = fork_peer(&path);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "child did not connect"
                    );
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("accept failed: {error}"),
            }
        };
        let child = u32::try_from(child).unwrap();
        assert_eq!(peer_identity(stream.as_fd()).unwrap().pid, child);
        assert_ne!(child, std::process::id());
        stream.write_all(&[1]).unwrap();
        let mut status = 0;
        // SAFETY: waits on our own child; `status` outlives the call.
        let reaped = unsafe { libc::waitpid(child as libc::pid_t, &mut status, 0) };
        assert_eq!(reaped, child as libc::pid_t);
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "{status:#x}"
        );
    }
}
