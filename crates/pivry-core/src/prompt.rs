// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! User interaction requested by pivry: secrets and consent. Requests are
//! structured data; providers render text and own all mechanics and deadlines.

use buffers::{Arena, SecretBuffer};
use piv::{Guid, PinCode, Puk, SecretError, Slot};
use std::{
    fmt, io,
    sync::{Arc, Condvar, Mutex, PoisonError},
};

/// Answers prompts. A provider must eventually complete or drop every reply,
/// inline or from another thread, within its own deadline.
pub trait PromptProvider: Send + Sync {
    fn secret(&self, req: SecretRequest, reply: SecretReply);
    fn confirm(&self, req: ConfirmRequest, reply: Reply<Result<(), PromptError>>);
    /// Tell the user a card operation may wait for a physical touch.
    fn touch(&self, _slot: Slot) {}
}

/// Which secret is wanted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SecretKind {
    Pin,
    Puk,
    NewPin,
    NewPuk,
}

/// Request for a PIN or PUK.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretRequest {
    pub kind: SecretKind,
    /// The card it is for, when the agent knows it by label.
    pub card: Option<CardName>,
}

/// An enrolled card as prompts name it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardName {
    pub label: String,
    /// The YubiKey serial, when read.
    pub serial: Option<u32>,
}

/// A private-key operation awaiting consent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Operation {
    Sign,
    PrehashSign,
    Ecdh,
}

/// Request for consent to use a private key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmRequest {
    pub slot: Slot,
    pub operation: Operation,
    /// The client bound its session as forwarded.
    pub forwarded: bool,
    /// The client's OS-reported process ID, when known.
    pub pid: Option<u32>,
    /// The card the operation will use, when known.
    pub guid: Option<Guid>,
    pub card: Option<CardName>,
}

/// Why a prompt produced no answer.
#[derive(Debug)]
#[non_exhaustive]
pub enum PromptError {
    /// No prompt mechanism is available.
    Unavailable,
    Cancelled,
    /// The provider's deadline passed.
    Timeout,
    /// The user refused.
    Denied,
    /// The request or its answer is not acceptable input.
    Invalid,
    /// The confirming entry of a new value differs from the first.
    Mismatch,
    Io(io::Error),
}

impl fmt::Display for PromptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable => f.write_str("no prompt available"),
            Self::Cancelled => f.write_str("prompt cancelled"),
            Self::Timeout => f.write_str("prompt timed out"),
            Self::Denied => f.write_str("denied by user"),
            Self::Invalid => f.write_str("invalid prompt input"),
            Self::Mismatch => f.write_str("new value entries do not match"),
            Self::Io(e) => write!(f, "prompt failed: {e}"),
        }
    }
}

impl PromptError {
    /// The same error for another waiter; I/O errors keep only their kind.
    pub(crate) fn duplicate(&self) -> Self {
        match self {
            Self::Unavailable => Self::Unavailable,
            Self::Cancelled => Self::Cancelled,
            Self::Timeout => Self::Timeout,
            Self::Denied => Self::Denied,
            Self::Invalid => Self::Invalid,
            Self::Mismatch => Self::Mismatch,
            Self::Io(e) => Self::Io(e.kind().into()),
        }
    }
}

impl std::error::Error for PromptError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

/// Destination of a reply. The local sink wakes a blocked thread; an event
/// loop sink can wake a poller and report a vanished requester.
pub(crate) trait Sink<T>: Send {
    fn deliver(self: Box<Self>, value: T);
    fn is_abandoned(&self) -> bool;
}

/// One-shot completion handle. Dropping it unsent delivers `Err(Cancelled)`.
pub struct Reply<T> {
    sink: Option<Box<dyn Sink<T>>>,
    cancelled: fn() -> T,
}

impl<T> Reply<T> {
    pub(crate) fn new(sink: Box<dyn Sink<T>>, cancelled: fn() -> T) -> Self {
        Self {
            sink: Some(sink),
            cancelled,
        }
    }

    pub fn send(mut self, value: T) {
        if let Some(sink) = self.sink.take() {
            sink.deliver(value);
        }
    }

    /// The requester no longer wants the answer; a provider may stop early.
    pub fn is_abandoned(&self) -> bool {
        self.sink.as_deref().is_some_and(Sink::is_abandoned)
    }
}

impl<T> Drop for Reply<T> {
    fn drop(&mut self) {
        if let Some(sink) = self.sink.take() {
            sink.deliver((self.cancelled)());
        }
    }
}

impl<T> fmt::Debug for Reply<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Reply").finish_non_exhaustive()
    }
}

/// One-shot secret answer, written by the provider straight into guarded
/// memory that pivry allocated. Dropping it unsent delivers `Err(Cancelled)`.
///
/// Providers must read from the raw fd into [`buffer_mut`](Self::buffer_mut)
/// (`spare_mut` + `commit`). Never stage the secret elsewhere: no `BufReader`,
/// `std::io::stdin()`, `Command::output()` or stack arrays.
pub struct SecretReply {
    buffer: SecretBuffer,
    reply: SecretSink,
}

enum SecretSink {
    Pin(Reply<Result<PinCode, PromptError>>),
    Puk(Reply<Result<Puk, PromptError>>),
}

impl SecretReply {
    /// Input capacity: a PIN or PUK, its line terminator and slack to detect
    /// overlong input; the arena's smallest size class.
    pub const CAPACITY: usize = 64;

    pub(crate) fn new_pin(
        arena: &Arena,
        reply: Reply<Result<PinCode, PromptError>>,
    ) -> Option<Self> {
        Self::new(arena, SecretSink::Pin(reply))
    }

    fn new_puk(arena: &Arena, reply: Reply<Result<Puk, PromptError>>) -> Option<Self> {
        Self::new(arena, SecretSink::Puk(reply))
    }

    fn new(arena: &Arena, reply: SecretSink) -> Option<Self> {
        match SecretBuffer::new(arena, Self::CAPACITY) {
            Ok(buffer) => Some(Self { buffer, reply }),
            Err(e) => {
                reply.send_error(PromptError::Io(e));
                None
            }
        }
    }

    /// The guarded input buffer, empty at first.
    pub fn buffer_mut(&mut self) -> &mut SecretBuffer {
        &mut self.buffer
    }

    /// Access guarded input while checking whether its requester is gone.
    pub fn with_buffer_and_abandonment<R>(
        &mut self,
        f: impl FnOnce(&mut SecretBuffer, &dyn Fn() -> bool) -> R,
    ) -> R {
        let abandoned = || self.reply.is_abandoned();
        f(&mut self.buffer, &abandoned)
    }

    /// Deliver the input. A trailing `\n` or `\r\n` is trimmed; input
    /// failing [`valid_pin`](crate::valid_pin) delivers `Err(Invalid)`.
    pub fn finish(self) {
        let Self { mut buffer, reply } = self;
        let input = buffer.expose();
        let line = input.strip_suffix(b"\n").unwrap_or(input);
        let len = line.strip_suffix(b"\r").unwrap_or(line).len();
        buffer
            .retain_range(0..len)
            .expect("prefix of committed input");
        if !crate::valid_pin(buffer.expose()) {
            return reply.send_error(PromptError::Invalid);
        }
        match reply {
            SecretSink::Pin(reply) => {
                reply.send(PinCode::from_buffer(buffer).map_err(secret_error))
            }
            SecretSink::Puk(reply) => reply.send(Puk::from_buffer(buffer).map_err(secret_error)),
        }
    }

    pub fn fail(self, error: PromptError) {
        self.reply.send_error(error);
    }

    pub fn is_abandoned(&self) -> bool {
        self.reply.is_abandoned()
    }
}

impl SecretSink {
    fn send_error(self, error: PromptError) {
        match self {
            Self::Pin(reply) => reply.send(Err(error)),
            Self::Puk(reply) => reply.send(Err(error)),
        }
    }

    fn is_abandoned(&self) -> bool {
        match self {
            Self::Pin(reply) => reply.is_abandoned(),
            Self::Puk(reply) => reply.is_abandoned(),
        }
    }
}

fn secret_error(error: SecretError) -> PromptError {
    match error {
        SecretError::Memory(error) => PromptError::Io(error),
        _ => PromptError::Invalid,
    }
}

impl fmt::Debug for SecretReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretReply").finish_non_exhaustive()
    }
}

struct Local<T> {
    value: Mutex<Option<T>>,
    ready: Condvar,
}

impl<T: Send> Sink<T> for Arc<Local<T>> {
    fn deliver(self: Box<Self>, value: T) {
        *self.value.lock().unwrap_or_else(PoisonError::into_inner) = Some(value);
        self.ready.notify_one();
    }

    fn is_abandoned(&self) -> bool {
        false
    }
}

/// Ask and wait for the answer. Bounded only by the provider's deadline.
pub fn block_on<T: Send + 'static>(
    ask: impl FnOnce(Reply<Result<T, PromptError>>),
) -> Result<T, PromptError> {
    let local = Arc::new(Local {
        value: Mutex::new(None),
        ready: Condvar::new(),
    });
    ask(Reply::new(Box::new(Arc::clone(&local)), || {
        Err(PromptError::Cancelled)
    }));
    let value = local.value.lock().unwrap_or_else(PoisonError::into_inner);
    let mut value = local
        .ready
        .wait_while(value, |value| value.is_none())
        .unwrap_or_else(PoisonError::into_inner);
    value.take().expect("woken with a value")
}

/// Ask for a PIN, read into `arena`, and wait. Bounded only by the
/// provider's deadline. A request for a PUK is `Err(Invalid)`.
pub fn ask_secret(
    arena: &Arena,
    provider: &dyn PromptProvider,
    req: SecretRequest,
) -> Result<PinCode, PromptError> {
    if !matches!(req.kind, SecretKind::Pin | SecretKind::NewPin) {
        return Err(PromptError::Invalid);
    }
    block_on(|reply| {
        if let Some(reply) = SecretReply::new_pin(arena, reply) {
            provider.secret(req, reply);
        }
    })
}

/// Ask for a PUK, read into `arena`, and wait. Bounded only by the
/// provider's deadline. A request for a PIN is `Err(Invalid)`.
pub fn ask_puk(
    arena: &Arena,
    provider: &dyn PromptProvider,
    req: SecretRequest,
) -> Result<Puk, PromptError> {
    if !matches!(req.kind, SecretKind::Puk | SecretKind::NewPuk) {
        return Err(PromptError::Invalid);
    }
    block_on(|reply| {
        if let Some(reply) = SecretReply::new_puk(arena, reply) {
            provider.secret(req, reply);
        }
    })
}

/// Answers every prompt with `Unavailable`.
pub(crate) struct NoPrompts;

impl PromptProvider for NoPrompts {
    fn secret(&self, _: SecretRequest, reply: SecretReply) {
        reply.fail(PromptError::Unavailable);
    }

    fn confirm(&self, _: ConfirmRequest, reply: Reply<Result<(), PromptError>>) {
        reply.send(Err(PromptError::Unavailable));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{thread, time::Duration};

    #[test]
    fn reply_delivers_once_and_drop_cancels() {
        assert_eq!(block_on(|reply| reply.send(Ok(7))).unwrap(), 7);
        assert!(matches!(
            block_on::<()>(|reply| reply.send(Err(PromptError::Denied))),
            Err(PromptError::Denied)
        ));
        assert!(matches!(block_on::<()>(drop), Err(PromptError::Cancelled)));
        block_on::<()>(|reply| {
            assert!(!reply.is_abandoned());
            reply.send(Ok(()));
        })
        .unwrap();
    }

    #[test]
    fn reply_can_deliver_a_non_result_value_on_drop() {
        let local = Arc::new(Local {
            value: Mutex::new(None),
            ready: Condvar::new(),
        });
        drop(Reply::new(Box::new(Arc::clone(&local)), || 42));
        assert_eq!(*local.value.lock().unwrap(), Some(42));
    }

    #[test]
    fn reply_crosses_threads() {
        let got = block_on(|reply| {
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(20));
                reply.send(Ok("late"));
            });
        });
        assert_eq!(got.unwrap(), "late");
        let dropped = block_on::<()>(|reply| {
            thread::spawn(move || drop(reply));
        });
        assert!(matches!(dropped, Err(PromptError::Cancelled)));
    }

    /// Types `input`, then finishes.
    struct Typist(&'static [u8]);
    impl PromptProvider for Typist {
        fn secret(&self, _: SecretRequest, mut reply: SecretReply) {
            let buffer = reply.buffer_mut();
            buffer.spare_mut()[..self.0.len()].copy_from_slice(self.0);
            buffer.commit(self.0.len()).unwrap();
            reply.finish();
        }
        fn confirm(&self, _: ConfirmRequest, reply: Reply<Result<(), PromptError>>) {
            reply.send(Ok(()));
        }
    }

    #[test]
    fn secret_reply_trims_and_validates() {
        let arena = Arena::new().unwrap();
        let ask = |input| {
            ask_secret(
                &arena,
                &Typist(input),
                SecretRequest {
                    kind: SecretKind::Pin,
                    card: None,
                },
            )
        };
        assert_eq!(ask(b"1234").unwrap().len(), 4);
        assert_eq!(ask(b"1234\n").unwrap().len(), 4);
        assert_eq!(ask(b"12345678\r\n").unwrap().len(), 8);
        assert_eq!(ask(b"abCD12\n").unwrap().len(), 6);
        for bad in [
            &b""[..],
            b"\n",
            b"123\n",
            b"123456789\n",
            b"12\xff4",
            b"1234\n\n",
            b"12 34",
            b"12-34",
        ] {
            assert!(matches!(ask(bad), Err(PromptError::Invalid)));
        }
        let puk: Puk = ask_puk(
            &arena,
            &Typist(b"12345678\n"),
            SecretRequest {
                kind: SecretKind::Puk,
                card: None,
            },
        )
        .unwrap();
        assert_eq!(puk.len(), 8);
        for bad in [&b""[..], b"123\n", b"123456789\n"] {
            let puk = ask_puk(
                &arena,
                &Typist(bad),
                SecretRequest {
                    kind: SecretKind::Puk,
                    card: None,
                },
            );
            assert!(matches!(puk, Err(PromptError::Invalid)));
        }
    }

    #[test]
    fn mismatched_secret_kind_is_invalid() {
        let arena = Arena::new().unwrap();
        let typist = Typist(b"12345678\n");
        for kind in [SecretKind::Puk, SecretKind::NewPuk] {
            let pin = ask_secret(&arena, &typist, SecretRequest { kind, card: None });
            assert!(matches!(pin, Err(PromptError::Invalid)));
        }
        for kind in [SecretKind::Pin, SecretKind::NewPin] {
            let puk = ask_puk(&arena, &typist, SecretRequest { kind, card: None });
            assert!(matches!(puk, Err(PromptError::Invalid)));
        }
    }

    #[test]
    fn secret_reply_fail_and_drop() {
        struct Failing;
        impl PromptProvider for Failing {
            fn secret(&self, req: SecretRequest, reply: SecretReply) {
                assert!(!reply.is_abandoned());
                match req.kind {
                    SecretKind::Pin => reply.fail(PromptError::Timeout),
                    _ => thread::spawn(move || drop(reply)).join().unwrap(),
                }
            }
            fn confirm(&self, _: ConfirmRequest, _: Reply<Result<(), PromptError>>) {}
        }
        let arena = Arena::new().unwrap();
        let ask = |kind| ask_secret(&arena, &Failing, SecretRequest { kind, card: None });
        assert!(matches!(ask(SecretKind::Pin), Err(PromptError::Timeout)));
        assert!(matches!(
            ask_puk(
                &arena,
                &Failing,
                SecretRequest {
                    kind: SecretKind::Puk,
                    card: None,
                }
            ),
            Err(PromptError::Cancelled)
        ));
    }
}
