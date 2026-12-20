// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A card's worker: one thread owning that card's backend, fed one job at
//! a time. Each served card has its own.

use super::{
    CardId, Epoch, SlotFilter,
    backend::{Pin, PivAgentBackend},
    completions::{Completion, Completions, Ticket},
};
use crate::{
    Error, Guid, PinCode, Slot, card::CardSource, lock, ssh::CardIdentity, tool::Attestation,
};
use buffers::SecretBuffer;
use std::sync::{Arc, Condvar, Mutex, PoisonError};

pub(super) enum Op {
    /// The slot holding an SSH key blob.
    Resolve {
        key: Vec<u8>,
        slots: SlotFilter,
    },
    Identities,
    Verify,
    Probe,
    /// An operation on `slot`, which must still hold `key`.
    Key {
        key: Vec<u8>,
        slot: Slot,
        op: KeyOp,
    },
    #[cfg(test)]
    Run(OnCard),
}

#[cfg(test)]
pub(super) type OnCard = Box<dyn FnOnce(&mut dyn std::any::Any) + Send>;

pub(super) enum KeyOp {
    Sign { data: Vec<u8>, flags: u32 },
    SignPrehash(Vec<u8>),
    Ecdh(Vec<u8>),
    Certificate,
    Attest,
}

/// The kind of a card job's value that [`Stage::Card`](super::Stage::Card)
/// expects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Reply {
    Done,
    Bytes,
    Secret,
    Attestation,
}

impl KeyOp {
    /// The kind of value this operation replies with.
    pub(super) fn reply(&self) -> Reply {
        match self {
            Self::Sign { .. } | Self::SignPrehash(_) | Self::Certificate => Reply::Bytes,
            Self::Ecdh(_) => Reply::Secret,
            Self::Attest => Reply::Attestation,
        }
    }
}

#[derive(Debug)]
pub(super) enum JobPin {
    None,
    /// The cached PIN, granted at hand-off.
    Cached,
    /// Entered for this request at the given epoch.
    Entered(PinCode, Epoch),
}

/// A granted cached PIN and the session count stored with it.
pub(super) type Grant = (Arc<PinCode>, u64);

#[derive(Debug)]
pub(crate) enum Value {
    Slot(Option<Slot>),
    Identities(Vec<CardIdentity>),
    /// A listing of several cards, by card id, in the order asked.
    Listed(Vec<(CardId, Vec<CardIdentity>)>),
    Done,
    Bytes(Vec<u8>),
    Secret(SecretBuffer),
    Attestation(Attestation),
}

impl Value {
    pub(super) fn is(&self, kind: Reply) -> bool {
        matches!(
            (self, kind),
            (Self::Done, Reply::Done)
                | (Self::Bytes(_), Reply::Bytes)
                | (Self::Secret(_), Reply::Secret)
                | (Self::Attestation(_), Reply::Attestation)
        )
    }
}

/// A job's reply and its effect on the loop's PIN state.
#[derive(Debug)]
pub(crate) struct CardReply {
    pub(super) value: Result<Value, Error>,
    pub(super) effects: Effects,
}

#[derive(Debug)]
pub(super) enum Effects {
    /// Failed on the loop; the worker never saw it.
    None,
    Ran {
        /// The error invalidates the PIN, or a presence probe failed.
        revoke: bool,
        sessions: u64,
        pin: JobPin,
        guid: Option<Guid>,
        serial: Option<u32>,
    },
}

impl CardReply {
    pub(super) fn failed(error: Error) -> Self {
        Self {
            value: Err(error),
            effects: Effects::None,
        }
    }
}

impl From<CardReply> for Completion {
    fn from(reply: CardReply) -> Self {
        Self::Card(Box::new(reply))
    }
}

pub(super) struct Work {
    pub(super) ticket: Ticket,
    pub(super) op: Op,
    pub(super) pin: JobPin,
    pub(super) grant: Option<Grant>,
    /// The reader the monitor last saw the card in, for an agent serving
    /// enrolled cards. The loop rechecks trust just before each hand-off.
    pub(super) reader: Option<std::ffi::CString>,
}

enum Mail {
    Empty,
    Work(Work),
    Stop,
}

/// The thread's body, owning the backend; the only way to reach it.
type Serve = Box<dyn FnOnce(&Mailbox, &Completions) + Send>;

/// The single-slot hand-off, and the backend's thread body until taken.
struct Mailbox {
    mail: Mutex<Mail>,
    ready: Condvar,
    parked: Mutex<Option<Serve>>,
}

impl Mailbox {
    fn next(&self) -> Option<Work> {
        let mut mail = self
            .ready
            .wait_while(lock(&self.mail), |mail| matches!(mail, Mail::Empty))
            .unwrap_or_else(PoisonError::into_inner);
        match std::mem::replace(&mut *mail, Mail::Empty) {
            Mail::Work(work) => Some(work),
            Mail::Empty | Mail::Stop => None,
        }
    }

    fn send(&self, mail: Mail) {
        *lock(&self.mail) = mail;
        self.ready.notify_one();
    }
}

/// The backend and the thread serving it, spawned on the first job. The
/// backend's type ends at [`Worker::new`], so the loop cannot reach it.
/// Dropping this stops the thread after its current job, without joining.
pub(super) struct Worker {
    mailbox: Arc<Mailbox>,
    spawned: bool,
}

impl Worker {
    pub(super) fn new<S: CardSource>(mut backend: PivAgentBackend<S>) -> Self {
        let serve: Serve = Box::new(move |mailbox, completions| {
            while let Some(Work {
                ticket,
                op,
                pin,
                grant,
                reader,
            }) = mailbox.next()
            {
                let reply = run(&mut backend, op, pin, grant, reader.as_deref());
                completions.post(ticket, reply.into());
            }
        });
        Self {
            mailbox: Arc::new(Mailbox {
                mail: Mutex::new(Mail::Empty),
                ready: Condvar::new(),
                parked: Mutex::new(Some(serve)),
            }),
            spawned: false,
        }
    }

    /// Hand a job to the idle thread, spawning one if needed. False if
    /// none could be spawned; the job's failure is then posted.
    pub(super) fn start(&mut self, work: Work, completions: &Arc<Completions>) -> bool {
        if !self.spawned {
            let (mailbox, posted) = (Arc::clone(&self.mailbox), Arc::clone(completions));
            let spawned = std::thread::Builder::new()
                .name("pivry-card".into())
                .spawn(move || {
                    let _abort = AbortOnPanic;
                    let serve = lock(&mailbox.parked).take().expect("backend parked");
                    serve(&mailbox, &posted)
                });
            if let Err(error) = spawned {
                completions.post(work.ticket, CardReply::failed(Error::Io(error)).into());
                return false;
            }
            self.spawned = true;
        }
        self.mailbox.send(Mail::Work(work));
        true
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.mailbox.send(Mail::Stop);
    }
}

/// Aborts the process if the worker panics, so no request waits on a dead
/// worker.
struct AbortOnPanic;

impl Drop for AbortOnPanic {
    fn drop(&mut self) {
        if std::thread::panicking() {
            std::process::abort();
        }
    }
}

/// Run one job on the card. With `reader` (an enrolled card), first find
/// the card in that reader; a key operation then checks that its slot still
/// holds its key. A job holding a granted PIN, and a probe, then check the
/// reader without a card command. Only then does the job execute, and a
/// granted PIN is used only if no unauthenticated session ran since it was
/// cached. The reply says whether the cached PIN must be dropped.
fn run<S: CardSource>(
    backend: &mut PivAgentBackend<S>,
    op: Op,
    pin: JobPin,
    grant: Option<Grant>,
    reader: Option<&std::ffi::CStr>,
) -> CardReply {
    let selected = match reader {
        Some(reader) if !matches!(op, Op::Probe) => backend.locate(reader),
        _ => Ok(()),
    };
    let resolved = selected.and_then(|()| match &op {
        // Another job may have refreshed the listing since this one resolved.
        Op::Key { key, slot, .. } => backend.find_where(key, |s| s == *slot).and_then(|found| {
            (found == Some(*slot))
                .then_some(())
                .ok_or(Error::CardChanged)
        }),
        _ => Ok(()),
    });
    let needs_probe = resolved.is_ok() && (grant.is_some() || matches!(op, Op::Probe));
    let probe = needs_probe.then(|| backend.probe_presence());
    let probe_failed = matches!(probe, Some(Err(_)));
    let value = match (resolved, probe) {
        (Err(error), _) | (_, Some(Err(error))) => Err(error),
        _ => execute(backend, op, &pin, grant.as_ref()),
    };
    let revoke = probe_failed || value.as_ref().is_err_and(Error::invalidates_pin);
    CardReply {
        value,
        effects: Effects::Ran {
            revoke,
            sessions: backend.unauthenticated_sessions(),
            pin,
            guid: backend.guid(),
            serial: backend.serial(),
        },
    }
}

fn execute<S: CardSource>(
    backend: &mut PivAgentBackend<S>,
    op: Op,
    pin: &JobPin,
    grant: Option<&Grant>,
) -> Result<Value, Error> {
    let pin = match (pin, grant) {
        (JobPin::Entered(pin, _), _) => Some(Pin::Entered(pin)),
        (_, Some((pin, sessions))) if *sessions == backend.unauthenticated_sessions() => {
            Some(Pin::Cached(pin))
        }
        (_, Some(_)) => return Err(Error::CachedPinWithheld),
        (_, None) => None,
    };
    Ok(match op {
        Op::Resolve { key, slots } => {
            Value::Slot(backend.find_where(&key, |slot| slots.allows(slot))?)
        }
        Op::Identities => Value::Identities(backend.identities()?.to_vec()),
        Op::Verify => match pin {
            Some(Pin::Entered(pin)) => backend.verify_pin(pin).map(|()| Value::Done)?,
            _ => return Err(Error::InvalidInput("unlock without a PIN")),
        },
        Op::Probe => Value::Done,
        Op::Key { slot, op, .. } => match op {
            KeyOp::Sign { data, flags } => Value::Bytes(backend.sign(slot, &data, flags, pin)?),
            KeyOp::SignPrehash(digest) => Value::Bytes(backend.sign_prehash(slot, &digest, pin)?),
            KeyOp::Ecdh(partner) => Value::Secret(backend.ecdh(slot, &partner, pin)?),
            KeyOp::Certificate => Value::Bytes(backend.certificate(slot)?),
            KeyOp::Attest => Value::Attestation(backend.attest(slot)?),
        },
        #[cfg(test)]
        Op::Run(f) => {
            f(backend);
            Value::Done
        }
    })
}
