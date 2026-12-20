// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Answers for the agent's event loop: prompt replies, card replies and
//! reader reports, queued by ticket from any thread.

use super::{Agent, CardReply, Present};
use crate::{
    PinCode, lock,
    prompt::{PromptError, Reply, SecretReply, Sink},
};
use buffers::Arena;
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc, Condvar, Mutex, OnceLock, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
};

/// Identifies an answer awaited by a suspended request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Ticket(u64);

/// An answer for a suspended request.
#[derive(Debug)]
pub(crate) enum Completion {
    Confirm(Result<(), PromptError>),
    Secret(Result<PinCode, PromptError>),
    /// A shared prompt ended without an answer for this waiter: run its
    /// stage again.
    Retry,
    Card(Box<CardReply>),
    /// The reader monitor's latest report.
    Readers(Vec<Present>),
}

/// Answers for an event loop, queued by ticket; each delivery wakes the
/// loop's poller and any thread in [`next`](Self::next).
#[derive(Debug, Default)]
pub(crate) struct Completions {
    queue: Mutex<VecDeque<(Ticket, Completion)>>,
    ready: Condvar,
    /// Undelivered replies: abandoned or not.
    replies: Mutex<HashMap<Ticket, bool>>,
    next: AtomicU64,
    waker: OnceLock<Arc<mio::Waker>>,
}

impl Completions {
    /// Wakes at once if anything is queued: a completion posted before the
    /// waker existed woke nobody.
    pub(crate) fn set_waker(&self, waker: Arc<mio::Waker>) {
        let _ = self.waker.set(waker);
        if !lock(&self.queue).is_empty() {
            self.wake();
        }
    }

    pub(crate) fn ticket(&self) -> Ticket {
        Ticket(self.next.fetch_add(1, Ordering::Relaxed))
    }

    fn reply<V: Send + 'static>(
        self: &Arc<Self>,
        wrap: fn(Result<V, PromptError>) -> Completion,
    ) -> (Ticket, Reply<Result<V, PromptError>>) {
        let ticket = self.ticket();
        lock(&self.replies).insert(ticket, false);
        let sink = Looped {
            completions: Arc::clone(self),
            ticket,
            wrap,
        };
        (
            ticket,
            Reply::new(Box::new(sink), || Err(PromptError::Cancelled)),
        )
    }

    pub(crate) fn confirm_reply(self: &Arc<Self>) -> (Ticket, Reply<Result<(), PromptError>>) {
        self.reply(Completion::Confirm)
    }

    /// `None` when the input buffer cannot be allocated; the failure is
    /// already delivered.
    pub(crate) fn secret_reply(self: &Arc<Self>, arena: &Arena) -> (Ticket, Option<SecretReply>) {
        let (ticket, reply) = self.reply(Completion::Secret);
        (ticket, SecretReply::new_pin(arena, reply))
    }

    pub(crate) fn post(&self, ticket: Ticket, completion: Completion) {
        lock(&self.queue).push_back((ticket, completion));
        self.ready.notify_all();
        self.wake();
    }

    fn wake(&self) {
        if let Some(waker) = self.waker.get()
            && let Err(error) = waker.wake()
        {
            tracing::warn!(%error, "prompt completion wake failed");
        }
    }

    /// Mark an undelivered reply unwanted; its answer will be dropped.
    pub(crate) fn abandon(&self, ticket: Ticket) {
        if let Some(abandoned) = lock(&self.replies).get_mut(&ticket) {
            *abandoned = true;
        }
    }

    /// The answer for `ticket`, if delivered.
    pub(crate) fn take(&self, ticket: Ticket) -> Option<Completion> {
        remove(&mut lock(&self.queue), ticket)
    }

    /// Block until the next answer is delivered.
    pub(crate) fn next(&self) -> (Ticket, Completion) {
        let mut queue = lock(&self.queue);
        loop {
            if let Some(next) = queue.pop_front() {
                return next;
            }
            #[cfg(not(test))]
            let waited = self.ready.wait(queue);
            // A test that would wait forever fails instead.
            #[cfg(test)]
            let waited = (self.ready.wait_timeout(queue, crate::card::sim::WAIT))
                .map(|(queue, timeout)| match timeout.timed_out() {
                    true => panic!("timed out waiting for an agent completion"),
                    false => queue,
                })
                .map_err(|e| PoisonError::new(e.into_inner().0));
            queue = waited.unwrap_or_else(PoisonError::into_inner);
        }
    }

    pub(crate) fn drain(&self) -> VecDeque<(Ticket, Completion)> {
        std::mem::take(&mut *lock(&self.queue))
    }
}

fn remove(queue: &mut VecDeque<(Ticket, Completion)>, ticket: Ticket) -> Option<Completion> {
    let index = queue.iter().position(|(t, _)| *t == ticket)?;
    queue.remove(index).map(|(_, completion)| completion)
}

struct Looped<V> {
    completions: Arc<Completions>,
    ticket: Ticket,
    wrap: fn(Result<V, PromptError>) -> Completion,
}

impl<V: Send> Sink<Result<V, PromptError>> for Looped<V> {
    fn deliver(self: Box<Self>, value: Result<V, PromptError>) {
        if lock(&self.completions.replies).remove(&self.ticket) != Some(true) {
            self.completions.post(self.ticket, (self.wrap)(value));
        }
    }

    fn is_abandoned(&self) -> bool {
        lock(&self.completions.replies).get(&self.ticket) == Some(&true)
    }
}

impl Agent {
    /// Route an answer for `ticket`. A card reply's PIN effects apply here,
    /// whether or not its requester remains, and a listing's part goes to
    /// its listing; a reader report updates the card table; a prompt answer
    /// settles its shared prompt (see [`Self::settle_prompt`]). Returns the
    /// answer for a requester still present.
    pub(super) fn settle(&mut self, ticket: Ticket, completion: Completion) -> Option<Completion> {
        match completion {
            Completion::Card(mut reply) => {
                self.apply(ticket, &mut reply);
                self.release(ticket);
                self.gather(ticket, reply).map(Completion::Card)
            }
            Completion::Readers(readers) => {
                self.readers_changed(readers);
                None
            }
            completion => self.settle_prompt(ticket, completion),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// The reader monitor can report before the event loop sets its waker.
    #[test]
    fn set_waker_wakes_for_a_completion_posted_before_it() {
        let completions = Completions::default();
        let mut poll = mio::Poll::new().unwrap();
        let mut events = mio::Events::with_capacity(4);
        let waker =
            |poll: &mio::Poll| Arc::new(mio::Waker::new(poll.registry(), mio::Token(0)).unwrap());
        completions.set_waker(waker(&poll));
        poll.poll(&mut events, Some(Duration::ZERO)).unwrap();
        assert!(events.is_empty(), "set_waker woke with nothing queued");

        let completions = Completions::default();
        completions.post(completions.ticket(), Completion::Retry);
        let mut poll = mio::Poll::new().unwrap();
        completions.set_waker(waker(&poll));
        // Bounded: the wake is already pending if set_waker sent it.
        poll.poll(&mut events, Some(Duration::from_secs(5)))
            .unwrap();
        assert!(!events.is_empty(), "timed out waiting for the waker");
    }
}
