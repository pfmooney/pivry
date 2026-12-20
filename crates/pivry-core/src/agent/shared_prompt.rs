// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The PIN prompt and prompts whose answer later requests share.

use super::{
    Agent, CardId, Gate, Progress, Stage, Suspended,
    completions::{Completion, Completions, Ticket},
};
use crate::{
    PinCode, Slot,
    prompt::{PromptError, SecretKind, SecretRequest},
};
use std::{collections::VecDeque, time::Instant};

/// Limit distinct prompt requests, not clients waiting on one prompt.
pub(super) const MAX_PROMPTS: usize = 32;

/// A prompt whose answer later requests wait for instead of prompting.
pub(super) struct SharedPrompt {
    /// The prompt's ticket; once a present owner has its PIN, the ticket of
    /// the card job that verifies it.
    ticket: Ticket,
    /// The requester is still connected.
    owner: bool,
    waiters: VecDeque<Ticket>,
}

impl SharedPrompt {
    pub(super) fn new(ticket: Ticket) -> Self {
        Self {
            ticket,
            owner: true,
            waiters: VecDeque::new(),
        }
    }

    pub(super) fn wait(&mut self, completions: &Completions) -> Ticket {
        let ticket = completions.ticket();
        self.waiters.push_back(ticket);
        ticket
    }

    /// Its waiters run their stage again.
    pub(super) fn retry(self, completions: &Completions) {
        for waiter in self.waiters {
            completions.post(waiter, Completion::Retry);
        }
    }
}

impl Agent {
    /// A prompted PIN for an operation on card `id`'s `slot`, or `answer`
    /// once the prompt has one. Waits for the card's outstanding prompt
    /// rather than issuing a second one.
    pub(super) fn pin_gate(
        &mut self,
        id: CardId,
        slot: Slot,
        answer: Option<Result<PinCode, PromptError>>,
    ) -> Gate<Option<PinCode>> {
        let generation = self.cards[id].generation;
        let result = match answer {
            Some(result) => result,
            None => {
                if let Some(prompt) = &mut self.cards[id].pin_prompt {
                    return Gate::Wait(Suspended {
                        ticket: prompt.wait(&self.completions),
                        stage: Stage::Pin(slot, generation),
                    });
                }
                if self.active_prompts.len() >= MAX_PROMPTS {
                    tracing::warn!(limit = MAX_PROMPTS, "PIN prompt capacity reached");
                    return Gate::Fail;
                }
                let (ticket, reply) = self.completions.secret_reply(&self.arena);
                if let Some(reply) = reply {
                    self.prompts.secret(
                        SecretRequest {
                            kind: SecretKind::Pin,
                            card: self.card_name(id),
                        },
                        reply,
                    );
                }
                match self.completions.take(ticket) {
                    Some(Completion::Secret(result)) => result,
                    _ => {
                        self.active_prompts.insert(ticket);
                        self.cards[id].pin_prompt = Some(SharedPrompt::new(ticket));
                        return Gate::Wait(Suspended {
                            ticket,
                            stage: Stage::Pin(slot, generation),
                        });
                    }
                }
            }
        };
        match result {
            Ok(pin) => Gate::Pass(Some(pin)),
            Err(PromptError::Unavailable) => Gate::Pass(None),
            Err(error) => {
                tracing::info!(%error, "PIN prompt failed");
                Gate::Fail
            }
        }
    }

    /// Close the shared prompt answered by `completion`, if `ticket` is one,
    /// and wake its waiters: a PIN error fails them all; otherwise they run
    /// their stage again. If the requester left, its PIN is discarded and
    /// waiters prompt again; an approval is cached for the peer. A PIN for a
    /// requester still present keeps its waiters until the card has decided
    /// whether it is cached (see [`Self::follow_pin`]). Returns the answer
    /// for a requester still present.
    pub(super) fn settle_prompt(
        &mut self,
        ticket: Ticket,
        completion: Completion,
    ) -> Option<Completion> {
        self.active_prompts.remove(&ticket);
        let card = self.pin_prompt_card(ticket);
        let pin = card.and_then(|id| self.cards[id].pin_prompt.as_ref());
        if pin.is_some_and(|p| p.owner) && matches!(completion, Completion::Secret(Ok(_))) {
            return Some(completion);
        }
        let (prompt, key) = if let Some(id) = card {
            (self.cards[id].pin_prompt.take()?, None)
        } else if let Some(key) = self
            .confirm_prompts
            .iter()
            .find_map(|(key, p)| (p.ticket == ticket).then_some(*key))
        {
            (self.confirm_prompts.remove(&key)?, Some(key))
        } else {
            return Some(completion);
        };
        let owner = prompt.owner;
        let completion = match completion {
            Completion::Secret(Ok(_)) if !owner => None,
            completion => Some(completion),
        };
        match &completion {
            Some(Completion::Secret(Err(error))) => {
                for waiter in prompt.waiters {
                    let error = Completion::Secret(Err(error.duplicate()));
                    self.completions.post(waiter, error);
                }
            }
            Some(Completion::Confirm(Ok(()))) if !owner => {
                if let Some(key) = key {
                    self.approve(key, Instant::now());
                }
                prompt.retry(&self.completions);
            }
            _ => prompt.retry(&self.completions),
        }
        completion.filter(|_| owner)
    }

    /// The owner of PIN prompt `ticket` resumed with its PIN: its waiters
    /// now wait for the card job verifying it, or run again if it has none.
    pub(super) fn follow_pin(&mut self, ticket: Ticket, progress: &Progress) {
        let Some(id) = self.pin_prompt_card(ticket) else {
            return;
        };
        let prompt = self.cards[id].pin_prompt.as_mut().expect("found");
        match progress {
            Progress::Pending(job) if matches!(job.stage, Stage::Card(_)) => {
                prompt.ticket = job.ticket
            }
            _ => self.release(ticket),
        }
    }

    /// Wake the waiters held on `ticket` to run their stage again: they use
    /// the PIN if it was cached, or prompt.
    pub(super) fn release(&mut self, ticket: Ticket) {
        if let Some(id) = self.pin_prompt_card(ticket) {
            let prompt = self.cards[id].pin_prompt.take().expect("found");
            prompt.retry(&self.completions);
        }
    }

    /// The card whose PIN prompt (or the job verifying its PIN) is `ticket`.
    fn pin_prompt_card(&self, ticket: Ticket) -> Option<CardId> {
        let prompt = |c: &super::Card| c.pin_prompt.as_ref().is_some_and(|p| p.ticket == ticket);
        (self.cards.iter()).find_map(|(&id, c)| prompt(c).then_some(id))
    }

    /// The requester of `ticket` left. A shared prompt stays outstanding
    /// while anyone waits for it; a queued card job is dropped, releasing
    /// waiters on its PIN, as are a listing's queued jobs.
    pub(crate) fn abandon(&mut self, ticket: Ticket) {
        let mut jobs = vec![ticket];
        jobs.extend(
            self.listings
                .remove(&ticket)
                .into_iter()
                .flatten()
                .map(|j| j.0),
        );
        for card in self.cards.values_mut() {
            let queued = card.queue.len();
            card.queue.retain(|(queued, ..)| !jobs.contains(queued));
            if card.queue.len() < queued {
                // A queued owner's PIN job: its waiters prompt again.
                if let Some(prompt) = card.pin_prompt.take_if(|p| jobs.contains(&p.ticket)) {
                    prompt.retry(&self.completions);
                }
            }
        }
        let mut prompts = (self.cards.values_mut())
            .filter_map(|c| c.pin_prompt.as_mut())
            .chain(self.confirm_prompts.values_mut());
        let Some(prompt) = prompts.find(|p| p.ticket == ticket || p.waiters.contains(&ticket))
        else {
            self.active_prompts.remove(&ticket);
            return self.completions.abandon(ticket);
        };
        if prompt.ticket == ticket {
            prompt.owner = false;
        } else {
            prompt.waiters.retain(|&waiter| waiter != ticket);
        }
        if prompt.owner || !prompt.waiters.is_empty() {
            return;
        }
        let orphan = prompt.ticket;
        if let Some(id) = self.pin_prompt_card(orphan) {
            self.cards[id].pin_prompt = None;
        } else {
            self.confirm_prompts.retain(|_, p| p.ticket != orphan);
        }
        self.active_prompts.remove(&orphan);
        self.completions.abandon(orphan);
    }

    /// Dispose of an answer nobody awaits; a shared prompt's still reaches
    /// its waiters.
    pub(crate) fn discard(&mut self, ticket: Ticket, completion: Completion) {
        drop(self.settle(ticket, completion));
        self.release(ticket);
    }
}
