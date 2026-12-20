// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Confirmation policy and the per-peer approval cache.

use super::{
    Agent, CardId, Gate, Generation, PeerClass, Stage, Suspended,
    completions::Completion,
    connection::Binding,
    shared_prompt::{MAX_PROMPTS, SharedPrompt},
};
use crate::{
    Connection, Guid, Slot,
    prompt::{ConfirmRequest, Operation, PromptError},
};
use std::time::{Duration, Instant};

/// Whether a client must be authorized before using a private card operation.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConfirmationMode {
    #[default]
    Never,
    /// Require consent for every connection. Approval is cached per socket,
    /// and across sockets only for the same OS-reported UID, PID and binding
    /// class. Each hit restarts the matched entry's 15-second window; a hit on
    /// the socket's own entry does not renew the peer entry.
    Cached,
    /// Require consent for every private operation without caching approvals.
    Always,
}

const CONFIRM_CACHE_TIME: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum ConfirmationClass {
    Unbound,
    Forwarded,
}

/// What a cached approval covers: the binding class, and for an agent
/// serving enrolled cards also the card and slot the prompt named and the
/// generation it was given in, so a trust change (a card re-enrolled under
/// its GUID, say) voids it.
pub(super) type ConfirmScope = (ConfirmationClass, Option<(Option<Guid>, Slot, Generation)>);

impl Agent {
    /// Require confirmation per `mode`. Any prompt error denies.
    #[cfg(test)]
    pub(crate) fn set_confirmation(&mut self, mode: ConfirmationMode) {
        self.cards.first_mut().policy.confirm = mode;
    }

    /// Whether a cached approval covers this connection. A hit restarts the
    /// matched entry's window (and the socket's, on a peer hit).
    fn confirmation_cached(&mut self, connection: &mut Connection, class: ConfirmScope) -> bool {
        let now = Instant::now();
        if connection.last_confirmation.is_some_and(|(prior, last)| {
            prior == class && now.duration_since(last) < CONFIRM_CACHE_TIME
        }) {
            connection.last_confirmation = Some((class, now));
            tracing::debug!("confirmation cache hit");
            return true;
        }
        if let Some(peer) = connection.peer
            && let Some(last) = self.confirmations.get_mut(&(peer, class))
            && now.duration_since(*last) < CONFIRM_CACHE_TIME
        {
            *last = now;
            connection.last_confirmation = Some((class, now));
            tracing::debug!("peer confirmation cache hit");
            return true;
        }
        false
    }

    pub(super) fn approve(&mut self, key: PeerClass, at: Instant) {
        self.confirmations
            .retain(|_, last| at.duration_since(*last) < CONFIRM_CACHE_TIME);
        self.confirmations.insert(key, at);
    }

    /// Consent per card `id`'s confirmation mode, or per `answer` once the
    /// prompt has one. Under `Cached`, a request whose approval would be
    /// cached for its peer waits for an outstanding prompt of the same peer
    /// and class, then checks the cache again.
    pub(super) fn confirm_gate(
        &mut self,
        connection: &mut Connection,
        id: CardId,
        slot: Slot,
        operation: Operation,
        answer: Option<Result<(), PromptError>>,
    ) -> Gate<()> {
        let card = &self.cards[id];
        let (mode, guid, generation) = (card.policy.confirm, card.guid, card.generation);
        let _span = tracing::debug_span!("agent_confirm", slot = %slot, ?mode).entered();
        let cached = match mode {
            ConfirmationMode::Never => return Gate::Pass(()),
            ConfirmationMode::Cached => true,
            ConfirmationMode::Always => false,
        };
        let target = (self.serving.is_some()).then_some((guid, slot, generation));
        let class = (connection.confirmation_class(), target);
        if cached && self.confirmation_cached(connection, class) {
            return Gate::Pass(());
        }
        let shared = connection.peer.filter(|_| cached).map(|peer| (peer, class));
        let result = match answer {
            Some(result) => result,
            None => {
                if let Some(prompt) = shared.and_then(|key| self.confirm_prompts.get_mut(&key)) {
                    return Gate::Wait(Suspended {
                        ticket: prompt.wait(&self.completions),
                        stage: Stage::Confirm(slot, generation),
                    });
                }
                if self.active_prompts.len() >= MAX_PROMPTS {
                    tracing::warn!(limit = MAX_PROMPTS, "confirmation prompt capacity reached");
                    return Gate::Fail;
                }
                let request = ConfirmRequest {
                    slot,
                    operation,
                    forwarded: connection.binding == Binding::Forwarding,
                    pid: connection.peer_pid(),
                    guid,
                    card: self.card_name(id),
                };
                let (ticket, reply) = self.completions.confirm_reply();
                self.prompts.confirm(request, reply);
                match self.completions.take(ticket) {
                    Some(Completion::Confirm(result)) => result,
                    _ => {
                        self.active_prompts.insert(ticket);
                        if let Some(key) = shared {
                            self.confirm_prompts.insert(key, SharedPrompt::new(ticket));
                        }
                        return Gate::Wait(Suspended {
                            ticket,
                            stage: Stage::Confirm(slot, generation),
                        });
                    }
                }
            }
        };
        let allowed = match result {
            Ok(()) => true,
            Err(error) => {
                tracing::debug!(%error, "confirmation refused");
                false
            }
        };
        if allowed && cached {
            let approved = Instant::now();
            connection.last_confirmation = Some((class, approved));
            if let Some(key) = shared {
                self.approve(key, approved);
            }
        }
        tracing::info!(allowed, "confirmation decision");
        if allowed { Gate::Pass(()) } else { Gate::Fail }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use crate::agent::PeerIdentity;
    use crate::{agent::tests::*, prompt::PromptError};
    #[cfg(unix)]
    use piv::test_support::SimKey;

    fn confirm(agent: &mut Agent, connection: &mut Connection) -> bool {
        let id = agent.cards.first();
        match agent.confirm_gate(connection, id, Slot::AUTHENTICATION, Operation::Sign, None) {
            Gate::Pass(()) => true,
            Gate::Fail => false,
            Gate::Wait(_) => panic!("inline prompts never suspend"),
        }
    }
    #[cfg(unix)]
    #[test]
    fn confirmation_cache_uses_peer_and_binding_class() {
        let mut agent = agent(false);
        let prompts = Scripted::confirming(|| Ok(()));
        agent.set_prompts(prompts.clone());
        agent.set_confirmation(ConfirmationMode::Cached);
        let peer = PeerIdentity {
            uid: 501,
            pid: 1234,
        };
        let mut first = Connection::with_peer(Some(peer));
        let mut same_process = Connection::with_peer(Some(peer));
        let mut other_pid = Connection::with_peer(Some(PeerIdentity { pid: 1235, ..peer }));
        let mut other_uid = Connection::with_peer(Some(PeerIdentity { uid: 502, ..peer }));
        let mut unknown = Connection::default();
        assert!(confirm(&mut agent, &mut first));
        assert!(confirm(&mut agent, &mut same_process));
        assert_eq!(prompts.asked(), 1);
        assert!(confirm(&mut agent, &mut other_pid));
        assert!(confirm(&mut agent, &mut other_uid));
        assert!(confirm(&mut agent, &mut unknown));
        assert_eq!(prompts.asked(), 4);

        // A forwarded bind cannot reuse approval from an unbound socket,
        // even when the kernel reports the same UID and PID.
        same_process.binding = Binding::Forwarding;
        assert!(confirm(&mut agent, &mut same_process));
        assert_eq!(prompts.asked(), 5);
        first.binding = Binding::Forwarding;
        assert!(confirm(&mut agent, &mut first));
        assert_eq!(prompts.asked(), 5);
        unknown.binding = Binding::Forwarding;
        assert!(confirm(&mut agent, &mut unknown));
        assert_eq!(prompts.asked(), 6);

        let mut authentication = Connection {
            binding: Binding::Authentication,
            ..Default::default()
        };
        assert!(confirm(&mut agent, &mut authentication));
        assert_eq!(prompts.asked(), 7);
    }

    #[test]
    fn all_confirmation_prompts_on_every_operation() {
        let mut agent = agent(false);
        let prompts = Scripted::confirming(|| Ok(()));
        agent.set_prompts(prompts.clone());
        agent.set_confirmation(ConfirmationMode::Always);
        let mut connection = Connection {
            binding: Binding::Authentication,
            ..Default::default()
        };
        assert!(confirm(&mut agent, &mut connection));
        assert!(confirm(&mut agent, &mut connection));
        assert_eq!(prompts.asked(), 2);
    }

    #[test]
    fn any_confirmation_error_denies() {
        let mut agent = agent(false);
        agent.set_confirmation(ConfirmationMode::Always);
        assert!(!confirm(&mut agent, &mut Connection::default()));
        let errors: [fn() -> Result<(), PromptError>; 5] = [
            || Err(PromptError::Unavailable),
            || Err(PromptError::Cancelled),
            || Err(PromptError::Timeout),
            || Err(PromptError::Denied),
            || Err(PromptError::Io(std::io::ErrorKind::BrokenPipe.into())),
        ];
        for error in errors {
            agent.set_prompts(Scripted::confirming(error));
            assert!(!confirm(&mut agent, &mut Connection::default()));
        }
        agent.set_prompts(Scripted::confirming(|| Ok(())));
        assert!(confirm(&mut agent, &mut Connection::default()));
    }

    #[cfg(unix)]
    #[test]
    fn queued_confirmation_rechecks_cache() {
        let mut a = agent(false);
        insert(&mut a, Slot::CARD_AUTHENTICATION, SimKey::p256(3));
        let card_auth = key(&mut a, Slot::CARD_AUTHENTICATION);
        a.set_confirmation(ConfirmationMode::Cached);
        let prompts = Deferred::install(&mut a, false);
        let frame = sign_frame(&card_auth);
        let peer = PeerIdentity {
            uid: 501,
            pid: 1234,
        };
        let mut first = Connection::with_peer(Some(peer));
        let mut second = Connection::with_peer(Some(peer));
        let s1 = pending(start(&mut a, &mut first, &frame));
        let s2 = pending(start(&mut a, &mut second, &frame));
        assert_eq!(prompts.held(), (1, 0));
        prompts.confirm().send(Ok(()));
        assert!(signed(
            &done(next(&mut a, &mut first, &frame, s1)),
            &card_auth
        ));
        assert!(signed(
            &done(next(&mut a, &mut second, &frame, s2)),
            &card_auth
        ));
        assert_eq!(prompts.held(), (0, 0));

        // A denial is not shared: the waiter asks for itself.
        let other = PeerIdentity { pid: 1235, ..peer };
        let mut third = Connection::with_peer(Some(other));
        let mut fourth = Connection::with_peer(Some(other));
        let s3 = pending(start(&mut a, &mut third, &frame));
        let s4 = pending(start(&mut a, &mut fourth, &frame));
        prompts.confirm().send(Err(PromptError::Denied));
        assert_eq!(done(next(&mut a, &mut third, &frame, s3)), FAIL);
        let s4 = pending(next(&mut a, &mut fourth, &frame, s4));
        prompts.confirm().send(Ok(()));
        assert!(signed(
            &done(next(&mut a, &mut fourth, &frame, s4)),
            &card_auth
        ));
    }
}
