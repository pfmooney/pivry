// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Core agent requests.

use super::{
    Agent, CardId, Gate, KeyIndex, Progress, Prompt, Resumed, Stage, Suspended,
    completions::Ticket,
    connection::Binding,
    frame::{AgentFrame, encode_core, encode_identities, failure},
    worker::{CardReply, Effects, JobPin, KeyOp, Op, Value},
};
use crate::{
    Connection, Error, PinCode, Slot,
    prompt::Operation,
    ssh::{self, CardIdentity},
    valid_pin,
};
use agent_proto::{ListedIdentity, Request, Response};
use buffers::ProtectedView;
use std::collections::HashMap;

impl Agent {
    fn label(&self, id: CardId) -> Option<String> {
        self.card_name(id).map(|name| name.label)
    }

    /// Warn that a key is on each of `cards`, naming them.
    fn warn_shared(&self, cards: &[CardId]) {
        let labels: Vec<_> = cards.iter().filter_map(|&id| self.label(id)).collect();
        let cards = labels.join(", ");
        tracing::warn!(%cards, "the same key is on several present cards; not offered or used");
    }

    /// The present card holding `key`, by the cards' last listings; with
    /// one present card, that card. A key on several fails.
    fn holder(&self, key: &[u8]) -> Option<CardId> {
        let present: Vec<_> = self.present().collect();
        let holds = |id: &CardId| {
            let card = &self.cards[*id];
            let KeyIndex::Ready(ids) = &card.keys else {
                return false;
            };
            ids.iter()
                .any(|id| id.key_blob == key && card.policy.slots.allows(id.slot))
        };
        let holders: Vec<_> = present.iter().copied().filter(holds).collect();
        match (&holders[..], &present[..]) {
            ([id], _) | ([], [id]) => Some(*id),
            ([], _) => None,
            (several, _) => {
                self.warn_shared(several);
                None
            }
        }
    }

    /// The card a plain `unlock` is for: the one card of an agent without
    /// `agent.toml`; else, with a PIN, the only present card (locked or
    /// not), or the one present card that is locked; for `cached`, the one
    /// present card that is unlocked. Otherwise none, so no card loses a
    /// retry to another card's PIN.
    fn unlock_target(&self, cached: bool) -> Option<CardId> {
        if self.serving.is_none() {
            return self.cards.keys().next().copied();
        }
        if let (false, [only]) = (cached, &self.present().collect::<Vec<_>>()[..]) {
            return Some(*only);
        }
        let mut cards =
            (self.present()).filter(|&id| self.cards[id].pin_cache.get().is_some() == cached);
        match (cards.next(), cards.next()) {
            (Some(id), None) => Some(id),
            _ => {
                tracing::info!("not exactly one present card is locked; name one to unlock it");
                None
            }
        }
    }

    /// List every present card at once, in config order.
    fn list(&mut self) -> Option<Suspended> {
        let mut ids: Vec<_> = self.present().collect();
        if let Some(managed) = self.managed() {
            let order = |id: &CardId| {
                let guid = self.cards[*id].guid;
                managed
                    .served
                    .iter()
                    .position(|s| Some(s.entry.guid) == guid)
            };
            ids.sort_by_key(order);
        }
        let jobs = (ids.into_iter())
            .map(|id| {
                (
                    self.submit(id, Op::Identities, JobPin::None).ticket,
                    id,
                    None,
                )
            })
            .collect::<Vec<_>>();
        let ticket = self.completions.ticket();
        (!jobs.is_empty()).then(|| {
            self.listings.insert(ticket, jobs);
            let stage = Stage::List;
            Suspended { ticket, stage }
        })
    }

    /// Record a card's part of a listing; once every card has answered,
    /// post the listing. Returns `reply` if it is no listing's part.
    pub(super) fn gather(
        &mut self,
        ticket: Ticket,
        reply: Box<CardReply>,
    ) -> Option<Box<CardReply>> {
        let Some((&listing, jobs)) =
            (self.listings.iter_mut()).find(|(_, jobs)| jobs.iter().any(|job| job.0 == ticket))
        else {
            return Some(reply);
        };
        let job = jobs.iter_mut().find(|job| job.0 == ticket)?;
        job.2 = Some(match reply.value {
            Ok(Value::Identities(ids)) => Ok(ids),
            Ok(_) => Err(Error::CardChanged),
            Err(error) => Err(error),
        });
        if jobs.iter().any(|job| job.2.is_none()) {
            return None;
        }
        let (mut listed, mut error) = (Vec::new(), None);
        for (_, id, result) in self.listings.remove(&listing)? {
            match result? {
                Ok(ids) => listed.push((id, ids)),
                Err(e) => error = error.or(Some(e)),
            }
        }
        let value = match error {
            Some(error) if listed.is_empty() => Err(error),
            _ => Ok(Value::Listed(listed)),
        };
        let effects = Effects::None;
        (self.completions).post(listing, CardReply { value, effects }.into());
        None
    }

    /// The cards' keys their policies expose, 9D last, as `label/slot`
    /// (pivy's comment without `agent.toml`). A key on several cards is
    /// left out.
    fn identities(
        &self,
        cards: &[(CardId, Vec<CardIdentity>)],
    ) -> Result<AgentFrame, agent_proto::Error> {
        let live = |id: &CardId| self.cards.get(id).filter(|c| !c.retired);
        let mut holders: HashMap<&[u8], Vec<CardId>> = HashMap::new();
        for (id, ids) in cards {
            let Some(card) = live(id) else {
                continue;
            };
            for key in ids.iter().filter(|key| card.policy.slots.allows(key.slot)) {
                let holder = holders.entry(&key.key_blob).or_default();
                if !holder.contains(id) {
                    holder.push(*id);
                }
            }
        }
        for shared in holders.values().filter(|h| h.len() > 1) {
            self.warn_shared(shared);
        }
        let mut listed = Vec::new();
        for (id, ids) in cards {
            let Some(card) = live(id) else {
                continue;
            };
            let (policy, label) = (card.policy, self.label(*id));
            let exposed = ids.iter().filter(|id| policy.slots.allows(id.slot));
            for id in exposed.filter(|id| holders[id.key_blob.as_slice()].len() == 1) {
                let comment = match &label {
                    Some(label) => format!("{label}/{}", id.slot.to_string().to_lowercase()),
                    None => ssh::key_comment(id.slot, &id.subject),
                };
                listed.push((id.slot == Slot::KEY_MANAGEMENT, comment, &id.key_blob));
            }
        }
        listed.sort_by_key(|(last, ..)| *last);
        encode_identities(listed.iter().map(|(_, comment, key)| ListedIdentity {
            key,
            comment: comment.as_bytes(),
        }))
    }

    /// Route `key` to the card holding it and resolve its slot there,
    /// apply that card's slot filter, the 9D rule, confirmation and the PIN
    /// gate to a `private` operation, then run `op` on the slot. Passes the
    /// operation's value.
    pub(super) fn key_operation(
        &mut self,
        connection: &mut Connection,
        key: &[u8],
        private: Option<Operation>,
        resumed: Option<Resumed>,
        op: KeyOp,
    ) -> Gate<Value> {
        if private.is_some() && connection.denied {
            return Gate::Fail;
        }
        let (id, slot, prompt) = match resumed {
            None => return self.route(key),
            Some(Resumed::Listed(_)) => return self.resolve(key),
            Some(Resumed::Slot(id, slot)) if self.cards.contains_key(&id) => {
                (id, slot, Prompt::Confirm(None))
            }
            // Prompted for a card, policy or trust identity since changed:
            // fail rather than skip a confirmation the new policy may
            // require, or apply an answer given for another card.
            Some(Resumed::Prompt(slot, generation, prompt)) => {
                match self.cards.by_generation(generation) {
                    Some(id) => (id, Some(slot), prompt),
                    None => {
                        tracing::info!("policy or card changed during a prompt; request failed");
                        return Gate::Fail;
                    }
                }
            }
            Some(Resumed::Card(value)) => return Gate::Pass(value),
            Some(Resumed::Slot(..) | Resumed::Failed(_)) => return Gate::Fail,
        };
        self.gate(connection, id, slot, private, prompt)
            .and_then(|(slot, pin)| {
                let key = key.to_vec();
                Gate::Wait(self.submit(id, Op::Key { key, slot, op }, pin))
            })
    }

    /// Choose `key`'s card, first listing the present cards if several are
    /// and one is unlisted, or one failed and no other holds `key` (a failed
    /// listing does not hide a known key on another card). A client may
    /// sign with a key it already knows, without first asking for
    /// identities.
    fn route(&mut self, key: &[u8]) -> Gate<Value> {
        let any =
            |index: fn(&KeyIndex) -> bool| self.present().any(|id| index(&self.cards[id].keys));
        let unknown = any(|keys| matches!(keys, KeyIndex::Unknown));
        let failed = any(|keys| matches!(keys, KeyIndex::Failed));
        if self.present().count() > 1
            && (unknown || failed && self.holder(key).is_none())
            && let Some(listing) = self.list()
        {
            return Gate::Wait(listing);
        }
        self.resolve(key)
    }

    /// Resolve `key`'s slot on the card holding it.
    fn resolve(&mut self, key: &[u8]) -> Gate<Value> {
        let Some(id) = self.holder(key) else {
            return Gate::Fail;
        };
        let (key, slots) = (key.to_vec(), self.cards[id].policy.slots);
        Gate::Wait(self.submit(id, Op::Resolve { key, slots }, JobPin::None))
    }

    /// Apply card `id`'s slot filter and the 9D rule to `slot`, then from
    /// `prompt` on the confirmation and PIN gates of a `private` operation.
    /// Passes the slot and the PIN to run with.
    fn gate(
        &mut self,
        connection: &mut Connection,
        id: CardId,
        slot: Option<Slot>,
        private: Option<Operation>,
        prompt: Prompt,
    ) -> Gate<(Slot, JobPin)> {
        let policy = self.cards[id].policy;
        let Some(slot) = slot.filter(|&slot| policy.slots.allows(slot)) else {
            return Gate::Fail;
        };
        let signs = matches!(private, Some(Operation::Sign | Operation::PrehashSign));
        if signs && slot == Slot::KEY_MANAGEMENT && !policy.allow_9d {
            return Gate::Fail;
        }
        match private {
            Some(operation) => (self.private_operation(connection, id, slot, operation, prompt))
                .and_then(|pin| Gate::Pass((slot, pin))),
            None => Gate::Pass((slot, JobPin::None)),
        }
    }

    pub(super) fn dispatch(
        &mut self,
        connection: &mut Connection,
        request: &Request<'_>,
        resumed: Option<Resumed>,
    ) -> Progress {
        let kind = match request {
            Request::Lock(_) => "lock",
            Request::RemoveAll => "remove_all",
            Request::Unlock(_) => "unlock",
            Request::Identities => "identities",
            Request::Sign { .. } => "sign",
            Request::Extension { .. } => "extension",
            Request::AddIdentity { .. }
            | Request::RemoveIdentity { .. }
            | Request::AddSmartcardKey { .. }
            | Request::RemoveSmartcardKey { .. } => "unsupported",
            Request::Unknown { .. } => "unknown",
        };
        let _span = tracing::debug_span!("agent_request", kind).entered();
        // A trust change applies before any card is chosen; the control
        // extensions report what it retired.
        if !matches!(request, Request::Extension { .. }) {
            self.recheck_trust();
        }
        let result = match *request {
            Request::Lock(_) | Request::Unlock(_) | Request::RemoveAll
                if connection.denied || connection.binding == Binding::Forwarding =>
            {
                tracing::info!(kind, "refused from a forwarded connection");
                encode_core(Response::Failure)
            }
            Request::Lock(_) | Request::RemoveAll => {
                self.cards.values_mut().for_each(|card| card.revoke());
                encode_core(Response::Success)
            }
            // Succeeds if the cached PIN survives a presence probe.
            Request::Unlock(ref pin) if pin.protected_bytes().is_empty() => {
                match (resumed, self.unlock_target(true)) {
                    (None, Some(id)) if self.cards[id].pin_cache.get().is_some() => {
                        return Progress::Pending(self.submit(id, Op::Probe, JobPin::Cached));
                    }
                    (Some(Resumed::Card(_)), _) => encode_core(Response::Success),
                    _ => encode_core(Response::Failure),
                }
            }
            Request::Unlock(ref pin) => match resumed {
                None => {
                    let bytes = pin.protected_bytes();
                    let pin = (valid_pin(bytes))
                        .then(|| PinCode::from_protected(&self.arena, pin).ok())
                        .flatten();
                    match (pin, self.unlock_target(false)) {
                        (Some(pin), Some(id)) => {
                            let epoch = self.cards[id].epoch;
                            let job = self.submit(id, Op::Verify, JobPin::Entered(pin, epoch));
                            return Progress::Pending(job);
                        }
                        _ => encode_core(Response::Failure),
                    }
                }
                Some(Resumed::Card(_)) => encode_core(Response::Success),
                Some(Resumed::Failed(error @ (Error::LastAttempt | Error::Blocked))) => {
                    tracing::warn!(
                        %error,
                        "unlock refused; unlock the card with PIV tooling outside the agent"
                    );
                    encode_core(Response::Failure)
                }
                Some(_) => encode_core(Response::Failure),
            },
            Request::Identities => match resumed {
                None => match self.list() {
                    Some(listing) => return Progress::Pending(listing),
                    None => self.identities(&[]),
                },
                Some(Resumed::Listed(cards)) => self.identities(&cards),
                Some(_) => encode_core(Response::Failure),
            },
            Request::Sign { key, data, flags } => {
                let op = KeyOp::Sign {
                    data: data.to_vec(),
                    flags: flags.bits(),
                };
                match self.key_operation(connection, key, Some(Operation::Sign), resumed, op) {
                    Gate::Pass(Value::Bytes(signature)) => {
                        encode_core(Response::Signature(&signature))
                    }
                    Gate::Pass(_) | Gate::Fail => encode_core(Response::Failure),
                    Gate::Wait(suspended) => return Progress::Pending(suspended),
                }
            }
            Request::Extension { name, payload } => {
                return self
                    .handle_extension(connection, name, payload, resumed)
                    .unwrap_or_else(|_| Progress::Done(failure()));
            }
            Request::AddIdentity { .. }
            | Request::RemoveIdentity { .. }
            | Request::AddSmartcardKey { .. }
            | Request::RemoveSmartcardKey { .. }
            | Request::Unknown { .. } => encode_core(Response::Failure),
        };
        // Oversized backend results cannot be sent; return ordinary agent failure.
        Progress::Done(result.unwrap_or_else(|_| failure()))
    }
}
