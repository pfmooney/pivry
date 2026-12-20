// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! SSH agent state and card policy over [`CardSource`]s, one worker per
//! card.

use crate::{
    Error, Guid, PinCode, Slot,
    card::CardSource,
    prompt::{NoPrompts, Operation, PromptError, PromptProvider},
    ssh::CardIdentity,
};
use agent_proto::Request;
use backend::PivAgentBackend;
use buffers::{Arena, ProtectedView};
use completions::{Completion, Completions, Ticket};
use frame::{failure, frame_body};
use pin_cache::PinCache;
use shared_prompt::SharedPrompt;
use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    num::NonZeroUsize,
    ops::{Deref, DerefMut, Index, IndexMut},
    sync::Arc,
    time::{Duration, Instant},
};
pub(crate) use worker::CardReply;
use worker::{Effects, JobPin, Op, Reply, Value, Work, Worker};

pub mod backend;
mod cards;
mod completions;
pub mod config;
mod confirm;
mod connection;
mod control;
mod dispatch;
mod extensions;
mod frame;
mod peer;
mod pin_cache;
mod shared_prompt;
mod slot;
#[cfg(unix)]
pub mod socket;
#[cfg(test)]
mod tests;
mod worker;

use cards::Placement;
pub use cards::{Present, ReaderSink, Seen, watch_readers};
pub use config::CardPolicy;
pub use confirm::ConfirmationMode;
pub(crate) use connection::PeerIdentity;
pub use connection::{Connection, UidPolicy};
pub use control::{CardState, CardStatus, Managed, Status};
pub use frame::AgentFrame;
pub use slot::{SlotFilter, SlotFilterError};

/// Policy and dependencies chosen before the agent starts serving requests.
pub struct AgentConfig {
    /// Maximum simultaneous socket clients.
    pub max_clients: NonZeroUsize,
    /// The card's policy; [`Agent::serving`] takes each card's own.
    pub policy: CardPolicy,
    pub uids: UidPolicy,
    /// SSH public key blob pinned for card authentication.
    pub card_auth: Option<Vec<u8>>,
    /// Idle presence probes and the maximum age of a successful 9E
    /// challenge. `None` leaves probes off and imposes no challenge age
    /// limit.
    pub card_probes: Option<CardProbes>,
    pub prompts: Arc<dyn PromptProvider>,
}

/// How often an idle served card's reader is checked, by whether a PIN is
/// cached, and how long a 9E challenge stays good. Not the reader monitor.
#[derive(Debug, Clone, Copy)]
pub struct CardProbes {
    pub with_cached_pin: Duration,
    pub without_cached_pin: Duration,
    pub card_auth_max_age: Duration,
}

/// Persistent PIN storage policy.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PinCacheMode {
    #[default]
    Enabled,
    Disabled,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            max_clients: NonZeroUsize::new(128).unwrap(),
            policy: CardPolicy::default(),
            uids: UidPolicy::default(),
            card_auth: None,
            card_probes: None,
            prompts: Arc::new(NoPrompts),
        }
    }
}

/// Agent state with optional runtime PIN retention.
pub struct Agent {
    arena: Arena,
    cards: Cards,
    /// Listings in progress, by the request's ticket: each card's job
    /// ticket, card id and reply.
    listings: HashMap<Ticket, Vec<Listing>>,
    serving: Option<Box<Serving>>,
    card_probes: Option<CardProbes>,
    prompts: Arc<dyn PromptProvider>,
    completions: Arc<Completions>,
    /// Outstanding confirmations whose approval would be cached per peer.
    confirm_prompts: HashMap<PeerClass, SharedPrompt>,
    /// Owner tickets for prompts still awaiting their provider's answer.
    active_prompts: HashSet<Ticket>,
    confirmations: HashMap<PeerClass, Instant>,
    uids: UidPolicy,
    max_clients: NonZeroUsize,
}

type Listing = (Ticket, CardId, Option<Result<Vec<CardIdentity>, Error>>);

/// An agent serving enrolled cards: its files and their state, and how it
/// starts a newly served card's worker, given its enrolled key.
struct Serving {
    managed: Managed,
    open: Open,
}

type Open = Box<dyn FnMut(Guid, Option<Vec<u8>>) -> Worker + Send>;

/// A card's key in the card table, never reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct CardId(u64);

/// A card's policy and card identity; see [`Card::generation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Generation(u64);

/// A card's PIN revocation count; see [`Card::epoch`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Epoch(u64);

/// Cards with a worker, in the order they were made: the one card of an
/// agent without `agent.toml`, or each served card once the reader monitor
/// has seen it. A retired card stays until its running job's reply arrives.
#[derive(Default)]
struct Cards {
    cards: BTreeMap<CardId, Card>,
    /// Card ids and generations, never reused.
    counter: u64,
}

impl Cards {
    fn next(&mut self) -> u64 {
        self.counter += 1;
        self.counter
    }

    fn generation(&mut self) -> Generation {
        Generation(self.next())
    }

    fn insert(
        &mut self,
        worker: Worker,
        policy: CardPolicy,
        guid: Option<Guid>,
        placement: Option<Placement>,
    ) -> CardId {
        let id = CardId(self.next());
        let card = Card {
            generation: self.generation(),
            guid,
            serial: None,
            policy,
            placement,
            retired: false,
            worker,
            queue: VecDeque::new(),
            running: None,
            epoch: Epoch::default(),
            pin_cache: PinCache::default(),
            pin_sessions: 0,
            last_presence_probe: Instant::now(),
            keys: KeyIndex::Unknown,
            pin_prompt: None,
        };
        self.cards.insert(id, card);
        id
    }

    /// The live card for `guid`.
    fn live(&self, guid: Guid) -> Option<CardId> {
        self.find(|c| c.guid == Some(guid))
    }

    /// The live card a prompt of `generation` was issued for.
    fn by_generation(&self, generation: Generation) -> Option<CardId> {
        self.find(|c| c.generation == generation)
    }

    fn find(&self, live: impl Fn(&Card) -> bool) -> Option<CardId> {
        let mut cards = self.iter().filter(|(_, c)| !c.retired && live(c));
        cards.next().map(|(&id, _)| id)
    }

    /// Drop card `id`, idle; waiters on its PIN prompt run again and fail.
    fn remove_card(&mut self, id: CardId, completions: &Completions) {
        if let Some(prompt) = self.cards.remove(&id).and_then(|c| c.pin_prompt) {
            prompt.retry(completions);
        }
    }

    #[cfg(test)]
    fn first(&self) -> CardId {
        *self.keys().next().expect("a card")
    }

    #[cfg(test)]
    fn first_mut(&mut self) -> &mut Card {
        self.values_mut().next().expect("a card")
    }
}

impl Deref for Cards {
    type Target = BTreeMap<CardId, Card>;
    fn deref(&self) -> &Self::Target {
        &self.cards
    }
}

impl DerefMut for Cards {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.cards
    }
}

impl Index<CardId> for Cards {
    type Output = Card;
    fn index(&self, id: CardId) -> &Card {
        &self.cards[&id]
    }
}

impl IndexMut<CardId> for Cards {
    fn index_mut(&mut self, id: CardId) -> &mut Card {
        self.cards.get_mut(&id).expect("a card in the table")
    }
}

/// The event loop owns this card's queue and PIN cache. It applies each
/// worker reply before granting a cached PIN to the next job.
struct Card {
    /// Advanced, from the table's counter, whenever the card's policy or
    /// card changes and when it retires. A key job, confirmation or PIN
    /// prompt from an older generation fails rather than run under another
    /// policy or on another card.
    generation: Generation,
    /// The worker's pinned card and its YubiKey serial, as of its latest
    /// reply.
    guid: Option<Guid>,
    serial: Option<u32>,
    policy: CardPolicy,
    /// Where the monitor saw a served card; a served card that leaves it
    /// retires. `None` for the one card of an agent without `agent.toml`,
    /// which has no monitor and is always used.
    placement: Option<Placement>,
    /// No new job is accepted, and a running job's reply fails.
    retired: bool,
    worker: Worker,
    /// Jobs waiting for the worker, with the generation they were
    /// authorized under.
    queue: VecDeque<(Ticket, Op, JobPin, Generation)>,
    /// The job on the worker or whose reply is not yet applied. A retired
    /// job stays here until its reply arrives: the mailbox holds one job.
    running: Option<Running>,
    /// Advanced by `Lock`, `RemoveAll` and every PIN revocation.
    epoch: Epoch,
    pin_cache: PinCache,
    /// [`PivAgentBackend::unauthenticated_sessions`] when the PIN was cached.
    pin_sessions: u64,
    last_presence_probe: Instant,
    /// The routing index, as of the card's latest listing reply, including
    /// a failed listing so another card's known key can still be used.
    /// Only a reply replaces it: a request routing from a listing it
    /// gathered must not lose a part to a later listing still running.
    keys: KeyIndex,
    /// The one outstanding PIN prompt for this card.
    pin_prompt: Option<SharedPrompt>,
}

struct Running {
    ticket: Ticket,
    /// The job is an identities listing.
    listing: bool,
}

enum KeyIndex {
    Unknown,
    Ready(Vec<CardIdentity>),
    Failed,
}

impl Card {
    fn caches_pin(&self) -> bool {
        self.policy.pin_cache == PinCacheMode::Enabled
    }

    fn revoke(&mut self) {
        self.epoch.0 += 1;
        if self.pin_cache.clear() {
            tracing::info!("cached PIN cleared");
        }
    }

    /// Cache `pin`, tied to the card it was just verified on.
    fn cache_pin(&mut self, pin: PinCode, sessions: u64) {
        self.pin_sessions = sessions;
        if self.caches_pin() {
            self.pin_cache.store(pin);
        }
        self.last_presence_probe = Instant::now();
    }
}

type PeerClass = (PeerIdentity, confirm::ConfirmScope);

/// The result of handling a request: a reply, or a suspension until a
/// prompt answers.
#[derive(Debug)]
pub(crate) enum Progress {
    Done(AgentFrame),
    Pending(Suspended),
}

/// A request waiting for the answer to `ticket`. The request bytes stay
/// with the caller and are decoded again on resume.
#[derive(Debug)]
pub(crate) struct Suspended {
    pub(crate) ticket: Ticket,
    stage: Stage,
}

/// The stage a request suspended in, naming the one answer it expects
/// (see [`Resumed::new`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// A key's slot on card `id`.
    Resolve(CardId),
    /// A listing of the present cards.
    List,
    /// A card job's value of this kind.
    Card(Reply),
    /// A prompt, with the slot it is for and its card's generation.
    Confirm(Slot, Generation),
    Pin(Slot, Generation),
}

/// A suspended request's answer, in the shape its stage expects.
enum Resumed {
    /// The key's slot on that card, if it holds the key.
    Slot(CardId, Option<Slot>),
    Listed(Vec<(CardId, Vec<CardIdentity>)>),
    Card(Value),
    /// A card job failed, at any card stage.
    Failed(Error),
    Prompt(Slot, Generation, Prompt),
}

/// A private operation's next prompt, with its answer once given; `None`
/// asks (again).
enum Prompt {
    Confirm(Option<Result<(), PromptError>>),
    /// Confirmation is done.
    Pin(Option<Result<PinCode, PromptError>>),
}

impl Resumed {
    /// `completion` as `stage` expects it; `None` if it is another kind.
    fn new(stage: Stage, completion: Completion) -> Option<Self> {
        let prompt = |prompt| match stage {
            Stage::Confirm(slot, g) | Stage::Pin(slot, g) => Some(Self::Prompt(slot, g, prompt)),
            _ => None,
        };
        match (stage, completion) {
            (Stage::Confirm(..), Completion::Confirm(answer)) => {
                prompt(Prompt::Confirm(Some(answer)))
            }
            (Stage::Confirm(..), Completion::Retry) => prompt(Prompt::Confirm(None)),
            (Stage::Pin(..), Completion::Secret(answer)) => prompt(Prompt::Pin(Some(answer))),
            (Stage::Pin(..), Completion::Retry) => prompt(Prompt::Pin(None)),
            (_, Completion::Card(reply)) => match (stage, reply.value) {
                (Stage::Resolve(_) | Stage::List | Stage::Card(_), Err(e)) => Some(Self::Failed(e)),
                (Stage::Resolve(id), Ok(Value::Slot(slot))) => Some(Self::Slot(id, slot)),
                (Stage::List, Ok(Value::Listed(cards))) => Some(Self::Listed(cards)),
                (Stage::Card(kind), Ok(value)) => value.is(kind).then_some(Self::Card(value)),
                _ => None,
            },
            _ => None,
        }
    }
}

enum Gate<T> {
    Pass(T),
    Fail,
    Wait(Suspended),
}

impl<T> Gate<T> {
    /// The next gate, once this one passes.
    fn and_then<U>(self, next: impl FnOnce(T) -> Gate<U>) -> Gate<U> {
        match self {
            Self::Pass(value) => next(value),
            Self::Fail => Gate::Fail,
            Self::Wait(suspended) => Gate::Wait(suspended),
        }
    }
}

/// A worker for `backend`, with the challenge age limit `probes` sets.
fn worker<S: CardSource>(mut backend: PivAgentBackend<S>, probes: Option<CardProbes>) -> Worker {
    if let Some(probes) = probes {
        backend.set_card_auth_max_age(probes.card_auth_max_age);
    }
    Worker::new(backend)
}

impl Agent {
    /// An agent for the one card `source` finds (`pivy-agent`). Request
    /// frames, prompted PINs and secret replies are allocated from
    /// `arena`; card sessions use the source's own.
    pub fn new<S: CardSource>(arena: &Arena, source: S, config: AgentConfig) -> Self {
        let mut agent = Self::empty(arena, &config);
        let mut backend = PivAgentBackend::new(source);
        if let Some(key) = config.card_auth {
            backend.set_card_auth(key);
        }
        let worker = worker(backend, config.card_probes);
        agent.cards.insert(worker, config.policy, None, None);
        agent
    }

    /// An agent serving the cards `managed` names, opening each with `open`
    /// once the reader monitor ([`Self::reader_sink`]) reports it.
    pub fn serving<S: CardSource>(
        arena: &Arena,
        managed: Managed,
        mut open: impl FnMut(Guid) -> S + Send + 'static,
        config: AgentConfig,
    ) -> Self {
        let mut agent = Self::empty(arena, &config);
        let probes = config.card_probes;
        let open = Box::new(move |guid, key| {
            let mut backend = PivAgentBackend::new(open(guid));
            backend.serve_enrolled(key);
            worker(backend, probes)
        });
        agent.serving = Some(Box::new(Serving { managed, open }));
        agent.rebuild();
        agent
    }

    fn empty(arena: &Arena, config: &AgentConfig) -> Self {
        Self {
            arena: arena.clone(),
            cards: Cards::default(),
            listings: HashMap::new(),
            serving: None,
            card_probes: config.card_probes,
            prompts: Arc::clone(&config.prompts),
            completions: Arc::default(),
            confirm_prompts: HashMap::new(),
            active_prompts: HashSet::new(),
            confirmations: HashMap::new(),
            uids: config.uids.clone(),
            max_clients: config.max_clients,
        }
    }

    fn managed(&self) -> Option<&Managed> {
        self.serving.as_ref().map(|s| &s.managed)
    }

    fn managed_mut(&mut self) -> Option<&mut Managed> {
        self.serving.as_mut().map(|s| &mut s.managed)
    }

    /// The cards requests may use: the live ones. A served card the
    /// monitor no longer sees has retired.
    fn present(&self) -> impl Iterator<Item = CardId> + '_ {
        (self.cards.iter())
            .filter(|(_, c)| !c.retired)
            .map(|(&id, _)| id)
    }

    /// Enable or disable persistent PIN storage for the first card.
    #[cfg(test)]
    pub(crate) fn set_pin_cache(&mut self, enabled: bool) {
        let pin_cache = if enabled {
            PinCacheMode::Enabled
        } else {
            PinCacheMode::Disabled
        };
        let id = self.cards.first();
        let policy = self.cards[id].policy;
        self.set_policy(
            id,
            CardPolicy {
                pin_cache,
                ..policy
            },
        );
    }

    /// Disabling the PIN cache wipes a held PIN.
    fn set_policy(&mut self, id: CardId, policy: CardPolicy) {
        if policy != self.cards[id].policy {
            self.cards[id].generation = self.cards.generation();
        }
        let card = &mut self.cards[id];
        card.policy = policy;
        if !card.caches_pin() {
            card.pin_cache.clear();
        }
    }

    /// Prompts for a PIN when the cache is empty or disabled, and for
    /// confirmation. Without one, every prompt is `Unavailable`: no PIN
    /// (the card's own policy decides) and confirmation denied.
    #[cfg(test)]
    pub(crate) fn set_prompts(&mut self, prompts: Arc<dyn PromptProvider>) {
        self.prompts = prompts;
    }

    /// Confirm a private operation on card `id`'s `slot` from `prompt` on,
    /// then choose its PIN: the cached one, or a prompted one when the
    /// cache is empty or off. An `Unavailable` prompt runs it without a
    /// PIN; `Fail` means denial, a failed prompt or a PIN that is not 4 to
    /// 8 bytes. The caller has checked a resumed prompt's generation.
    fn private_operation(
        &mut self,
        connection: &mut Connection,
        id: CardId,
        slot: Slot,
        operation: Operation,
        prompt: Prompt,
    ) -> Gate<JobPin> {
        let confirmed = match prompt {
            Prompt::Pin(answer) => Gate::Pass(answer),
            Prompt::Confirm(answer) => (self.confirm_gate(connection, id, slot, operation, answer))
                .and_then(|()| Gate::Pass(None)),
        };
        confirmed.and_then(|answer| {
            let card = &self.cards[id];
            if card.caches_pin() && card.pin_cache.get().is_some() {
                return Gate::Pass(JobPin::Cached);
            }
            let epoch = card.epoch;
            (self.pin_gate(id, slot, answer))
                .and_then(|pin| Gate::Pass(pin.map_or(JobPin::None, |p| JobPin::Entered(p, epoch))))
        })
    }

    /// Queue a job for card `id`, suspended in the stage expecting its
    /// reply (a listing's part goes to [`Self::gather`] instead); the reply
    /// arrives as a completion. A card gone or retired fails it.
    fn submit(&mut self, id: CardId, op: Op, pin: JobPin) -> Suspended {
        let ticket = self.completions.ticket();
        let stage = match &op {
            Op::Resolve { .. } => Stage::Resolve(id),
            Op::Identities => Stage::List,
            Op::Key { op, .. } => Stage::Card(op.reply()),
            _ => Stage::Card(Reply::Done),
        };
        match self.cards.get_mut(&id).filter(|c| !c.retired) {
            Some(card) => {
                card.queue.push_back((ticket, op, pin, card.generation));
                self.hand_off(id);
            }
            None => (self.completions).post(ticket, CardReply::failed(Error::CardChanged).into()),
        }
        Suspended { ticket, stage }
    }

    /// Start card `id`'s queued jobs while its worker is idle, granting the
    /// cached PIN as each one starts. Trust is checked first, and may
    /// retire the card. A key job whose slot and confirmation checks ran
    /// under an older generation fails.
    fn hand_off(&mut self, id: CardId) {
        let idle = |c: &Card| c.running.is_none() && !c.queue.is_empty();
        if self.cards.get(&id).is_some_and(idle) {
            self.recheck_trust();
        }
        let Some(card) = self.cards.get_mut(&id) else {
            return;
        };
        while card.running.is_none()
            && let Some((ticket, op, pin, generation)) = card.queue.pop_front()
        {
            let failed = if matches!(op, Op::Key { .. }) && generation != card.generation {
                tracing::info!("policy changed while a key operation was queued; it failed");
                Some(Error::CardChanged)
            } else if matches!(pin, JobPin::Cached) && card.pin_cache.get().is_none() {
                Some(Error::CachedPinWithheld)
            } else {
                None
            };
            if let Some(error) = failed {
                self.completions
                    .post(ticket, CardReply::failed(error).into());
                continue;
            }
            let grant = (card.pin_cache.grant()).filter(|_| matches!(pin, JobPin::Cached));
            let grant = grant.map(|pin| (pin, card.pin_sessions));
            if grant.is_some() || matches!(op, Op::Probe) {
                card.last_presence_probe = Instant::now();
            }
            let reader = card.placement.as_ref().map(|p| p.reader.clone());
            let listing = matches!(op, Op::Identities);
            let work = Work {
                ticket,
                op,
                pin,
                grant,
                reader,
            };
            let started = card.worker.start(work, &self.completions);
            card.running = started.then_some(Running { ticket, listing });
        }
    }

    /// Apply a card reply's PIN effects to its card, then start the card's
    /// next job. A retired card's reply fails, and its card and entered PIN
    /// are not adopted.
    fn apply(&mut self, ticket: Ticket, reply: &mut CardReply) {
        if let Err(error) = &reply.value {
            tracing::debug!(%error, kind = ?error.kind(), "agent card error");
        }
        let effects = std::mem::replace(&mut reply.effects, Effects::None);
        let Effects::Ran {
            revoke,
            sessions,
            pin,
            guid,
            serial,
        } = effects
        else {
            return;
        };
        let running = |c: &Card| c.running.as_ref().is_some_and(|r| r.ticket == ticket);
        let Some(id) = (self.cards.iter()).find_map(|(&id, c)| running(c).then_some(id)) else {
            debug_assert!(false, "a reply from no running job");
            return;
        };
        let generation = self.cards.generation();
        let card = &mut self.cards[id];
        let listing = card.running.take().is_some_and(|r| r.listing);
        let ok = reply.value.is_ok() && !card.retired;
        if card.retired {
            *reply = CardReply::failed(Error::CardChanged);
        } else {
            if guid != card.guid {
                card.generation = generation;
            }
            (card.guid, card.serial) = (guid, serial);
            if listing {
                card.keys = match &reply.value {
                    Ok(Value::Identities(ids)) => KeyIndex::Ready(ids.clone()),
                    _ => KeyIndex::Failed,
                };
            }
        }
        // Decide on an entered PIN before a revocation advances the epoch.
        let keep = match pin {
            JobPin::Entered(pin, epoch) if ok && epoch == card.epoch => Some(pin),
            _ => None,
        };
        if revoke || card.pin_cache.get().is_some() && sessions != card.pin_sessions {
            card.revoke();
        }
        if let Some(pin) = keep {
            card.cache_pin(pin, sessions);
        }
        if card.retired {
            self.cards.remove_card(id, &self.completions);
        } else {
            self.hand_off(id);
        }
    }

    pub(crate) fn completions(&self) -> &Completions {
        &self.completions
    }

    #[cfg(test)]
    pub(crate) fn set_slot_filter(&mut self, slots: SlotFilter) {
        self.cards.first_mut().policy.slots = slots;
    }

    /// When card `id` is due an idle reader check; never while its worker
    /// is busy.
    fn probe_due(&self, id: CardId) -> Option<Instant> {
        let (policy, card) = (self.card_probes?, &self.cards[id]);
        let wait = match card.pin_cache.get() {
            Some(_) => policy.with_cached_pin,
            None => policy.without_cached_pin,
        };
        let due = card.last_presence_probe + wait.max(Duration::from_millis(1));
        card.running.is_none().then_some(due)
    }

    /// Next idle reader check, if configured. Private operations also check
    /// the reader immediately before using a cached PIN.
    pub(crate) fn next_presence_probe(&self) -> Option<Instant> {
        self.present().filter_map(|id| self.probe_due(id)).min()
    }

    pub(crate) fn probe_presence_if_due(&mut self, now: Instant) {
        let due = (self.present())
            .filter(|&id| self.probe_due(id).is_some_and(|due| now >= due))
            .map(|id| (id, self.cards[id].pin_cache.get().is_some()));
        for (id, cached_pin) in due.collect::<Vec<_>>() {
            tracing::debug!(cached_pin, "scheduled card presence probe");
            self.submit(id, Op::Probe, JobPin::None);
        }
    }

    /// Handle one decoded request and return an encoded response frame.
    #[cfg(test)]
    pub(crate) fn handle(&mut self, request: Request<'_>) -> AgentFrame {
        self.handle_with_connection(&mut Connection::default(), request)
    }

    /// Handle one request using state retained across this client's
    /// messages, blocking on prompts.
    #[cfg(test)]
    pub(crate) fn handle_with_connection(
        &mut self,
        connection: &mut Connection,
        request: Request<'_>,
    ) -> AgentFrame {
        let progress = self.dispatch(connection, &request, None);
        self.block(progress, |agent, suspended, completion| {
            agent.proceed(connection, &request, suspended, completion)
        })
    }

    fn block(
        &mut self,
        mut progress: Progress,
        mut resume: impl FnMut(&mut Self, Suspended, Completion) -> Progress,
    ) -> AgentFrame {
        loop {
            match progress {
                Progress::Done(frame) => return frame,
                Progress::Pending(suspended) => {
                    // Nobody else awaits answers here; a scheduled probe's
                    // reply still needs applying.
                    let completion = loop {
                        match self.completions.next() {
                            (ticket, completion) if ticket == suspended.ticket => break completion,
                            (ticket, completion) => self.discard(ticket, completion),
                        }
                    };
                    progress = resume(self, suspended, completion);
                }
            }
        }
    }

    /// Start a complete frame from guarded storage. A pending request keeps
    /// `frame` unchanged until [`resume`](Self::resume).
    pub(crate) fn handle_frame(
        &mut self,
        connection: &mut Connection,
        frame: &impl ProtectedView,
    ) -> Progress {
        let body = frame_body(frame);
        match body.as_ref().map(agent_proto::decode_request) {
            Some(Ok(request)) => self.dispatch(connection, &request, None),
            _ => {
                tracing::debug!("malformed protected agent frame");
                Progress::Done(failure())
            }
        }
    }

    /// Continue a suspended request with the answer to its ticket.
    pub(crate) fn resume(
        &mut self,
        connection: &mut Connection,
        frame: &impl ProtectedView,
        suspended: Suspended,
        completion: Completion,
    ) -> Progress {
        let body = frame_body(frame);
        match body.as_ref().map(agent_proto::decode_request) {
            Some(Ok(request)) => self.proceed(connection, &request, suspended, completion),
            _ => {
                self.discard(suspended.ticket, completion);
                Progress::Done(failure())
            }
        }
    }

    fn proceed(
        &mut self,
        connection: &mut Connection,
        request: &Request<'_>,
        suspended: Suspended,
        completion: Completion,
    ) -> Progress {
        let stage = suspended.stage;
        let resumed = (self.settle(suspended.ticket, completion)).map(|c| Resumed::new(stage, c));
        let progress = match resumed {
            // Stages and their answers are the agent's own, never a client's.
            Some(None) => {
                debug_assert!(false, "an answer of another kind at {stage:?}");
                tracing::error!(?stage, "answer of another kind; request failed");
                Progress::Done(failure())
            }
            resumed => self.dispatch(connection, request, resumed.flatten()),
        };
        self.follow_pin(suspended.ticket, &progress);
        progress
    }

    /// Parse a complete frame from guarded storage and dispatch it without
    /// copying its body into an ordinary request buffer, blocking on prompts.
    /// Heap buffers cannot implement ProtectedView.
    pub fn handle_protected_frame_with_connection(
        &mut self,
        connection: &mut Connection,
        frame: &impl ProtectedView,
    ) -> AgentFrame {
        let progress = self.handle_frame(connection, frame);
        self.block(progress, |agent, suspended, completion| {
            agent.resume(connection, frame, suspended, completion)
        })
    }
}
