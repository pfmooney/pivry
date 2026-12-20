// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Serving enrolled cards: trust rechecks, reload, and the control
//! extensions `unlock`, `lock`, `status` and `reload` (`<op>@pivry.org`).

use super::{
    Agent, CardId, Cards, Progress, Resumed,
    cards::{Present, Seen, place},
    completions::Completions,
    config::{Config, Control, RunFlags, ServedCard},
    connection::Binding,
    frame::encode_control,
    peer::{self, PeerExe, Refusal},
    worker::{CardReply, JobPin, Op},
};
use crate::{
    Connection, Error, PinCode, ProtectedView, SecretBuffer,
    known_cards::{self, KnownCards, guid_hex},
    valid_pin,
};
use agent_proto::control::{ControlReply, ControlRequest};
use serde::{Deserialize, Serialize};
use std::{
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

/// An agent serving enrolled cards: its files, and what they say.
pub struct Managed {
    config_file: PathBuf,
    explicit: bool,
    known_cards: PathBuf,
    flags: RunFlags,
    config: Config,
    stamp: Stamp,
    trust: Result<KnownCards, String>,
    /// In config order.
    pub(super) served: Vec<ServedCard>,
    /// Why nothing is served, when trust or policy fails, or which
    /// configured names no longer match. Shown by status, never logged.
    note: Option<String>,
    /// The reader monitor's latest report.
    pub(super) readers: Vec<Present>,
}

/// A present card no served card's worker uses, for status and the log.
pub(super) const UNKNOWN: &str = "unknown, not served";

/// `known_cards` identity as of its last read: device, inode, mtime,
/// ctime (which a chmod also moves) and size; or why stat failed.
type Stamp = Result<[i64; 7], std::io::ErrorKind>;

fn stamp(path: &Path) -> Stamp {
    let m = std::fs::metadata(path).map_err(|e| e.kind())?;
    let (dev, ino, size) = (m.dev() as i64, m.ino() as i64, m.size() as i64);
    let (mtime, ctime) = ((m.mtime(), m.mtime_nsec()), (m.ctime(), m.ctime_nsec()));
    Ok([dev, ino, mtime.0, mtime.1, ctime.0, ctime.1, size])
}

/// Read trust with the stamp of the same file version. If a writer replaces
/// the file during the read, retry; persistent churn fails closed and leaves
/// the old stamp so the next recheck tries again.
fn read_trust(path: &Path) -> (Stamp, Result<KnownCards, String>) {
    read_trust_with(path, || known_cards::load(path).map_err(|e| e.to_string()))
}

fn read_trust_with(
    path: &Path,
    mut load: impl FnMut() -> Result<KnownCards, String>,
) -> (Stamp, Result<KnownCards, String>) {
    let mut previous = stamp(path);
    for _ in 0..3 {
        let before = stamp(path);
        let trust = load();
        if stamp(path) == before {
            return (before, trust);
        }
        previous = before;
    }
    (
        previous,
        Err("known_cards changed while loading; retrying before the next card use".into()),
    )
}

impl Managed {
    /// Load `config_file` (missing is an empty config unless `explicit`)
    /// and `known_cards`. Any problem fails startup, including a configured
    /// card that is not enrolled or is revoked.
    pub fn load(
        config_file: &Path,
        explicit: bool,
        known_cards: &Path,
        flags: RunFlags,
    ) -> Result<Self, Error> {
        let config = Config::load(config_file, explicit)?;
        let (stamp, trust) = read_trust(known_cards);
        let trust = trust.map_err(Error::KnownCards)?;
        require_enrolled(&config, &trust, &flags)?;
        warn_any(&config);
        Ok(Self {
            config_file: config_file.to_owned(),
            explicit,
            known_cards: known_cards.to_owned(),
            flags,
            config,
            stamp,
            trust: Ok(trust),
            served: Vec::new(),
            note: None,
            readers: Vec::new(),
        })
    }

    /// Why `card`, present, is not served (and its label if enrolled);
    /// `None` if it is.
    pub(super) fn unserved(&self, card: Seen) -> Option<(&'static str, Option<String>)> {
        let guid = match card {
            Seen::Guid(guid) if self.served.iter().any(|s| s.entry.guid == guid) => return None,
            Seen::Guid(guid) => guid,
            Seen::Blank => return Some(("without a GUID, not supported", None)),
            Seen::Unreadable => return Some(("unreadable, not served", None)),
        };
        let entries = self.trust.iter().flat_map(KnownCards::entries);
        let entries: Vec<_> = entries.filter(|e| e.guid == guid).collect();
        let entry = entries.iter().find(|e| !e.revoked).or(entries.first());
        Some(match entry {
            Some(e) if e.revoked => ("revoked, refused", Some(e.label.clone())),
            Some(e) => ("enrolled, not served", Some(e.label.clone())),
            None => (UNKNOWN, None),
        })
    }

    /// Re-read both files. The config is all or nothing; trust applies
    /// regardless. Returns the config's error, if any.
    fn reload(&mut self) -> Option<Error> {
        (self.stamp, self.trust) = read_trust(&self.known_cards);
        let config = Config::load(&self.config_file, self.explicit).and_then(|config| {
            if config.state_dir != self.config.state_dir {
                let restart = "state_dir cannot change while the agent runs; restart it";
                return Err(Error::Config(restart.into()));
            }
            // Unvalidated, it could serve cards startup would refuse once
            // known_cards is repaired.
            let trust = self.trust.as_ref().map_err(|error| {
                Error::Config(format!("cannot check the cards it names: {error}"))
            })?;
            require_enrolled(&config, trust, &self.flags)?;
            Ok(config)
        });
        match config {
            Ok(config) => {
                warn_any(&config);
                self.config = config;
                None
            }
            Err(error) => Some(error),
        }
    }
}

/// Startup and reload refuse a config naming a card that is not enrolled
/// or is revoked; a later trust change only retires it.
fn require_enrolled(config: &Config, trust: &KnownCards, flags: &RunFlags) -> Result<(), Error> {
    let missing = config.resolve(trust, flags)?.missing;
    match missing.is_empty() {
        true => Ok(()),
        false => Err(Error::Config(format!(
            "not enrolled, or revoked: {}",
            missing.join(", ")
        ))),
    }
}

fn warn_any(config: &Config) {
    if config.control() == Control::Any {
        tracing::warn!("control = \"any\": forwarded connections may unlock, lock and reload");
    }
}

/// A `status` reply, sent as TOML.
#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// Why nothing is served; may be empty.
    pub note: String,
    /// The served cards in config order, then present cards not served.
    #[serde(default)]
    pub cards: Vec<CardStatus>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardStatus {
    /// Empty for a card not enrolled.
    pub label: String,
    /// Uppercase hex; only the first 8 digits for a card not served.
    pub guid: String,
    pub serial: Option<u32>,
    pub state: CardState,
}

/// Adjacently tagged: `basic_toml` cannot carry a variant with data.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase", tag = "kind", content = "why")]
pub enum CardState {
    /// Served, and not in any reader.
    Absent,
    /// Served and present, with no PIN cached.
    Locked,
    /// Served and present, with a PIN cached.
    Unlocked,
    /// Present, and not used: why.
    Unserved(String),
}

impl Agent {
    /// Re-read `known_cards` if it changed since it was last read.
    /// Returns the labels of retired cards.
    pub(crate) fn recheck_trust(&mut self) -> Vec<String> {
        let Some(managed) = self.managed_mut() else {
            return Vec::new();
        };
        let now = stamp(&managed.known_cards);
        if now == managed.stamp {
            return Vec::new();
        }
        (managed.stamp, managed.trust) = read_trust(&managed.known_cards);
        self.rebuild()
    }

    /// Resolve the served set from the config and trust. A card no longer
    /// served with the same 9E key is retired; a card kept takes its new
    /// policy; a served card already present gets a worker.
    pub(super) fn rebuild(&mut self) -> Vec<String> {
        let Some(managed) = self.managed_mut() else {
            return Vec::new();
        };
        // Config names may be GUIDs, which stay out of logs: they are
        // shown only in status.
        let resolved = match &managed.trust {
            Err(error) => {
                tracing::warn!(%error, "known_cards unusable; every card locked, none served");
                Err(error.clone())
            }
            Ok(trust) => (managed.config.resolve(trust, &managed.flags)).map_err(|error| {
                tracing::warn!("agent.toml no longer resolves; none served (see status)");
                error.to_string()
            }),
        };
        let (served, note) = match resolved {
            Ok(resolved) if resolved.missing.is_empty() => (resolved.cards, None),
            Ok(resolved) => {
                let count = resolved.missing.len();
                tracing::warn!(
                    count,
                    "configured cards are not enrolled; not served (see status)"
                );
                let names = resolved.missing.join(", ");
                (
                    resolved.cards,
                    Some(format!("not enrolled, or revoked: {names}")),
                )
            }
            Err(error) => (Vec::new(), Some(format!("serving no card: {error}"))),
        };
        let kept = |old: &ServedCard| {
            (served.iter())
                .any(|new| new.entry.guid == old.entry.guid && new.entry.key == old.entry.key)
        };
        let retired: Vec<_> = managed
            .served
            .iter()
            .filter(|old| !kept(old))
            .cloned()
            .collect();
        managed.served = served;
        managed.note = note;
        if !retired.is_empty() {
            let labels: Vec<_> = retired.iter().map(|c| c.entry.label.as_str()).collect();
            tracing::warn!(cards = %labels.join(", "), "cards retired");
        }
        for card in &retired {
            if let Some(id) = self.cards.live(card.entry.guid) {
                self.cards.retire(id, &self.completions);
            }
        }
        let policies: Vec<_> = (self.managed().iter().flat_map(|m| &m.served))
            .filter_map(|s| Some((self.cards.live(s.entry.guid)?, s.policy)))
            .collect();
        for (id, policy) in policies {
            self.set_policy(id, policy);
        }
        self.sync_cards();
        retired.into_iter().map(|c| c.entry.label).collect()
    }

    fn status(&self, managed: &Managed) -> Status {
        let note = match &managed.note {
            Some(note) => note.clone(),
            None if managed.served.is_empty() => "no enrolled card is served".into(),
            None => String::new(),
        };
        let card = |served: &ServedCard| {
            let guid = served.entry.guid;
            let card = self.cards.live(guid).map(|id| &self.cards[id]);
            let unlocked = card.is_some_and(|c| c.pin_cache.get().is_some());
            CardStatus {
                label: served.entry.label.clone(),
                guid: guid_hex(&guid),
                serial: card.and_then(|c| c.serial),
                state: match (place(&managed.readers, guid).1, unlocked) {
                    (None, _) => CardState::Absent,
                    (Some(_), false) => CardState::Locked,
                    (Some(_), true) => CardState::Unlocked,
                },
            }
        };
        let mut cards: Vec<_> = managed.served.iter().map(card).collect();
        for present in &managed.readers {
            if let Some((state, label)) = managed.unserved(present.card) {
                let guid = match present.card {
                    Seen::Guid(guid) => guid_hex(&guid)[..8].to_owned(),
                    _ => String::new(),
                };
                cards.push(CardStatus {
                    label: label.unwrap_or_default(),
                    guid,
                    serial: None,
                    state: CardState::Unserved(state.into()),
                });
            }
        }
        Status { note, cards }
    }

    /// The label for prompts naming card `id`.
    pub(super) fn card_name(&self, id: CardId) -> Option<crate::prompt::CardName> {
        let card = &self.cards[id];
        let served = (self.managed().iter().flat_map(|m| &m.served))
            .find(|s| Some(s.entry.guid) == card.guid)?;
        Some(crate::prompt::CardName {
            label: served.entry.label.clone(),
            serial: card.serial,
        })
    }

    /// Whether `connection` may use the control extensions.
    pub(super) fn control_permit(&self, connection: &Connection) -> Option<PeerExe> {
        let managed = self.managed()?;
        let forwarded = connection.denied || connection.binding == Binding::Forwarding;
        let exe = connection.exe.unwrap_or(Err(Refusal::Refused));
        Some(peer::permits(managed.config.control(), forwarded, exe))
    }

    /// The served card `name` (a label or GUID prefix) refers to.
    fn served_card<'a>(managed: &'a Managed, name: &[u8]) -> Result<&'a ServedCard, String> {
        let name = std::str::from_utf8(name).map_err(|_| "card name is not UTF-8".to_owned())?;
        let trust = managed.trust.as_ref().map_err(Clone::clone)?;
        let guid = trust.resolve(name).map_err(|e| e.to_string())?.guid;
        let served = managed.served.iter().find(|c| c.entry.guid == guid);
        served.ok_or_else(|| format!("{} is not served", crate::TerminalText(name)))
    }

    /// Answer a control extension. An agent without `agent.toml` never
    /// gets here: it treats the names as unknown.
    pub(super) fn handle_control(
        &mut self,
        connection: &mut Connection,
        request: ControlRequest<'_>,
        resumed: Option<Resumed>,
    ) -> Progress {
        let done = |reply: ControlReply<'_>| Progress::Done(encode_control(&reply));
        let failed = |text: &str| done(ControlReply::Failed(text.as_bytes()));
        match self.control_permit(connection) {
            Some(Ok(())) => {}
            #[cfg(any(target_os = "linux", test))]
            Some(Err(Refusal::Replaced)) => return failed(peer::REPLACED),
            _ => {
                tracing::info!(op = request.name(), "control extension refused");
                return done(ControlReply::Refused);
            }
        }
        let _span = tracing::debug_span!("agent_control", op = request.name()).entered();
        let (error, retired) = match request {
            ControlRequest::Reload => (self.managed_mut().and_then(|m| m.reload()), self.rebuild()),
            _ => (None, self.recheck_trust()),
        };
        let Some(managed) = self.managed() else {
            unreachable!("permitted only when managed");
        };
        match request {
            ControlRequest::Status => {
                let text = basic_toml::to_string(&self.status(managed)).expect("status serializes");
                done(ControlReply::Done(text.as_bytes()))
            }
            ControlRequest::Reload => {
                let mut text = match retired.is_empty() {
                    true => String::new(),
                    false => format!("retired: {}", retired.join(", ")),
                };
                match error {
                    None => done(ControlReply::Done(text.as_bytes())),
                    Some(error) => {
                        text.insert_str(
                            0,
                            &format!("{error}; the previous config stays in force\n"),
                        );
                        failed(text.trim_end())
                    }
                }
            }
            ControlRequest::Lock { card } => {
                let target = (!card.is_empty()).then(|| Self::served_card(managed, card));
                match target.transpose() {
                    Err(error) => return failed(&error),
                    // Advancing the epoch stops a PIN being verified from
                    // being cached.
                    Ok(Some(card)) => {
                        let id = self.cards.live(card.entry.guid);
                        id.inspect(|&id| self.cards[id].revoke());
                    }
                    Ok(None) => self.cards.values_mut().for_each(|c| c.revoke()),
                }
                done(ControlReply::Done(b""))
            }
            ControlRequest::Unlock { card, pin } => {
                let target = Self::served_card(managed, card).and_then(|served| {
                    let label = crate::TerminalText(&served.entry.label);
                    (self.cards.live(served.entry.guid))
                        .ok_or_else(|| format!("{label} is not present"))
                });
                let id = match target {
                    Ok(id) => id,
                    Err(error) => return failed(&error),
                };
                match resumed {
                    None => {}
                    Some(Resumed::Card(_)) => return done(ControlReply::Done(b"")),
                    Some(Resumed::Failed(error))
                        if matches!(error.root(), Error::LastAttempt | Error::Blocked) =>
                    {
                        return failed(
                            "unlock refused: at most one PIN attempt remains; unlock the card \
                             with PIV tooling outside the agent",
                        );
                    }
                    Some(Resumed::Failed(error)) => {
                        return failed(&format!("unlock failed: {error}"));
                    }
                    Some(_) => return failed("unlock failed"),
                }
                let pin = pin.protected_bytes();
                let pin = valid_pin(pin)
                    .then(|| SecretBuffer::copy_from(&self.arena, pin).ok())
                    .flatten()
                    .and_then(|buffer| PinCode::from_buffer(buffer).ok());
                let Some(pin) = pin else {
                    return failed("a PIN is 4 to 8 letters or digits");
                };
                let epoch = self.cards[id].epoch;
                Progress::Pending(self.submit(id, Op::Verify, JobPin::Entered(pin, epoch)))
            }
        }
    }

    /// Advertised control extensions for `connection`.
    pub(super) fn advertised_control(&self, connection: &Connection) -> &'static [&'static str] {
        match self.control_permit(connection) {
            Some(Ok(())) => &agent_proto::control::NAMES,
            _ => &[],
        }
    }
}

impl Cards {
    /// At once: the PIN goes, queued jobs fail and no new job is accepted.
    /// A running job's reply fails, and the card goes when it arrives.
    /// Prompts and approvals given for it lapse with its generation.
    pub(super) fn retire(&mut self, id: CardId, completions: &Completions) {
        let generation = self.generation();
        let card = &mut self[id];
        (card.retired, card.generation) = (true, generation);
        card.revoke();
        for (ticket, ..) in std::mem::take(&mut card.queue) {
            completions.post(ticket, CardReply::failed(Error::CardChanged).into());
        }
        if card.running.is_none() {
            self.remove_card(id, completions);
        }
    }
}

#[cfg(test)]
mod tests;
