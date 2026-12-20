// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The reader monitor: which served cards are present, and starting each
//! one's worker.

use super::{
    Agent, CardId, Serving,
    completions::{Completion, Completions, Ticket},
};
use crate::{Arena, Guid, card};
use std::{
    ffi::{CStr, CString},
    sync::{Arc, Weak},
    time::Duration,
};

/// A reader holding a PIV card, as the reader monitor read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Present {
    pub reader: CString,
    /// The reader's insertion counter: a new value is a new insertion.
    pub insertion: u16,
    pub card: Seen,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seen {
    Guid(Guid),
    /// A card without a CHUID, which cannot be enrolled.
    Blank,
    /// The card could not be read; it might be any card.
    Unreadable,
}

/// Where the monitor sees a served card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Placement {
    pub(super) reader: CString,
    /// The reader's insertion counter for the card.
    insertion: u16,
}

/// Where the reader monitor reports; see [`Agent::reader_sink`].
pub struct ReaderSink {
    completions: Weak<Completions>,
    pub(super) ticket: Ticket,
}

impl ReaderSink {
    /// Report the cards present now. False once the agent is gone.
    pub fn report(&self, readers: Vec<Present>) -> bool {
        let Some(completions) = self.completions.upgrade() else {
            return false;
        };
        completions.post(self.ticket, Completion::Readers(readers));
        true
    }
}

/// How long a wait lasts before the reader list is read again. With
/// pcsc-lite's PnP reader a new reader ends the wait at once; macOS polls.
const WAIT: Duration = Duration::from_secs(if cfg!(target_os = "macos") { 2 } else { 10 });
const RETRY: Duration = Duration::from_secs(2);

/// Watch PC/SC readers on a new thread, reporting each change to `sink`
/// until the agent is gone. A card is read (PIV select and CHUID, no PIN)
/// once per insertion; an unreadable one is read again after each wait.
pub fn watch_readers(arena: &Arena, sink: ReaderSink) -> std::io::Result<()> {
    let arena = arena.clone();
    let watch = move || {
        let mut last: Option<Vec<Present>> = None;
        let mut working = true;
        loop {
            let error = match pcsc::Monitor::establish() {
                Ok(mut monitor) => loop {
                    let readers = match monitor.wait(WAIT) {
                        Ok(readers) => readers,
                        Err(error) => break error,
                    };
                    working = true;
                    let seen = |r: &pcsc::ReaderEvent| {
                        let old = (last.iter().flatten())
                            .find(|p| p.reader == r.reader && p.insertion == r.counter);
                        old.filter(|p| p.card != Seen::Unreadable).cloned()
                    };
                    let now: Vec<Present> = (readers.iter().filter(|r| r.present))
                        .filter_map(|r| seen(r).or_else(|| read(&r.reader, r.counter, &arena)))
                        .collect();
                    if last.as_ref() != Some(&now) {
                        if !sink.report(now.clone()) {
                            return;
                        }
                        last = Some(now);
                    }
                },
                Err(error) => error,
            };
            // Warn once per outage. The reader set stays as last seen: a
            // transient failure must not retire workers, and a new monitor
            // reports every reader at once when PC/SC is back.
            if std::mem::take(&mut working) {
                tracing::warn!(%error, "reader monitor failed; retrying");
            } else {
                tracing::debug!(%error, "reader monitor unavailable");
            }
            std::thread::sleep(RETRY);
        }
    };
    let thread = std::thread::Builder::new().name("pivry-readers".into());
    thread.spawn(watch).map(drop)
}

/// A present card, or `None` for one without a PIV application.
fn read(reader: &CStr, insertion: u16, arena: &Arena) -> Option<Present> {
    let card = match card::probe(reader, arena) {
        Ok(None) => return None,
        Ok(Some(card)) => card.guid().map_or(Seen::Blank, Seen::Guid),
        Err(_) => Seen::Unreadable,
    };
    let reader = reader.to_owned();
    Some(Present {
        reader,
        insertion,
        card,
    })
}

/// The reader holding `guid` if exactly one does, and how many claim it.
pub(super) fn place(readers: &[Present], guid: Guid) -> (usize, Option<Placement>) {
    let mut at = readers.iter().filter(|p| p.card == Seen::Guid(guid));
    match (at.next(), at.next()) {
        (Some(p), None) => {
            let (reader, insertion) = (p.reader.clone(), p.insertion);
            (1, Some(Placement { reader, insertion }))
        }
        (first, _) => (usize::from(first.is_some()) * 2, None),
    }
}

impl Agent {
    /// Where the reader monitor reports to this agent.
    pub fn reader_sink(&self) -> ReaderSink {
        ReaderSink {
            completions: Arc::downgrade(&self.completions),
            ticket: self.completions.ticket(),
        }
    }

    /// The monitor's latest report. Each new insertion of a card that is
    /// not served is logged once, without an identifier.
    pub(super) fn readers_changed(&mut self, readers: Vec<Present>) {
        // An unknown card may have been enrolled since the last read.
        self.recheck_trust();
        let Some(managed) = self.managed_mut() else {
            return;
        };
        for new in readers.iter().filter(|p| !managed.readers.contains(p)) {
            match managed.unserved(new.card) {
                Some((super::control::UNKNOWN, _)) => {
                    tracing::warn!("unknown card; run `pivry agent enroll LABEL`")
                }
                Some((state, Some(label))) => tracing::warn!(card = label, "{state}"),
                Some((state, None)) => tracing::warn!("card {state}"),
                None => {}
            }
        }
        managed.readers = readers;
        self.sync_cards();
    }

    /// Match the served cards to where the monitor sees them. A card seen
    /// in exactly one reader is present. A changed insertion retires its
    /// worker, invalidating prompts and running results as well as its PIN;
    /// a present served card then gets a fresh worker.
    pub(super) fn sync_cards(&mut self) {
        let Some(Serving { managed, open }) = self.serving.as_deref_mut() else {
            return;
        };
        let readers = &managed.readers;
        let changed: Vec<CardId> = (self.cards.iter())
            .filter(|(_, card)| !card.retired)
            .filter(|(_, card)| {
                let (claims, placement) = card.guid.map_or((0, None), |g| place(readers, g));
                if claims > 1 {
                    tracing::warn!("two cards claim a served card's GUID; neither is used");
                }
                placement != card.placement
            })
            .map(|(&id, _)| id)
            .collect();
        for id in changed {
            self.cards.retire(id, &self.completions);
        }
        let present = |g: Guid| place(readers, g).1.is_some();
        let new: Vec<_> = (managed.served.iter())
            .filter(|s| present(s.entry.guid) && self.cards.live(s.entry.guid).is_none())
            .cloned()
            .collect();
        for served in new {
            let guid = served.entry.guid;
            let placement = place(&managed.readers, guid).1;
            let worker = open(guid, served.entry.key.clone());
            (self.cards).insert(worker, served.policy, Some(guid), placement);
        }
    }
}
