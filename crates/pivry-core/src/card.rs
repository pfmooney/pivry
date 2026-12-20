// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! PIV card selection across PC/SC readers.

use crate::{Error, ErrorKind, Step, known_cards::guid_hex};
use buffers::Arena;
use piv::{AuthenticationMethod, Guid, PinCodeRef, Session, Transport};
use std::{ffi::CStr, str::FromStr};

/// The start of a GUID: 1 to 32 hex digits in any case, matched digit by
/// digit. Every pivry card name that can be a GUID parses as this.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuidPrefix(String);

impl GuidPrefix {
    pub fn matches(&self, guid: Guid) -> bool {
        guid_hex(&guid).starts_with(&self.0)
    }
}

impl FromStr for GuidPrefix {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        let hex = (1..=32).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_hexdigit());
        let error = Error::InvalidInput("GUID prefix must be 1 to 32 hex digits");
        hex.then(|| Self(text.to_ascii_uppercase())).ok_or(error)
    }
}

impl From<Guid> for GuidPrefix {
    fn from(guid: Guid) -> Self {
        Self(guid_hex(&guid))
    }
}

/// Which cards to accept: GUID prefix, and whether blank cards (no CHUID)
/// qualify. Blank cards match only when allowed and no prefix is given.
#[derive(Debug, Clone, Default)]
pub struct Selector {
    prefix: Option<GuidPrefix>,
    allow_blank: bool,
}

pub struct Scan {
    pub cards: Vec<Candidate>,
    /// Readers whose card could not be probed.
    pub skipped: Vec<SkippedReader>,
}

/// A reader that could not be probed during a scan.
#[derive(Debug)]
pub struct SkippedReader {
    pub reader: String,
    pub error: Error,
}

/// A matched card, still connected. A held handle reports a swapped card as
/// removed, and the GUID re-read in every transaction (a missing CHUID
/// included) catches changes after a reset; no ATR comparison is needed.
/// A blank card has no identity to re-read, so any reconnect after a reset
/// is treated as a change.
pub struct Candidate {
    card: pcsc::Card,
    arena: Arena,
    reader: String,
    guid: Option<Guid>,
    reconnects: u64,
    presence_counter: u16,
    /// Reconnect count at the last successful session.
    trusted: Option<u64>,
}

impl Selector {
    pub fn new(prefix: Option<GuidPrefix>) -> Self {
        Self {
            prefix,
            allow_blank: false,
        }
    }

    pub fn allow_blank(self) -> Self {
        Self {
            allow_blank: true,
            ..self
        }
    }

    /// Probe every reader. Readers without a card or PIV application are
    /// ignored; other per-card failures are collected in [`Scan::skipped`].
    /// Sessions on the cards allocate from `arena`.
    pub fn scan(&self, arena: &Arena) -> Result<Scan, Error> {
        let _span = tracing::debug_span!("card_scan").entered();
        let mut context = pcsc::Context::establish()?;
        let probes = context.readers()?.into_iter().map(|reader| {
            let probe = probe(&reader, arena);
            (reader.to_string_lossy().into_owned(), probe)
        });
        let (cards, skipped) = self.collect(probes, Candidate::guid);
        tracing::debug!(
            cards = cards.len(),
            skipped = skipped.len(),
            "PIV card scan finished"
        );
        Ok(Scan { cards, skipped })
    }

    /// The single matching card. With a GUID prefix, any unreadable card
    /// fails the call, since it might also match. A full GUID names one card,
    /// so other unreadable readers do not hide a match; they still fail the
    /// call when nothing matched.
    pub fn unique(&self, arena: &Arena) -> Result<Candidate, Error> {
        let scan = self.scan(arena)?;
        for skipped in &scan.skipped {
            tracing::warn!(error = %skipped.error, "skipped unreadable card");
        }
        one(scan.cards, scan.skipped, self.guid().is_some())
    }

    /// The GUID a full-length selector matches.
    fn guid(&self) -> Option<Guid> {
        crate::known_cards::parse_guid(&self.prefix.as_ref()?.0)
    }

    fn matches(&self, guid: Option<Guid>) -> bool {
        match (&self.prefix, guid) {
            (Some(prefix), Some(guid)) => prefix.matches(guid),
            (Some(_), None) => false,
            (None, Some(_)) => true,
            (None, None) => self.allow_blank,
        }
    }

    fn collect<C>(
        &self,
        probes: impl IntoIterator<Item = (String, Result<Option<C>, Error>)>,
        guid: impl Fn(&C) -> Option<Guid>,
    ) -> (Vec<C>, Vec<SkippedReader>) {
        let mut cards = Vec::new();
        let mut skipped = Vec::new();
        for (reader, probe) in probes {
            match probe {
                Ok(Some(card)) if self.matches(guid(&card)) => cards.push(card),
                Ok(_) => {}
                Err(error) => skipped.push(SkippedReader { reader, error }),
            }
        }
        (cards, skipped)
    }
}

/// `exact`: the selector is a full GUID, so a single readable match is the
/// card even if other readers could not be probed.
fn one<C>(mut cards: Vec<C>, skipped: Vec<SkippedReader>, exact: bool) -> Result<C, Error> {
    match cards.len() {
        matches @ 2.. => Err(Error::Ambiguous { matches }),
        1 if exact => Ok(cards.remove(0)),
        _ if !skipped.is_empty() => Err(Error::Unreadable(
            skipped.into_iter().map(|item| item.reader).collect(),
        )),
        0 => Err(Error::NoCard),
        _ => Ok(cards.remove(0)),
    }
}

pub(crate) fn probe(reader: &CStr, arena: &Arena) -> Result<Option<Candidate>, Error> {
    let mut card = match pcsc::Card::connect(reader) {
        Err(error) if error.is_absent() => return Ok(None),
        card => card?,
    };
    let mut session = match Session::select(card.transaction()?, arena) {
        Err(piv::Error::Status(status)) if status.is_no_application() => return Ok(None),
        session => session?,
    };
    let guid = read_guid(&mut session)?;
    let transaction = session.finish();
    let reconnects = transaction.reconnects();
    transaction.finish()?;
    let status = card.status()?;
    if !status.is_present() {
        return Err(Error::CardChanged);
    }
    Ok(Some(Candidate {
        card,
        arena: arena.clone(),
        reader: reader.to_string_lossy().into_owned(),
        guid,
        reconnects,
        presence_counter: status.event_counter(),
        trusted: None,
    }))
}

fn blank_reconnected(guid: Option<Guid>, seen: u64, now: u64) -> bool {
    guid.is_none() && seen != now
}

fn read_guid(session: &mut Session<pcsc::Transaction<'_>>) -> Result<Option<Guid>, Error> {
    match session.chuid() {
        Ok(chuid) => Ok(Some(chuid.guid)),
        Err(piv::Error::Status(status)) if status.is_absent() => Ok(None),
        Err(error) => Err(Error::from(error).context(Step::ReadChuid)),
    }
}

/// The PIN the card's discovery object prefers; the application PIN when
/// the object is absent or the card rejects the read (6A80/6A81), as pivy
/// does. A malformed object is still an error, as in pivy.
pub(crate) fn pin_reference<T: Transport>(session: &mut Session<T>) -> Result<PinCodeRef, Error>
where
    T::Error: Into<Error>,
{
    let preferred = match session.discovery() {
        Ok(discovery) => discovery.preferred,
        Err(piv::Error::Status(status)) if status.is_absent() || status.is_unknown_object() => None,
        Err(e) => return Err(e.into()),
    };
    match preferred {
        Some(AuthenticationMethod::GlobalPin) => Ok(PinCodeRef::Global),
        Some(AuthenticationMethod::OnCardComparison) => Err(Error::OnCardComparison),
        _ => Ok(PinCodeRef::Application),
    }
}

/// Opens PIV sessions on one card.
/// Generic helpers taking an independent `T: Transport` still state
/// `T::Error: Into<Error>` explicitly; Rust does not infer it from this
/// associated transport bound. The agent's card worker thread owns its source.
pub trait CardSource: Send + 'static {
    type Transport<'t>: Transport<Error: Into<Error>>;

    /// Check that a held card has not left its reader. This must not send an
    /// APDU; sources without a held card may return success.
    fn probe_presence(&mut self) -> Result<(), Error>;

    /// The one card every session must be, once the source is pinned to it.
    fn guid(&self) -> Option<Guid> {
        None
    }

    /// Hold this source's card in `reader`, where the reader monitor last
    /// saw it. A held card that left its reader fails with
    /// [`Error::CardChanged`]. Sources with a fixed card ignore this.
    fn locate(&mut self, _reader: &CStr) -> Result<(), Error> {
        Ok(())
    }

    /// Run `f` on the selected PIV application, then reset authenticated card state. `f`
    /// learns whether the session is fresh: the first on a newly found or
    /// reconnected card, or following one that failed there. A card held
    /// without reconnecting since a successful session cannot have been
    /// swapped.
    fn with_tracked_session<R>(
        &mut self,
        f: impl FnOnce(&mut Session<Self::Transport<'_>>, bool) -> Result<R, Error>,
    ) -> Result<R, Error>;

    /// Run `f` on the selected PIV application, then reset authenticated card state.
    fn with_session<R>(
        &mut self,
        f: impl FnOnce(&mut Session<Self::Transport<'_>>) -> Result<R, Error>,
    ) -> Result<R, Error> {
        self.with_tracked_session(|session, _| f(session))
    }
}

/// The agent's card. The first unique match pins its GUID; after the card
/// is lost, only that GUID is reselected. Blank cards never match. A
/// managed agent's card is found in the reader its monitor names
/// ([`CardSource::locate`]) rather than by a scan.
pub struct PcscSource {
    arena: Arena,
    selector: Selector,
    card: Option<Candidate>,
    reader: Option<std::ffi::CString>,
}

impl PcscSource {
    /// Sessions allocate from `arena`. Blank cards cannot be pinned by GUID.
    pub fn new(arena: &Arena, selector: Selector) -> Result<Self, Error> {
        if selector.allow_blank {
            return Err(Error::InvalidInput("agent cannot use blank cards"));
        }
        Ok(Self {
            arena: arena.clone(),
            selector,
            card: None,
            reader: None,
        })
    }

    /// The card `guid`, found where [`CardSource::locate`] says.
    pub fn card(arena: &Arena, guid: Guid) -> Self {
        Self::new(arena, Selector::new(Some(guid.into()))).expect("not blank")
    }
}

impl CardSource for PcscSource {
    type Transport<'t> = pcsc::Transaction<'t>;

    fn probe_presence(&mut self) -> Result<(), Error> {
        let Some(card) = &mut self.card else {
            return Ok(());
        };
        let result = card.probe_presence();
        if result.is_err() {
            self.card = None;
        }
        result
    }

    /// The held card's, or the one a full-length selector matches.
    fn guid(&self) -> Option<Guid> {
        (self.card.as_ref().and_then(Candidate::guid)).or_else(|| self.selector.guid())
    }

    fn locate(&mut self, reader: &CStr) -> Result<(), Error> {
        let reader = reader.to_owned();
        if self.reader.as_ref() != Some(&reader) {
            self.card = None;
        }
        self.reader = Some(reader);
        // A removed card fails this job, so its PIN is revoked.
        self.probe_presence().map_err(|_| Error::CardChanged)
    }

    fn with_tracked_session<R>(
        &mut self,
        f: impl FnOnce(&mut Session<pcsc::Transaction<'_>>, bool) -> Result<R, Error>,
    ) -> Result<R, Error> {
        let card = match &mut self.card {
            Some(card) => card,
            None => {
                let card = match &self.reader {
                    Some(reader) => probe(reader, &self.arena)?
                        .filter(|card| self.selector.matches(card.guid()))
                        .ok_or(Error::CardChanged)?,
                    None => self.selector.unique(&self.arena)?,
                };
                let guid = card.guid().ok_or(Error::NoCard)?;
                self.selector = Selector::new(Some(guid.into()));
                self.card.insert(card)
            }
        };
        let result = card.with_tracked_session(f);
        if result
            .as_ref()
            .is_err_and(|error| error.kind() == ErrorKind::CardLost)
        {
            self.card = None;
        }
        result
    }
}

/// No card: every session fails with [`Error::NoCard`].
pub struct NoCard;

impl CardSource for NoCard {
    type Transport<'t> = pcsc::Transaction<'t>;

    fn probe_presence(&mut self) -> Result<(), Error> {
        Ok(())
    }

    fn with_tracked_session<R>(
        &mut self,
        _: impl FnOnce(&mut Session<pcsc::Transaction<'_>>, bool) -> Result<R, Error>,
    ) -> Result<R, Error> {
        Err(Error::NoCard)
    }
}

impl Candidate {
    pub fn reader(&self) -> &str {
        &self.reader
    }

    /// `None` for a blank card.
    pub fn guid(&self) -> Option<Guid> {
        self.guid
    }
}

/// One transaction per session; the GUID is confirmed before `f` runs. A
/// session is fresh until one succeeds without an internal reconnect since.
impl CardSource for Candidate {
    type Transport<'t> = pcsc::Transaction<'t>;

    fn probe_presence(&mut self) -> Result<(), Error> {
        // A status failure cannot prove continuity, regardless of its PC/SC
        // error class. Force a new selection and card authentication.
        let status = self.card.probe_status().map_err(|error| {
            tracing::warn!(%error, "card presence uncertain");
            Error::CardChanged
        })?;
        let present = status.is_present();
        let event_counter = status.event_counter();
        tracing::trace!(
            present,
            event_counter,
            expected_counter = self.presence_counter,
            "card presence comparison"
        );
        if !present || event_counter != self.presence_counter {
            tracing::warn!(
                present,
                event_counter,
                expected_counter = self.presence_counter,
                "card presence changed"
            );
            return Err(Error::CardChanged);
        }
        Ok(())
    }

    fn with_tracked_session<R>(
        &mut self,
        f: impl FnOnce(&mut Session<pcsc::Transaction<'_>>, bool) -> Result<R, Error>,
    ) -> Result<R, Error> {
        self.probe_presence()?;
        let transaction = self.card.transaction()?;
        let reconnects = transaction.reconnects();
        if blank_reconnected(self.guid, self.reconnects, reconnects) {
            tracing::warn!("blank PIV card was reset");
            return Err(Error::CardChanged);
        }
        let mut session = Session::select(transaction, &self.arena)?;
        if read_guid(&mut session)? != self.guid {
            tracing::warn!("PIV card identity changed");
            return Err(Error::CardChanged);
        }
        let fresh = self.trusted != Some(reconnects);
        let result = f(&mut session, fresh);
        let ended = session.finish().finish();
        let value = result?;
        ended?;
        self.trusted = Some(reconnects);
        Ok(value)
    }
}

#[cfg(test)]
pub(crate) mod sim {
    use super::{Arena, CardSource, Error, Guid, Session};
    use piv::test_support::SimCard;
    use std::sync::mpsc::{Receiver, Sender};

    /// How long a test waits on the agent, a worker or a sim before failing.
    pub(crate) const WAIT: std::time::Duration = std::time::Duration::from_secs(10);

    /// Receive from `rx`, failing the test after [`WAIT`].
    pub(crate) fn wait<T>(rx: &Receiver<T>, what: &str) -> T {
        (rx.recv_timeout(WAIT)).unwrap_or_else(|_| panic!("timed out waiting for {what}"))
    }

    /// A simulated card; each session is one transaction.
    pub(crate) struct SimSource {
        pub arena: Arena,
        pub card: SimCard,
        /// Absent cards fail with [`Error::NoCard`].
        pub present: bool,
        /// Transactions that ended with a reset.
        pub resets: usize,
        /// The next session begins with a reconnect.
        pub reconnect: bool,
        /// Simulate a removal and reinsertion between status checks.
        pub presence_changed: bool,
        /// Simulate a status result that cannot establish continuity.
        pub presence_uncertain: bool,
        /// Each session reports on the sender, then waits on the receiver.
        pub hold: Option<(Sender<()>, Receiver<()>)>,
        /// The card's GUID, reported while present.
        pub guid: Option<Guid>,
        trusted: bool,
    }

    impl SimSource {
        pub fn new(card: SimCard) -> Self {
            Self {
                arena: Arena::new().unwrap(),
                card,
                present: true,
                resets: 0,
                reconnect: false,
                presence_changed: false,
                presence_uncertain: false,
                hold: None,
                guid: None,
                trusted: false,
            }
        }
    }

    impl CardSource for SimSource {
        type Transport<'t> = &'t mut SimCard;

        fn guid(&self) -> Option<Guid> {
            self.guid.filter(|_| self.present)
        }

        fn probe_presence(&mut self) -> Result<(), Error> {
            if self.presence_uncertain {
                self.presence_uncertain = false;
                self.trusted = false;
                return Err(Error::Io(std::io::Error::other("uncertain card status")));
            }
            if !self.present || std::mem::take(&mut self.presence_changed) {
                self.trusted = false;
                Err(Error::CardChanged)
            } else {
                Ok(())
            }
        }

        fn with_tracked_session<R>(
            &mut self,
            f: impl FnOnce(&mut Session<&mut SimCard>, bool) -> Result<R, Error>,
        ) -> Result<R, Error> {
            if let Some((entered, release)) = &self.hold {
                let _ = entered.send(());
                let _ = release.recv_timeout(WAIT);
            }
            if !self.present {
                self.trusted = false;
                return Err(Error::NoCard);
            }
            if std::mem::take(&mut self.reconnect) {
                self.trusted = false;
            }
            let mut session = Session::select(&mut self.card, &self.arena)?;
            let result = f(&mut session, !self.trusted);
            self.resets += usize::from(self.card.end_transaction());
            let value = result?;
            self.trusted = true;
            Ok(value)
        }
    }

    /// One card of several, shared with the test: each source the agent
    /// opens for it starts with a fresh session, as a new connection does.
    #[derive(Clone)]
    pub(crate) struct SharedSim {
        sim: std::sync::Arc<std::sync::Mutex<SimSource>>,
        /// Opened, and no session yet.
        fresh: bool,
    }

    impl SharedSim {
        pub fn new(card: SimCard, guid: Guid) -> Self {
            let mut source = SimSource::new(card);
            source.guid = Some(guid);
            let sim = std::sync::Arc::new(std::sync::Mutex::new(source));
            Self { sim, fresh: false }
        }

        /// Without locking: a held session may hold the lock.
        pub fn open(&self) -> Self {
            Self {
                fresh: true,
                ..self.clone()
            }
        }

        pub fn lock(&self) -> std::sync::MutexGuard<'_, SimSource> {
            crate::lock(&self.sim)
        }
    }

    impl PartialEq for SharedSim {
        fn eq(&self, other: &Self) -> bool {
            std::sync::Arc::ptr_eq(&self.sim, &other.sim)
        }
    }

    impl CardSource for SharedSim {
        type Transport<'t> = &'t mut SimCard;

        fn guid(&self) -> Option<Guid> {
            self.lock().guid()
        }

        fn probe_presence(&mut self) -> Result<(), Error> {
            self.lock().probe_presence()
        }

        fn with_tracked_session<R>(
            &mut self,
            f: impl FnOnce(&mut Session<&mut SimCard>, bool) -> Result<R, Error>,
        ) -> Result<R, Error> {
            let fresh = std::mem::take(&mut self.fresh);
            let mut sim = crate::lock(&self.sim);
            sim.reconnect |= fresh;
            sim.with_tracked_session(f)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Guid = Guid([0x12; 16]);
    const B: Guid = Guid([0x12, 0x34, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    const ZERO: Guid = Guid([0; 16]);

    fn prefix(text: &str) -> Option<GuidPrefix> {
        Some(text.parse().unwrap())
    }

    #[test]
    fn prefix_matching() {
        // A GUID prefix is 1 to 32 hex digits.
        for bad in ["", "0g", &"0".repeat(33)] {
            assert!(bad.parse::<GuidPrefix>().is_err(), "{bad:?}");
        }
        let any = Selector::new(None);
        assert!(any.matches(Some(A)) && any.matches(Some(B)));
        // Digit by digit, in any case: an odd-length prefix narrows too.
        for (text, a, b) in [("1", true, true), ("12", true, true), ("123", false, true)] {
            let selector = Selector::new(prefix(text));
            assert_eq!(
                (selector.matches(Some(A)), selector.matches(Some(B))),
                (a, b)
            );
        }
        assert_eq!(prefix("aBc"), prefix("ABC"));
        assert!(Selector::new(Some(A.into())).matches(Some(A)));
        let zero = Selector::new(prefix("0"));
        assert!(zero.matches(Some(ZERO)) && !zero.matches(Some(A)));
    }

    #[test]
    fn source_guid_needs_a_full_selector() {
        let source =
            |prefix| PcscSource::new(&Arena::new().unwrap(), Selector::new(prefix)).unwrap();
        assert_eq!(source(Some(A.into())).guid(), Some(A));
        assert_eq!(source(prefix(&"1".repeat(31))).guid(), None);
    }

    #[test]
    fn blank_cards_need_opt_in_and_no_prefix() {
        assert!(!Selector::new(None).matches(None));
        assert!(Selector::new(None).allow_blank().matches(None));
        for prefix in [prefix("1"), Some(ZERO.into())] {
            let selector = Selector::new(prefix).allow_blank();
            assert!(!selector.matches(None));
        }
    }

    #[test]
    fn unique_rejects_none_and_ambiguous() {
        for exact in [false, true] {
            assert!(matches!(
                one::<()>(vec![], vec![], exact),
                Err(Error::NoCard)
            ));
            assert_eq!(one(vec![1], vec![], exact).unwrap(), 1);
            assert!(matches!(
                one(vec![1, 2, 3], vec![], exact),
                Err(Error::Ambiguous { matches: 3 })
            ));
        }
    }

    #[test]
    fn unique_rejects_unreadable_readers() {
        // Any unreadable reader might hold a card matching a prefix.
        for prefix in [None, prefix("12")] {
            let selector = Selector::new(prefix);
            for found in [vec![], vec![("a".to_owned(), Ok(Some(Some(A))))]] {
                let mut probes = found;
                probes.push(("bad".to_owned(), Err(Error::CardChanged)));
                let (cards, skipped) = selector.collect(probes, |guid| *guid);
                assert!(matches!(
                    one(cards, skipped, selector.guid().is_some()),
                    Err(Error::Unreadable(readers)) if readers == ["bad"]
                ));
            }
        }
    }

    #[test]
    fn unique_full_guid_ignores_other_unreadable_readers() {
        let selector = Selector::new(Some(A.into()));
        let unique = |found: Vec<(&str, Option<Guid>)>| {
            let mut probes: Vec<_> = found
                .into_iter()
                .map(|(reader, guid)| (reader.to_owned(), Ok(Some(guid))))
                .collect();
            probes.push(("bad".to_owned(), Err(Error::CardChanged)));
            let (cards, skipped) = selector.collect(probes, |guid| *guid);
            one(cards, skipped, selector.guid().is_some())
        };
        assert_eq!(
            unique(vec![("a", Some(A)), ("b", Some(B))]).unwrap(),
            Some(A)
        );
        // The unreadable reader might hold the pinned card.
        assert!(matches!(
            unique(vec![("b", Some(B))]),
            Err(Error::Unreadable(readers)) if readers == ["bad"]
        ));
        assert!(matches!(
            unique(vec![("a", Some(A)), ("a2", Some(A))]),
            Err(Error::Ambiguous { matches: 2 })
        ));
    }

    #[test]
    fn only_blank_cards_fail_on_reconnect() {
        assert!(blank_reconnected(None, 0, 1));
        assert!(!blank_reconnected(None, 1, 1));
        assert!(!blank_reconnected(Some(A), 0, 1));
    }

    #[test]
    fn scan_filters_and_collects_skipped() {
        let probes = [
            ("a".to_owned(), Ok(Some(Some(A)))),
            ("b".to_owned(), Ok(Some(Some(B)))),
            ("blank".to_owned(), Ok(Some(None))),
            ("empty".to_owned(), Ok(None)),
            ("bad".to_owned(), Err(Error::CardChanged)),
        ];
        let selector = Selector::new(prefix("1234")).allow_blank();
        let (cards, skipped) = selector.collect(probes, |guid| *guid);
        assert_eq!(cards, [Some(B)]);
        assert!(matches!(
            skipped.as_slice(),
            [SkippedReader { reader, error: Error::CardChanged }] if reader == "bad"
        ));
    }
}
