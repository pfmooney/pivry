// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `pivry agent enroll|forget|revoke`, label lookup for `-g`, and warnings
//! when a tool command leaves a `known_cards` entry stale.

use crate::{cli::TrustCommand, error::Failure};
use pivry::{
    Arena, Guid, TerminalText,
    card::{Candidate, GuidPrefix, Selector},
    known_cards::{self, Entry, KnownCards, guid_hex},
};

pub fn run(arena: &Arena, command: &TrustCommand) -> Result<(), Failure> {
    let path = crate::paths(None)?.known_cards;
    let (done, entry) = match command {
        TrustCommand::Enroll { label, card, force } => {
            return enroll(arena, &path, label, card.as_deref(), *force);
        }
        TrustCommand::Forget { card, revoked } => (
            "Forgot",
            known_cards::update(&path, |cards| cards.forget(card, *revoked))?,
        ),
        TrustCommand::Revoke { card, reason } => (
            "Revoked",
            known_cards::update(&path, |cards| cards.revoke(card, reason.as_deref()))?,
        ),
    };
    println!("{done} {}", describe(&entry));
    match crate::control::reload_running(arena) {
        Some(Ok(())) => println!("The running agent applied it."),
        // Trust applies even when the config does not reload.
        Some(Err(error)) => println!(
            "The running agent applied it, but its config did not reload: {}",
            TerminalText(&error)
        ),
        _ => println!("A running agent applies the change before its next use of the card."),
    }
    Ok(())
}

fn short(guid: &Guid) -> String {
    guid_hex(guid)[..8].to_owned()
}

fn describe(entry: &Entry) -> String {
    format!("{} ({})", TerminalText(&entry.label), short(&entry.guid))
}

/// A `-g` value: an enrolled label's GUID, else a GUID prefix, which under
/// `pivy-tool` is whole bytes, as pivy parses it.
fn card_guid(cards: &KnownCards, card: &str, pivy: bool) -> Result<GuidPrefix, Failure> {
    if let Some(entry) = cards.label(card) {
        return Ok(entry.guid.into());
    }
    crate::cli::guid_prefix(card, pivy).map_err(|error| {
        let card = TerminalText(card);
        Failure::usage(format!("-g {card} is not an enrolled label; {error}"))
    })
}

/// [`card_guid`] for tool commands. An unusable `known_cards` only fails a
/// value that cannot be a GUID prefix.
pub(crate) fn tool_guid(card: &str, pivy: bool) -> Result<GuidPrefix, Failure> {
    let cards = crate::paths(None).and_then(|paths| Ok(known_cards::load(&paths.known_cards)?));
    match cards {
        Ok(cards) => card_guid(&cards, card, pivy),
        Err(error) => match crate::cli::guid_prefix(card, pivy) {
            Ok(guid) => {
                eprintln!("pivry: warning: labels unavailable: {}", error.message);
                Ok(guid)
            }
            Err(_) => Err(error),
        },
    }
}

fn enroll(
    arena: &Arena,
    path: &std::path::Path,
    label: &str,
    card: Option<&str>,
    force: bool,
) -> Result<(), Failure> {
    let cards = known_cards::load(path)?;
    let mut candidate = match card {
        Some(card) => Selector::new(Some(card_guid(&cards, card, false)?)).unique(arena)?,
        None => only_card(arena, &cards)?,
    };
    let guid = candidate
        .guid()
        .ok_or("card has no GUID; run `pivry tool init` or `pivry tool setup` first")?;
    let auth = known_cards::card_auth(&mut candidate)?;
    let entry = Entry {
        guid,
        label: label.to_owned(),
        key: auth.key,
        revoked: false,
    };
    // A dry run makes the same checks as the write below. It runs unlocked,
    // so the preview can go stale before the user answers: the locked write
    // checks again and fails clearly on a label taken or a card revoked
    // meanwhile. An entry for this GUID made meanwhile is replaced unshown,
    // which is still what enrolling this card under `label` means.
    let replaced = cards.clone().enroll(entry.clone(), force)?;
    println!(
        "Card {} in {}",
        guid_hex(&guid),
        TerminalText(candidate.reader())
    );
    match &entry.key {
        Some(key) => println!(
            "9E key: {}",
            pivry::ssh::fingerprint(key).map_err(|error| error.to_string())?
        ),
        None => println!(
            "No 9E key: the card cannot be authenticated, and the agent drops a cached PIN \
             on every reconnect"
        ),
    }
    if auth.policy_unknown {
        eprintln!(
            "pivry agent: warning: cannot read the 9E key's PIN and touch policy; \
             if it needs either, every agent session will block on it"
        );
    }
    if let Some(old) = &replaced {
        let changed = if old.key == entry.key {
            ""
        } else {
            ", whose 9E key differs"
        };
        println!("This replaces the entry {}{changed}", describe(old));
    }
    let label = TerminalText(label);
    if !confirm(&format!("Enroll this card as {label}? [y/N] "))? {
        return Err("not enrolled".into());
    }
    known_cards::update(path, |cards| cards.enroll(entry, force))?;
    println!("Enrolled {label}");
    Ok(())
}

/// The one present card, or a failure listing every present card.
fn only_card(arena: &Arena, cards: &KnownCards) -> Result<Candidate, Failure> {
    let mut scan = Selector::new(None).allow_blank().scan(arena)?;
    if scan.skipped.is_empty() {
        match scan.cards.len() {
            0 => return Err(pivry::Error::NoCard.into()),
            1 => return Ok(scan.cards.remove(0)),
            _ => {}
        }
    }
    let mut message = String::from("select one card with -g; present cards:");
    for card in &scan.cards {
        let reader = TerminalText(card.reader());
        let (guid, label) = match card.guid() {
            Some(guid) => (short(&guid), cards.enrolled(guid).map(describe)),
            None => ("no GUID ".to_owned(), None),
        };
        let label = label.map(|label| format!("  {label}")).unwrap_or_default();
        message.push_str(&format!("\n  {guid}  {reader}{label}"));
    }
    for skipped in &scan.skipped {
        let reader = TerminalText(&skipped.reader);
        message.push_str(&format!("\n  unreadable  {reader}: {}", skipped.error));
    }
    Err(message.into())
}

/// Ask on the terminal; only "y" or "yes" agrees.
fn confirm(prompt: &str) -> Result<bool, Failure> {
    let deadline = std::time::Instant::now() + crate::prompt::PROMPT_TIMEOUT;
    let answer = crate::secure_input::read_answer(prompt, deadline)
        .map_err(|error| format!("confirmation prompt: {error}"))?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

/// `setup --enroll LABEL`: no confirmation, since setup made the 9E key.
pub(crate) fn enroll_new(label: &str, guid: Guid, key: Vec<u8>) -> Result<(), Failure> {
    let entry = Entry {
        guid,
        label: label.to_owned(),
        key: Some(key),
        revoked: false,
    };
    known_cards::update(&crate::paths(None)?.known_cards, |cards| {
        cards.enroll(entry, false)
    })
    .map_err(|error| format!("setup finished, but enrolling failed: {error}"))?;
    println!("Enrolled {}", TerminalText(label));
    Ok(())
}

/// Fails early, before setup changes the card, on anything that would
/// make `setup --enroll` fail at the end. `guid` is the card's, or `None`
/// for a blank card, which setup gives a new GUID.
pub(crate) fn check_enroll(label: &str, guid: Option<Guid>) -> Result<(), Failure> {
    known_cards::check_label(label)?;
    let cards = known_cards::load(&crate::paths(None)?.known_cards)?;
    check_enroll_in(&cards, label, guid)
}

fn check_enroll_in(cards: &KnownCards, label: &str, guid: Option<Guid>) -> Result<(), Failure> {
    if let Some(holder) = cards.label(label).filter(|e| Some(e.guid) != guid) {
        let label = TerminalText(label);
        return Err(format!("label {label} is in use by card {}", short(&holder.guid)).into());
    }
    // Setup makes a new 9E key, so only a GUID-only revocation can match.
    if guid.is_some_and(|guid| cards.is_revoked(guid, None)) {
        return Err("card is revoked; set it up without --enroll, then run \
                    `pivry agent enroll --force`"
            .into());
    }
    Ok(())
}

/// The enrolled entry for `guid`, if any. Problems with the file are
/// reported by the commands that use it, not by these warnings.
fn enrolled(guid: Guid) -> Option<Entry> {
    let cards = known_cards::load(&crate::paths(None).ok()?.known_cards).ok()?;
    cards.enrolled(guid).cloned()
}

/// Warn when a card's 9E key changed under its enrolled entry.
pub(crate) fn warn_new_key(guid: Guid, key: Option<&[u8]>) {
    if let Some(entry) = enrolled(guid).filter(|entry| entry.key.as_deref() != key) {
        let label = TerminalText(&entry.label);
        eprintln!(
            "pivry tool: warning: card {label} has a new 9E key; \
             run `pivry agent enroll {label}` to re-enroll it"
        );
    }
}

/// Warn when an enrolled card got a new GUID.
pub(crate) fn warn_new_guid(previous: Guid) {
    if let Some(entry) = enrolled(previous) {
        let label = TerminalText(&entry.label);
        eprintln!(
            "pivry tool: warning: card {label} has a new GUID; run `pivry agent forget \
             {label}`, then `pivry agent enroll {label}`"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn g_takes_a_label_then_a_guid_prefix() {
        let full = "0".repeat(32);
        let cards = KnownCards::parse(&format!("{} cafe none\n", "01".repeat(16))).unwrap();
        let g = |card, pivy| card_guid(&cards, card, pivy).map_err(|e| e.message);
        // A label hides the GUID prefix it spells.
        assert_eq!(g("cafe", false), Ok(Guid([1; 16]).into()));
        assert_eq!(g("CAFE", true), Ok("cafe".parse().unwrap()));
        // pivry takes any number of digits; pivy-tool, whole bytes.
        assert_eq!(g("0123456", false), Ok("0123456".parse().unwrap()));
        assert!(g("0123456", true).unwrap_err().contains("even-length"));
        assert!(
            g(&format!("{full}0"), false)
                .unwrap_err()
                .contains("1 to 32")
        );
    }

    #[test]
    fn setup_enroll_checks_the_label_against_the_cards_guid() {
        let (a, b) = ("01".repeat(16), "02".repeat(16));
        let cards = KnownCards::parse(&format!("{a} work none\n@revoked {b} old none\n")).unwrap();
        let check = |label, guid| check_enroll_in(&cards, label, guid).map_err(|e| e.message);
        assert!(check("work", Some(Guid([1; 16]))).is_ok());
        assert!(check("spare", None).is_ok());
        for card in [None, Some(Guid([2; 16]))] {
            assert!(
                check("work", card)
                    .unwrap_err()
                    .contains("in use by card 01010101")
            );
        }
        assert!(
            check("spare", Some(Guid([2; 16])))
                .unwrap_err()
                .contains("revoked")
        );
    }
}
