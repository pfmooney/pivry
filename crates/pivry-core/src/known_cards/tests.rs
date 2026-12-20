// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use super::*;
use crate::card::sim::SimSource;
use piv::{
    test_support::{SimCard, SimKey},
    yubikey::{PinPolicy, TouchPolicy},
};
use std::os::unix::fs::PermissionsExt;

const A: &str = "0123456789ABCDEF0123456789ABCDEF";
const B: &str = "FEDCBA9876543210FEDCBA9876543210";
const C: &str = "ABCD0000000000000000000000000000";

/// An OpenSSH key text and its wire blob.
fn key(seed: u8) -> (String, Vec<u8>) {
    let key = ssh_key::PublicKey::from(ssh_key::public::Ed25519PublicKey([seed; 32]));
    (key.to_openssh().unwrap(), key.to_bytes().unwrap())
}

fn guid(hex: &str) -> Guid {
    parse_guid(hex).unwrap()
}

fn error(text: &str) -> String {
    KnownCards::parse(text).unwrap_err().to_string()
}

fn sample() -> String {
    let (k1, k2) = (key(1).0, key(2).0);
    format!(
        "# guid label key\n\
         {A}  work  {k1}  # enrolled 2026-11-17\n\
         \n\
         @revoked {B} work {k2} # revoked 2026-12-02: lost\n\
         {}\tlegacy none#trailing\n",
        C.to_lowercase()
    )
}

#[test]
fn parses_entries_comments_and_round_trips() {
    let text = sample();
    let cards = KnownCards::parse(&text).unwrap();
    let entries: Vec<_> = cards.entries().cloned().collect();
    let revoked = Entry {
        revoked: true,
        ..entry(B, "work", Some(2))
    };
    let expected = [entry(A, "work", Some(1)), revoked, entry(C, "legacy", None)];
    assert_eq!(entries, expected);
    assert_eq!(cards.render(), text);
    assert_eq!(cards.label("work").unwrap().guid, guid(A));
    assert!(cards.label("missing").is_none());
    assert!(KnownCards::parse("").unwrap().entries().next().is_none());
}

#[test]
fn malformed_lines_fail_with_their_number() {
    let (k, _) = key(1);
    let kind = k.split_once(' ').unwrap().0;
    for (line, reason) in [
        (A.to_owned(), "missing label"),
        (format!("{A} work"), "missing 9E key"),
        (format!("{A} work {kind}"), "missing 9E key data"),
        (format!("{A} work {kind} AAAA"), "invalid or unsupported"),
        (format!("{A} work {k} extra"), "unknown field"),
        (format!("{A} wo#rk {k}"), "missing 9E key"),
        (format!("{A} @work none"), "invalid label"),
        (format!("{}G work none", &A[1..]), "32 hex digits"),
        (format!("@cert-authority {A} work none"), "unknown marker"),
        ("@revoked".to_owned(), "missing GUID"),
    ] {
        let message = error(&format!("# header\n{line}\n"));
        assert!(message.contains("line 2: "), "{line}: {message}");
        assert!(message.contains(reason), "{line}: {message}");
    }
}

#[test]
fn active_guids_and_labels_are_unique() {
    assert!(error(&format!("{A} a none\n{A} b none\n")).contains("line 2: GUID already"));
    assert!(error(&format!("{A} a none\n{B} a none\n")).contains("line 2: label already"));
    // Revoked entries hold neither.
    KnownCards::parse(&format!("@revoked {A} a none\n{A} a none\n{B} b none\n")).unwrap();
}

#[test]
fn labels_win_over_guid_prefixes() {
    let cards = KnownCards::parse(&format!(
        "{A} abcd none\n{C} other none\n@revoked {B} old none\n"
    ))
    .unwrap();
    let resolve = |card: &str| {
        cards
            .find(card, false)
            .map(|i| cards.lines[i].entry.clone().unwrap().label)
    };
    // "abcd" is a label and also a prefix of C's GUID.
    assert_eq!(resolve("abcd").unwrap(), "abcd");
    assert_eq!(resolve("ABCD").unwrap(), "other");
    assert_eq!(resolve("0").unwrap(), "abcd");
    // Revoked entries are found by GUID only, after active ones.
    assert_eq!(resolve("fed").unwrap(), "old");
    assert!(fails(resolve("old"), "no enrolled card"));
    assert!(fails(resolve("9"), "no enrolled card"));
    // The typed name is escaped in messages.
    let error = cards.resolve("x\x1b[2J").unwrap_err().to_string();
    assert!(!error.contains('\x1b'), "{error:?}");
    let two = KnownCards::parse(&format!("{A} a none\n00{} b none\n", &A[2..])).unwrap();
    assert!(two.find("", false).is_err());
    assert!(fails(two.find("0", false), "several"));
    assert_eq!(two.find("01", false).unwrap(), 0);
}

/// Whether `result` failed with a message containing `reason`.
fn fails<T>(result: Result<T, Error>, reason: &str) -> bool {
    result.is_err_and(|error| error.to_string().contains(reason))
}

fn entry(hex: &str, label: &str, seed: Option<u8>) -> Entry {
    Entry {
        guid: guid(hex),
        label: label.into(),
        key: seed.map(|seed| key(seed).1),
        revoked: false,
    }
}

#[test]
fn enroll_appends_replaces_and_guards_labels() {
    let mut cards = KnownCards::parse(&sample()).unwrap();
    assert_eq!(
        cards.enroll(entry(B, "spare", Some(3)), false).unwrap(),
        None
    );
    let last = line(&cards, 5);
    assert!(
        last.starts_with(&format!("{B} spare {} ", key(3).0)),
        "{last}"
    );
    assert!(last.contains("  # enrolled 20"), "{last}");
    // Re-enrolling a GUID replaces its entry in place, under any free label.
    let replaced = cards.enroll(entry(A, "job", Some(4)), false).unwrap();
    assert_eq!(replaced.unwrap().label, "work");
    assert!(line(&cards, 1).starts_with(&format!("{A} job ")));
    for label in ["spare", "legacy"] {
        let result = cards.enroll(entry(A, label, Some(4)), false);
        assert!(fails(result, "in use by another card"));
    }
    for label in ["", "@x", "a\u{1b}b", "a b", "a#b"] {
        assert!(fails(cards.enroll(entry(A, label, None), false), "a label"));
    }
    let reparsed = KnownCards::parse(&cards.render()).unwrap();
    assert_eq!(reparsed.entries().count(), 4);
}

/// Line `index` (from 0) of the rendered file.
fn line(cards: &KnownCards, index: usize) -> String {
    cards.render().lines().nth(index).unwrap().to_owned()
}

#[test]
fn revoked_cards_need_force() {
    let mut cards = KnownCards::parse(&sample()).unwrap();
    // B's key was revoked; any GUID presenting it is the same card.
    assert!(fails(
        cards.enroll(entry(C, "x", Some(2)), false),
        "--force"
    ));
    assert!(cards.is_revoked(guid(A), Some(&key(2).1)));
    // The same GUID with a new 9E key is a different card.
    assert!(!cards.is_revoked(guid(B), Some(&key(9).1)));
    cards.enroll(entry(B, "x", Some(2)), true).unwrap();
    assert!(!cards.is_revoked(guid(B), Some(&key(2).1)));
    assert_eq!(cards.entries().filter(|e| e.revoked).count(), 0);
    // A revoked `none` entry matches on the GUID.
    let mut cards = KnownCards::parse(&format!("@revoked {A} old none\n")).unwrap();
    assert!(cards.enroll(entry(A, "new", None), false).is_err());
    assert!(cards.enroll(entry(A, "new", Some(1)), false).is_err());
    assert!(cards.enroll(entry(B, "new", None), false).is_ok());
}

#[test]
fn revoke_and_forget() {
    let mut cards = KnownCards::parse(&sample()).unwrap();
    assert!(cards.revoke("legacy", Some("bad\nreason")).is_err());
    assert!(
        cards
            .revoke("legacy", Some("left on a train"))
            .unwrap()
            .revoked
    );
    let last = line(&cards, 4);
    let start = format!("@revoked {C} legacy none  # revoked {}", today().unwrap());
    assert_eq!(last, format!("{start}: left on a train"));
    assert!(fails(cards.revoke(&C[..6], None), "already revoked"));
    cards.revoke("work", None).unwrap();
    assert!(line(&cards, 1).ends_with(&format!("  # revoked {}", today().unwrap())));
    // Forgetting deletes only that line; others stay verbatim.
    let mut cards = KnownCards::parse(&sample()).unwrap();
    assert_eq!(cards.forget("work", false).unwrap().guid, guid(A));
    let mut expected: Vec<_> = sample().lines().map(str::to_owned).collect();
    expected.remove(1);
    assert_eq!(cards.render(), expected.join("\n") + "\n");
}

#[test]
fn revoked_entries_behind_an_active_guid_can_be_forgotten() {
    // A's revoked old key, and A re-enrolled with a new key.
    let (k1, k2) = (key(1).0, key(2).0);
    let text = format!("@revoked {A} work {k1}\n{A} work {k2}\n@revoked {B} old none\n");
    let mut cards = KnownCards::parse(&text).unwrap();
    assert!(!cards.clone().forget(&A[..4], false).unwrap().revoked);
    assert!(!cards.clone().forget("work", false).unwrap().revoked);
    for card in [&A[..4], "work"] {
        let forgotten = cards.clone().forget(card, true).unwrap();
        assert!(forgotten.revoked && forgotten.key == Some(key(1).1));
    }
    assert_eq!(cards.find("old", true).unwrap(), 2);
    assert!(fails(cards.find("9", true), "no revoked card"));
    let mut twice = KnownCards::parse(&format!("{text}@revoked {A} work none\n")).unwrap();
    assert!(fails(twice.forget("work", true), "edit known_cards"));
    cards.forget("work", true).unwrap();
    assert_eq!(
        cards.render(),
        format!("{A} work {k2}\n@revoked {B} old none\n")
    );
}

#[test]
fn files_are_locked_replaced_and_checked() {
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("state/pivry/known_cards");
    assert!(load(&path).unwrap().entries().next().is_none());
    update(&path, |cards| {
        cards.enroll(entry(A, "work", Some(1)), false)
    })
    .unwrap();
    let dir = path.parent().unwrap();
    assert_eq!(fs::metadata(dir).unwrap().mode() & 0o777, 0o700);
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
    assert!(dir.join("known_cards.lock").exists());
    assert_eq!(load(&path).unwrap().label("work").unwrap().guid, guid(A));
    // A failed change writes nothing.
    let before = fs::read(&path).unwrap();
    assert!(update(&path, |cards| cards.forget("missing", false)).is_err());
    assert_eq!(fs::read(&path).unwrap(), before);
    // StrictModes: group- or world-writable file or directory.
    for (target, mode) in [(&path, 0o620), (&path, 0o602), (&dir.to_path_buf(), 0o720)] {
        let original = fs::metadata(target).unwrap().permissions();
        fs::set_permissions(target, fs::Permissions::from_mode(mode)).unwrap();
        assert!(fails(load(&path), "writable by others"));
        assert!(update(&path, |_| Ok(())).is_err());
        fs::set_permissions(target, original).unwrap();
    }
    fs::write(&path, "garbage\n").unwrap();
    assert!(fails(load(&path), "line 1"));
}

#[test]
fn reads_the_card_auth_key_and_its_policy() {
    let read = |card: SimCard| card_auth(&mut SimSource::new(card));
    let mut card = SimCard::new();
    assert_eq!(
        read(SimCard::new()).unwrap(),
        CardAuth {
            key: None,
            policy_unknown: false
        }
    );
    card.insert(Slot::CARD_AUTHENTICATION, SimKey::p256(3));
    let found = read(card).unwrap();
    assert!(found.key.is_some() && found.policy_unknown);
    for (pin, touch, ok) in [
        (PinPolicy::Never, TouchPolicy::Never, true),
        (PinPolicy::Once, TouchPolicy::Never, false),
        (PinPolicy::Never, TouchPolicy::Cached, false),
    ] {
        let mut card = SimCard::new();
        card.insert(Slot::CARD_AUTHENTICATION, SimKey::p256(3));
        card.set_policy(Slot::CARD_AUTHENTICATION, pin, touch);
        match read(card) {
            Ok(found) => assert!(ok && !found.policy_unknown),
            Err(error) => assert!(!ok && error.to_string().contains("PIN or touch")),
        }
    }
    let mut plain = SimCard::plain();
    plain.insert(Slot::CARD_AUTHENTICATION, SimKey::ed25519(3));
    assert!(read(plain).unwrap().policy_unknown);
}

#[test]
fn a_missing_certificate_is_not_a_missing_key() {
    let read = |card: SimCard| card_auth(&mut SimSource::new(card));
    let keyless = |mut card: SimCard| {
        card.insert(Slot::CARD_AUTHENTICATION, SimKey::p256(3));
        card.remove_certificate(Slot::CARD_AUTHENTICATION);
        card
    };
    // Key metadata shows a key, or cannot show anything.
    assert!(fails(read(keyless(SimCard::new())), "cannot report"));
    let mut reported = keyless(SimCard::new());
    reported.set_policy(
        Slot::CARD_AUTHENTICATION,
        PinPolicy::Never,
        TouchPolicy::Never,
    );
    assert!(fails(read(reported), "write-cert"));
    assert!(fails(read(keyless(SimCard::plain())), "cannot report"));
    assert!(fails(read(SimCard::plain()), "cannot report"));
}
