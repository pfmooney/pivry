// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The trust store, `known_cards` (docs/known-cards.md): one card per
//! line, `known_hosts` style, as `[@revoked] GUID LABEL KEY [# comment]`.
//! KEY is the 9E public key in OpenSSH form, or `none`. Only an explicit
//! enroll, forget or revoke writes it, through [`update`].

use crate::{Error, ErrorKind, Hex, Step, TerminalText, card::CardSource, decode_hex, ssh};
use piv::{
    Guid, Session, Slot,
    yubikey::{MetadataTarget, YubiKeyMetadata},
};
use std::{
    fs,
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

const REVOKED: &str = "@revoked";

/// One card. A revoked entry keeps its label for display but does not hold
/// it: an active entry may reuse it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub guid: Guid,
    pub label: String,
    /// SSH wire blob of the 9E key; `None` for a card without one.
    pub key: Option<Vec<u8>>,
    pub revoked: bool,
}

/// A parsed file. Lines that are not changed are written back verbatim.
#[derive(Debug, Clone, Default)]
pub struct KnownCards {
    lines: Vec<Line>,
}

#[derive(Debug, Clone)]
struct Line {
    text: String,
    entry: Option<Entry>,
}

/// Uppercase hex, as `known_cards` and pivy print GUIDs.
pub fn guid_hex(guid: &Guid) -> String {
    Hex(&guid.0).to_string().to_uppercase()
}

fn invalid(message: impl Into<String>) -> Error {
    Error::KnownCards(message.into())
}

/// Labels are single fields: no whitespace, control characters or `#`, and
/// no leading `@`, which marks a line.
pub fn check_label(label: &str) -> Result<(), Error> {
    let bad = |c: char| c.is_whitespace() || c.is_control() || c == '#';
    if label.is_empty() || label.starts_with('@') || label.contains(bad) {
        return Err(invalid(
            "a label cannot contain whitespace, control characters or #, or start with @",
        ));
    }
    Ok(())
}

pub(crate) fn parse_guid(text: &str) -> Option<Guid> {
    decode_hex(text)?.try_into().ok().map(Guid)
}

fn parse_line(line: &str) -> Result<Option<Entry>, &'static str> {
    let content = line.split_once('#').map_or(line, |(content, _)| content);
    let mut fields = content.split_whitespace();
    let Some(first) = fields.next() else {
        return Ok(None);
    };
    let revoked = first == REVOKED;
    let guid = if revoked {
        fields.next().ok_or("missing GUID")?
    } else if first.starts_with('@') {
        return Err("unknown marker");
    } else {
        first
    };
    let guid = parse_guid(guid).ok_or("GUID must be 32 hex digits")?;
    let label = fields.next().ok_or("missing label")?;
    check_label(label).map_err(|_| "invalid label")?;
    let key = match fields.next().ok_or("missing 9E key")? {
        "none" => None,
        kind => {
            let data = fields.next().ok_or("missing 9E key data")?;
            let blob = ssh::public_key_blob(&format!("{kind} {data}"));
            Some(blob.map_err(|_| "invalid or unsupported 9E key")?)
        }
    };
    if fields.next().is_some() {
        return Err("unknown field after the 9E key");
    }
    Ok(Some(Entry {
        guid,
        label: label.to_owned(),
        key,
        revoked,
    }))
}

fn render(entry: &Entry, comment: &str) -> Result<String, Error> {
    let key = match &entry.key {
        None => "none".to_owned(),
        Some(blob) => ssh_key::PublicKey::from_bytes(blob)
            .and_then(|key| key.to_openssh())
            .map_err(|_| Error::CardState("9E key cannot be rendered as SSH"))?,
    };
    let marker = if entry.revoked { "@revoked " } else { "" };
    let guid = guid_hex(&entry.guid);
    Ok(format!("{marker}{guid} {} {key}  # {comment}", entry.label))
}

/// Today's UTC date as YYYY-MM-DD, for entry comments.
fn today() -> Result<String, Error> {
    let date = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|now| x509_cert::der::DateTime::from_unix_duration(now).ok())
        .ok_or_else(|| std::io::Error::other("system clock out of range"))?;
    let (year, month, day) = (date.year(), date.month(), date.day());
    Ok(format!("{year:04}-{month:02}-{day:02}"))
}

/// Whether revoked `entry` covers a card: by 9E key, or by GUID for `none`.
fn revokes(entry: &Entry, guid: Guid, key: Option<&[u8]>) -> bool {
    entry.revoked
        && match &entry.key {
            Some(revoked) => Some(revoked.as_slice()) == key,
            None => entry.guid == guid,
        }
}

impl KnownCards {
    /// Fails on any malformed line, or on a GUID or label used by two
    /// active entries.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let mut lines = Vec::new();
        for (number, text) in (1..).zip(text.lines()) {
            let entry =
                parse_line(text).map_err(|reason| invalid(format!("line {number}: {reason}")))?;
            lines.push(Line {
                text: text.to_owned(),
                entry,
            });
        }
        let cards = Self { lines };
        for (index, entry) in cards.active() {
            for (earlier, other) in cards.active().take_while(|&(i, _)| i < index) {
                let what = if entry.guid == other.guid {
                    "GUID"
                } else if entry.label == other.label {
                    "label"
                } else {
                    continue;
                };
                let (number, earlier) = (index + 1, earlier + 1);
                return Err(invalid(format!(
                    "line {number}: {what} already enrolled on line {earlier}"
                )));
            }
        }
        Ok(cards)
    }

    /// Every entry, with its line index.
    fn indexed(&self) -> impl Iterator<Item = (usize, &Entry)> {
        (self.lines.iter().enumerate()).filter_map(|(i, line)| Some((i, line.entry.as_ref()?)))
    }

    /// The entries that are not revoked, with their line indices.
    fn active(&self) -> impl Iterator<Item = (usize, &Entry)> {
        self.indexed().filter(|(_, entry)| !entry.revoked)
    }

    pub fn render(&self) -> String {
        self.lines.iter().fold(String::new(), |mut out, line| {
            out.push_str(&line.text);
            out.push('\n');
            out
        })
    }

    pub fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.indexed().map(|(_, entry)| entry)
    }

    /// The entries that are not revoked.
    pub fn active_entries(&self) -> impl Iterator<Item = &Entry> {
        self.active().map(|(_, entry)| entry)
    }

    /// The active entry `card` names, as a label or GUID prefix.
    pub fn resolve(&self, card: &str) -> Result<&Entry, Error> {
        let entry = &self.lines[self.find(card, false)?].entry;
        match entry.as_ref().expect("found an entry") {
            entry if entry.revoked => Err(invalid(format!("{} is revoked", TerminalText(card)))),
            entry => Ok(entry),
        }
    }

    /// The active entry holding `label`.
    pub fn label(&self, label: &str) -> Option<&Entry> {
        self.active().map(|(_, e)| e).find(|e| e.label == label)
    }

    /// The active entry for `guid`.
    pub fn enrolled(&self, guid: Guid) -> Option<&Entry> {
        self.active().map(|(_, e)| e).find(|e| e.guid == guid)
    }

    /// Whether a revoked entry covers the card with `guid` and 9E `key`.
    pub fn is_revoked(&self, guid: Guid, key: Option<&[u8]>) -> bool {
        self.entries().any(|entry| revokes(entry, guid, key))
    }

    /// The entry `card` names: an exact active label, else a unique GUID
    /// prefix among active entries, else among revoked ones. With
    /// `revoked`, a unique label or GUID prefix among revoked entries only,
    /// which reaches one whose GUID an active entry shares.
    fn find(&self, card: &str, revoked: bool) -> Result<usize, Error> {
        let prefix = card.parse::<crate::card::GuidPrefix>().ok();
        let guid = |e: &Entry| prefix.as_ref().is_some_and(|p| p.matches(e.guid));
        let label = |e: &Entry| e.label == card;
        let stages: &[&dyn Fn(&Entry) -> bool] = if revoked {
            &[&|e| e.revoked && (label(e) || guid(e))]
        } else {
            &[
                &|e| !e.revoked && label(e),
                &|e| !e.revoked && guid(e),
                &|e| e.revoked && guid(e),
            ]
        };
        let name = TerminalText(card);
        for matches in stages {
            let mut found = self.indexed().filter(|(_, e)| matches(e));
            match (found.next(), found.next()) {
                (None, _) => {}
                (Some((index, _)), None) => return Ok(index),
                (Some(_), Some(_)) if revoked => {
                    return Err(invalid(format!(
                        "{name} matches several revoked entries; type more GUID digits, \
                         or edit known_cards by hand"
                    )));
                }
                (Some(_), Some(_)) => {
                    return Err(invalid(format!(
                        "{name} matches several cards; type more GUID digits"
                    )));
                }
            }
        }
        let which = if revoked { "revoked" } else { "enrolled" };
        Err(invalid(format!("no {which} card matches {name}")))
    }

    /// Enroll a card, replacing the active entry for its GUID; returns the
    /// replaced entry. A revoked card needs `force`, which drops the
    /// revoked entries covering it.
    pub fn enroll(&mut self, mut entry: Entry, force: bool) -> Result<Option<Entry>, Error> {
        entry.revoked = false;
        check_label(&entry.label)?;
        if (self.active()).any(|(_, e)| e.label == entry.label && e.guid != entry.guid) {
            return Err(invalid(format!(
                "label {} is in use by another card",
                entry.label
            )));
        }
        let (guid, key) = (entry.guid, entry.key.as_deref());
        if self.is_revoked(guid, key) {
            if !force {
                return Err(invalid("card is revoked; use --force to enroll it again"));
            }
            (self.lines).retain(|line| !line.entry.as_ref().is_some_and(|e| revokes(e, guid, key)));
        }
        let line = Line {
            text: render(&entry, &format!("enrolled {}", today()?))?,
            entry: Some(entry),
        };
        let existing = self.active().find(|(_, e)| e.guid == guid).map(|(i, _)| i);
        match existing {
            Some(index) => Ok(std::mem::replace(&mut self.lines[index], line).entry),
            None => {
                self.lines.push(line);
                Ok(None)
            }
        }
    }

    /// Delete the entry `card` names; with `revoked`, only a revoked one.
    pub fn forget(&mut self, card: &str, revoked: bool) -> Result<Entry, Error> {
        let index = self.find(card, revoked)?;
        Ok(self.lines.remove(index).entry.expect("found an entry"))
    }

    /// Mark the entry `card` names revoked, with the date and `reason` as
    /// its comment.
    pub fn revoke(&mut self, card: &str, reason: Option<&str>) -> Result<Entry, Error> {
        if reason.is_some_and(|reason| reason.contains(char::is_control)) {
            return Err(Error::InvalidInput("reason must be one line of text"));
        }
        let index = self.find(card, false)?;
        let entry = self.lines[index].entry.as_ref().expect("found an entry");
        if entry.revoked {
            return Err(invalid(format!("{} is already revoked", entry.label)));
        }
        let comment = match reason {
            Some(reason) => format!("revoked {}: {reason}", today()?),
            None => format!("revoked {}", today()?),
        };
        let entry = Entry {
            revoked: true,
            ..entry.clone()
        };
        let text = render(&entry, &comment)?;
        self.lines[index] = Line {
            text,
            entry: Some(entry.clone()),
        };
        Ok(entry)
    }
}

/// Refuse what others could write, as ssh's StrictModes does: group or
/// world write permission, or an owner other than us or root.
fn check_mode(metadata: &fs::Metadata, what: &str) -> Result<(), Error> {
    // SAFETY: getuid has no preconditions and cannot fail.
    let uid = unsafe { libc::getuid() };
    if metadata.mode() & 0o022 != 0 || (metadata.uid() != uid && metadata.uid() != 0) {
        return Err(invalid(format!(
            "{what} is writable by others or owned by another user"
        )));
    }
    Ok(())
}

/// Read the file at `path`. A missing file or directory is an empty store;
/// an insecure one is an error.
pub fn load(path: &Path) -> Result<KnownCards, Error> {
    let dir = path
        .parent()
        .ok_or_else(|| Error::KnownCards("path has no directory".into()))?;
    match fs::metadata(dir) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(KnownCards::default());
        }
        metadata => check_mode(&metadata?, "the known_cards directory")?,
    }
    let mut file = match fs::File::open(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(KnownCards::default());
        }
        file => file?,
    };
    check_mode(&file.metadata()?, "known_cards")?;
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    KnownCards::parse(&text)
}

/// Re-read the file and apply `f` under an exclusive lock on the sidecar
/// `known_cards.lock`, then replace the file atomically. Nothing is written
/// if `f` fails.
pub fn update<R>(
    path: &Path,
    f: impl FnOnce(&mut KnownCards) -> Result<R, Error>,
) -> Result<R, Error> {
    let dir = path
        .parent()
        .ok_or_else(|| Error::KnownCards("path has no directory".into()))?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(path.with_extension("lock"))?;
    // SAFETY: `lock` stays open for the call; the lock ends when it closes.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let mut cards = load(path)?;
    let result = f(&mut cards)?;
    let mut temp = tempfile::NamedTempFile::new_in(dir)?;
    temp.write_all(cards.render().as_bytes())?;
    temp.as_file().sync_all()?;
    temp.persist(path).map_err(|error| error.error)?;
    // The rename is durable only once the directory is synced too.
    fs::File::open(dir)?.sync_all()?;
    Ok(result)
}

/// The 9E key enrolling a card would record.
#[derive(Debug, PartialEq, Eq)]
pub struct CardAuth {
    /// `None`: the slot holds neither a certificate nor, as key metadata
    /// shows, a key.
    pub key: Option<Vec<u8>>,
    /// The card could not report the key's PIN and touch policy.
    pub policy_unknown: bool,
}

/// Read the card's 9E key. A key that needs a PIN or touch is refused:
/// every fresh agent session would block on its challenge.
pub fn card_auth(card: &mut impl CardSource) -> Result<CardAuth, Error> {
    const SLOT: Slot = Slot::CARD_AUTHENTICATION;
    card.with_session(|session| {
        let metadata = |session: &mut Session<_>| {
            session
                .yubikey()
                .and_then(|mut yubikey| yubikey.metadata(MetadataTarget::Key(SLOT)))
                .map_err(Error::from)
        };
        let identity = match session.identity(SLOT).map_err(Error::from) {
            // The certificate is missing; only key metadata shows the slot
            // empty. A key without its certificate is not recorded as none.
            Err(Error::NotFound) => {
                return match metadata(session) {
                    Err(Error::NotFound) => Ok(CardAuth {
                        key: None,
                        policy_unknown: false,
                    }),
                    Err(error) if error.kind() == ErrorKind::CardLost => Err(error),
                    Ok(_) => Err(Error::CardState(
                        "9E holds a key but no certificate; \
                         write one with `pivry tool write-cert 9e`",
                    )),
                    Err(_) => Err(Error::CardState(
                        "9E has no certificate, and the card cannot report whether it holds a key",
                    )),
                };
            }
            identity => identity.map_err(|error| error.context(Step::ReadSlot(SLOT)))?,
        };
        let key = ssh::identity(&identity)
            .map_err(|_| Error::CardState("9E key is not a supported SSH key"))?
            .key_blob;
        let policy_unknown = match metadata(session) {
            Ok(metadata) => blocks(&metadata)?,
            Err(error) if error.kind() == ErrorKind::CardLost => return Err(error),
            Err(_) => true,
        };
        Ok(CardAuth {
            key: Some(key),
            policy_unknown,
        })
    })
}

/// Refuse a policy that needs a PIN or touch; `Ok(true)` if it is unknown.
fn blocks(metadata: &YubiKeyMetadata) -> Result<bool, Error> {
    let (pin, touch) = (metadata.requires_pin(), metadata.requires_touch());
    if pin == Some(true) || touch == Some(true) {
        return Err(Error::CardState(
            "the 9E key requires a PIN or touch; the agent could not authenticate the card",
        ));
    }
    Ok(pin.is_none() || touch.is_none())
}

#[cfg(test)]
mod tests;
