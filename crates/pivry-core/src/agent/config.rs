// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `agent.toml` (docs/pin-caching.md, "Config and files"): who may use the
//! control extensions, which enrolled cards are served, and their policy.

use super::{ConfirmationMode, PinCacheMode, SlotFilter};
use crate::{
    Error,
    known_cards::{Entry, KnownCards},
};
use serde::{Deserialize, Deserializer};
use std::{
    collections::{BTreeMap, HashMap},
    path::Path,
};

/// Who may use the control extensions (`<op>@pivry.org`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Control {
    /// A local peer running the agent's own executable (Linux only).
    Pivry,
    /// Any peer on a connection not marked forwarded.
    Local,
    /// Any allowed UID, forwarded connections included.
    Any,
}

impl Control {
    /// `Pivry` where the peer-executable check exists, else `Local`.
    pub fn platform_default() -> Self {
        if cfg!(target_os = "linux") {
            Self::Pivry
        } else {
            Self::Local
        }
    }
}

/// Policy for one card. The default is `pivy-agent`'s: every slot, no
/// confirmation, the PIN cached.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CardPolicy {
    pub slots: SlotFilter,
    pub confirm: ConfirmationMode,
    pub pin_cache: PinCacheMode,
    pub allow_9d: bool,
}

/// An enrolled card the agent serves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServedCard {
    pub entry: Entry,
    pub policy: CardPolicy,
}

/// `run` flags that override the config.
#[derive(Debug, Clone, Default)]
pub struct RunFlags {
    /// `--card`: the exact served set.
    pub cards: Vec<String>,
    pub no_pin_cache: bool,
}

/// A parsed and validated `agent.toml`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    control: Option<Control>,
    /// Holds `known_cards`; the CLI resolves it, and it is fixed while the
    /// agent runs.
    pub state_dir: Option<String>,
    cards: Option<Vec<String>>,
    #[serde(default)]
    defaults: Settings,
    #[serde(default)]
    card: BTreeMap<String, Settings>,
}

#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    #[serde(default, deserialize_with = "slots")]
    slots: Option<SlotFilter>,
    confirm: Option<ConfirmationMode>,
    pin_cache: Option<PinCacheMode>,
    allow_9d: Option<bool>,
}

/// `-S` syntax, starting from no slots: `"9a,9e"` exposes just those.
fn slots<'de, D: Deserializer<'de>>(d: D) -> Result<Option<SlotFilter>, D::Error> {
    let spec = String::deserialize(d)?;
    let mut filter = SlotFilter::none();
    filter.apply(&spec).map_err(serde::de::Error::custom)?;
    Ok(Some(filter))
}

/// The served cards, and the configured names that match no active entry.
#[derive(Debug, Default)]
pub struct Resolved {
    pub cards: Vec<ServedCard>,
    pub missing: Vec<String>,
}

fn invalid(message: impl Into<String>) -> Error {
    Error::Config(message.into())
}

impl Config {
    pub fn parse(text: &str) -> Result<Self, Error> {
        let config: Self = basic_toml::from_str(text).map_err(|e| invalid(e.to_string()))?;
        if config.cards.as_ref().is_some_and(Vec::is_empty) {
            return Err(invalid(
                "cards = [] serves nothing; omit it to serve every enrolled card",
            ));
        }
        if config.control == Some(Control::Pivry) && Control::platform_default() != Control::Pivry {
            return Err(invalid(
                "control = \"pivry\" needs the peer-executable check, which only Linux has; \
                 use \"local\"",
            ));
        }
        Ok(config)
    }

    /// Read `path`. A missing file is an empty config unless `explicit`.
    pub fn load(path: &Path, explicit: bool) -> Result<Self, Error> {
        match std::fs::read_to_string(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !explicit => Ok(Self::default()),
            Err(e) => Err(invalid(format!("cannot read: {e}"))),
            Ok(text) => Self::parse(&text),
        }
    }

    pub fn control(&self) -> Control {
        self.control.unwrap_or_else(Control::platform_default)
    }

    /// The served set is the first given of `--card`, `cards`, the
    /// `[card.*]` sections, or every enrolled card. Policy comes from the
    /// run flags, then the card's section, then `[defaults]`.
    pub fn resolve(&self, trust: &KnownCards, flags: &RunFlags) -> Result<Resolved, Error> {
        let mut missing = Vec::new();
        // Every section is checked, whether or not its card is served.
        let mut sections = HashMap::new();
        for (name, settings) in &self.card {
            match trust.resolve(name) {
                Ok(entry) if sections.insert(entry.guid, *settings).is_some() => {
                    return Err(invalid(format!("two [card] sections name card {name}")));
                }
                Ok(_) => {}
                Err(_) => missing.push(name.clone()),
            }
        }
        let names: Option<Vec<&String>> = if !flags.cards.is_empty() {
            Some(flags.cards.iter().collect())
        } else if let Some(cards) = &self.cards {
            Some(cards.iter().collect())
        } else if !self.card.is_empty() {
            Some(self.card.keys().collect())
        } else {
            None
        };
        let mut found = |name: &String| {
            let entry = trust.resolve(name).ok();
            if entry.is_none() && !missing.contains(name) {
                missing.push(name.clone());
            }
            entry
        };
        let entries: Vec<&Entry> = match names {
            None => trust.active_entries().collect(),
            Some(names) => names.into_iter().filter_map(&mut found).collect(),
        };
        let mut cards: Vec<ServedCard> = Vec::new();
        for entry in entries {
            if !cards.iter().any(|c| c.entry.guid == entry.guid) {
                let section = sections.get(&entry.guid).copied().unwrap_or_default();
                let policy = section.or(self.defaults).policy(flags);
                cards.push(ServedCard {
                    entry: entry.clone(),
                    policy,
                });
            }
        }
        Ok(Resolved { cards, missing })
    }
}

impl Settings {
    fn or(self, other: Self) -> Self {
        Self {
            slots: self.slots.or(other.slots),
            confirm: self.confirm.or(other.confirm),
            pin_cache: self.pin_cache.or(other.pin_cache),
            allow_9d: self.allow_9d.or(other.allow_9d),
        }
    }

    /// Only 9A is exposed by default; `--no-pin-cache` wins.
    fn policy(self, flags: &RunFlags) -> CardPolicy {
        CardPolicy {
            slots: self.slots.unwrap_or_else(SlotFilter::authentication),
            confirm: self.confirm.unwrap_or_default(),
            pin_cache: match flags.no_pin_cache {
                true => PinCacheMode::Disabled,
                false => self.pin_cache.unwrap_or_default(),
            },
            allow_9d: self.allow_9d.unwrap_or(false),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Slot;

    const A: &str = "0123456789ABCDEF0123456789ABCDEF";
    const B: &str = "FEDCBA9876543210FEDCBA9876543210";
    const C: &str = "ABCD0000000000000000000000000000";

    fn trust() -> KnownCards {
        KnownCards::parse(&format!(
            "{A} work none\n{B} backup none\n@revoked {C} old none\n"
        ))
        .unwrap()
    }

    type Served = (Vec<(String, CardPolicy)>, Vec<String>);

    fn served(config: &str, flags: &RunFlags) -> Result<Served, String> {
        let resolved = Config::parse(config)
            .and_then(|c| c.resolve(&trust(), flags))
            .map_err(|e| e.to_string())?;
        let cards = resolved.cards.into_iter();
        Ok((
            cards.map(|c| (c.entry.label, c.policy)).collect(),
            resolved.missing,
        ))
    }

    #[test]
    fn card_set_comes_from_the_first_source_given() {
        let none = RunFlags::default();
        let card = |names: &[&str]| RunFlags {
            cards: names.iter().map(|n| n.to_string()).collect(),
            no_pin_cache: false,
        };
        for (config, flags, expected) in [
            ("", &none, &["work", "backup"][..]),
            ("[card.backup]", &none, &["backup"]),
            ("cards = [\"work\"]\n[card.backup]", &none, &["work"]),
            ("cards = [\"work\"]", &card(&["fedc"]), &["backup"]),
            // A GUID prefix names the same card as its label.
            ("cards = [\"work\", \"0123\"]", &none, &["work"]),
        ] {
            let (cards, _) = served(config, flags).unwrap();
            let labels: Vec<_> = cards.iter().map(|(label, _)| label.as_str()).collect();
            assert_eq!(labels, expected, "{config}");
        }
        // Unenrolled and revoked names are reported, sections included.
        let (cards, missing) = served("cards = [\"nope\", \"work\"]\n[card.old]", &none).unwrap();
        assert_eq!(
            (cards.len(), missing),
            (1, vec!["old".into(), "nope".into()])
        );
        let error = served("[card.work]\n[card.0123]", &none).unwrap_err();
        assert!(error.contains("two [card] sections"), "{error}");
    }

    #[test]
    fn policy_precedence_and_narrow_default() {
        let config = "[defaults]\nconfirm = \"always\"\npin_cache = \"disabled\"\n\
                      [card.work]\nslots = \"9a,9e\"\nallow_9d = true\npin_cache = \"enabled\"\n\
                      [card.backup]\n";
        let (cards, _) = served(config, &RunFlags::default()).unwrap();
        let (work, backup) = (cards[1].1, cards[0].1);
        assert_eq!(cards[1].0, "work");
        assert!(
            work.slots.allows(Slot::CARD_AUTHENTICATION) && !work.slots.allows(Slot::SIGNATURE)
        );
        assert!(work.allow_9d && work.pin_cache == PinCacheMode::Enabled);
        assert_eq!(work.confirm, ConfirmationMode::Always);
        assert!(backup.slots.allows(Slot::AUTHENTICATION));
        assert!(!backup.slots.allows(Slot::CARD_AUTHENTICATION) && !backup.allow_9d);
        assert_eq!(backup.pin_cache, PinCacheMode::Disabled);
        let flags = RunFlags {
            no_pin_cache: true,
            ..RunFlags::default()
        };
        let (cards, _) = served(config, &flags).unwrap();
        assert!(
            cards
                .iter()
                .all(|(_, p)| p.pin_cache == PinCacheMode::Disabled)
        );
    }

    #[test]
    fn invalid_configs_are_refused() {
        for (text, reason) in [
            ("bogus = 1", "unknown field"),
            ("[defaults]\nslots = \"9z\"", "invalid slot"),
            ("[defaults]\nconfirm = \"sometimes\"", "unknown variant"),
            ("cards = []", "cards = []"),
            ("cards = \"work\"", "invalid type"),
        ] {
            let error = Config::parse(text).unwrap_err().to_string();
            assert!(error.contains(reason), "{text}: {error}");
        }
        let pivry = Config::parse("control = \"pivry\"");
        assert_eq!(pivry.is_ok(), cfg!(target_os = "linux"));
        assert_eq!(
            Config::parse("control = \"any\"").unwrap().control(),
            Control::Any
        );
        assert_eq!(Config::default().control(), Control::platform_default());
        let missing = Path::new("/nonexistent/agent.toml");
        assert!(Config::load(missing, false).is_ok() && Config::load(missing, true).is_err());
    }
}
