// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use piv::Slot;
use std::{error::Error, fmt};

/// A slot specification contains an unknown or unsupported slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotFilterError(String);

impl fmt::Display for SlotFilterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid slot: {}", self.0)
    }
}

impl Error for SlotFilterError {}

/// The PIV slots exposed by an agent. Specifications are applied in order;
/// `!all,9a` starts with no slots and enables PIV authentication only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotFilter(u64);

impl Default for SlotFilter {
    fn default() -> Self {
        Self(Self::ALL)
    }
}

impl SlotFilter {
    const ALL: u64 = 0x743f_fffc;

    pub const fn none() -> Self {
        Self(0)
    }

    /// Slot 9A only: the agent's narrow default.
    pub fn authentication() -> Self {
        Self(1 << (Slot::AUTHENTICATION.id() & 0x7f))
    }

    pub fn apply(&mut self, spec: &str) -> Result<(), SlotFilterError> {
        let mut updated = self.0;
        for item in spec.split(',') {
            let item = item.trim();
            let (disable, name) = match item.strip_prefix('!') {
                Some(name) => (true, name.trim()),
                None => (false, item),
            };
            let bits = if name.eq_ignore_ascii_case("all") {
                Self::ALL
            } else {
                let slot = name
                    .parse::<Slot>()
                    .ok()
                    .filter(|slot| *slot != Slot::ATTESTATION)
                    .ok_or_else(|| SlotFilterError(item.to_owned()))?;
                1u64 << (slot.id() & 0x7f)
            };
            if disable {
                updated &= !bits;
            } else {
                updated |= bits;
            }
        }
        self.0 = updated;
        Ok(())
    }

    pub fn allows(self, slot: Slot) -> bool {
        let bit = slot.id() & 0x7f;
        bit < 64 && self.0 & (1u64 << bit) != 0
    }
}
