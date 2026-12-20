// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! SSH agent state and card policy over a [`card::CardSource`], plus the
//! card tools behind `pivry tool`.

pub mod agent;
pub use agent_proto;
pub mod card;
mod error;
pub mod known_cards;
pub mod prompt;
pub mod ssh;
mod text;
pub mod tool;
mod x509;

pub use agent::{
    Agent, AgentConfig, AgentFrame, CardPolicy, ConfirmationMode, Connection, PinCacheMode,
    SlotFilter, SlotFilterError,
};
pub use buffers::{
    Arena, ProtectedSlice, ProtectedView, ProtectedWriteError, ProtectedWriter, Protection,
    ProtectionStatus, SecretBuffer, SecureStdout,
};
pub use error::{CardFault, Error, ErrorKind, Step};
pub use piv::yubikey::ManagementTouchPolicy;
pub use piv::yubikey::{PinPolicy, TouchPolicy};
pub use piv::{
    AuthenticationMethod, CardCapability, Fascn, Guid, KeyAlgorithm, ManagementAlgorithm,
    ManagementKey, PinCode, Puk, Slot, YubiKeyVersion,
};
pub use text::{Hex, TerminalText, decode_hex};

/// Valid length for a PIN or PUK under [`valid_pin`].
pub const PIN_LEN: std::ops::RangeInclusive<usize> = 4..=8;

/// The rule for a new PIN or PUK: [`PIN_LEN`] bytes, ASCII letters and
/// digits only. Prompts and agent unlock hold every entry to it too. A
/// current value given with `pivry tool -P` need only fit the card (1 to 8
/// bytes, see [`PinCode`]).
pub fn valid_pin(pin: &[u8]) -> bool {
    PIN_LEN.contains(&pin.len()) && pin.iter().all(u8::is_ascii_alphanumeric)
}

/// Lock `mutex`, recovering it if poisoned.
pub(crate) fn lock<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}
