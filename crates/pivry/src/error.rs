// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Failed commands: user-facing text, and the class that picks the exit
//! status.
//!
//! `pivy-tool` exits as pivy's does (`enum pivtool_exit_status`): 2 for
//! usage, 3 when no card or more than one matches, 4 when the PIN an
//! operation verifies is rejected, withheld or not given, 5 when that PIN
//! is blocked, and 1 otherwise. So a wrong PUK or management key, or a
//! rejected PIN or PUK being changed, is 1 there.
//!
//! `pivry tool` uses the same codes with two changes: 4 covers every
//! rejected credential, and 6 means the card is not set up for the
//! operation. Every command exits 2 on a command line it cannot parse; past
//! that, the other commands exit 1 on any failure. Unimplemented operations
//! exit 69 (`EX_UNAVAILABLE`).

use pivry::{Error, Step, TerminalText};

/// A failed command, ready for stderr.
#[derive(Debug)]
pub struct Failure {
    pub class: Class,
    pub message: String,
}

/// What kind of failure; see the module doc for the exit status of each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// The command line or its input is wrong.
    Usage,
    /// No card matched, or more than one did.
    NoCard,
    /// The PIN an operation verifies was rejected, withheld, or not given.
    Pin,
    /// The PIN an operation verifies is blocked.
    Locked,
    /// A PUK or management key, or a PIN or PUK being changed, was rejected.
    Credential,
    /// The card is not set up for the operation.
    CardState,
    Other,
}

/// Process exit status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ExitStatus {
    Success = 0,
    Failure = 1,
    Usage = 2,
    NoCard = 3,
    Pin = 4,
    Locked = 5,
    CardState = 6,
    Unimplemented = 69,
}

impl Failure {
    pub fn usage(message: impl Into<String>) -> Self {
        let (class, message) = (Class::Usage, message.into());
        Self { class, message }
    }

    /// The exit status under `pivy-tool` (`pivy`) or `pivry tool`.
    pub fn tool_status(&self, pivy: bool) -> ExitStatus {
        match (self.class, pivy) {
            (Class::Usage, _) => ExitStatus::Usage,
            (Class::NoCard, _) => ExitStatus::NoCard,
            (Class::Pin, _) | (Class::Credential, false) => ExitStatus::Pin,
            (Class::Locked, _) => ExitStatus::Locked,
            (Class::CardState, false) => ExitStatus::CardState,
            _ => ExitStatus::Failure,
        }
    }
}

impl Class {
    fn of(error: &Error) -> Self {
        let mut changing = false;
        let mut root = error;
        while let Error::Step(step, inner) = root {
            changing |= matches!(step, Step::ChangePin | Step::ChangePuk | Step::ResetPin);
            root = inner;
        }
        match root {
            Error::InvalidInput(_) => Self::Usage,
            Error::NoCard | Error::Ambiguous { .. } => Self::NoCard,
            Error::WrongPin { .. } | Error::Blocked | Error::Prompt(_) if changing => {
                Self::Credential
            }
            Error::WrongPin { retries: 0 } | Error::Blocked => Self::Locked,
            Error::WrongPin { .. } | Error::LastAttempt | Error::Prompt(_) => Self::Pin,
            Error::WrongManagementKey => Self::Credential,
            Error::CardState(_)
            | Error::EmptySlot(_)
            | Error::SlotOccupied(_)
            | Error::NotYubiKey
            | Error::OnCardComparison => Self::CardState,
            _ => Self::Other,
        }
    }
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        let message = match error.root() {
            Error::Ambiguous { .. } => format!("{error}; use -g to select one"),
            Error::Unreadable(readers) => format!("{error} ({})", readers.join(", ")),
            _ => error.to_string(),
        };
        Self {
            class: Class::of(&error),
            message: TerminalText(&message).to_string(),
        }
    }
}

impl From<String> for Failure {
    fn from(message: String) -> Self {
        let class = Class::Other;
        Self { class, message }
    }
}

impl From<&str> for Failure {
    fn from(message: &str) -> Self {
        message.to_owned().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_errors_keep_retry_details() {
        for (step, retries) in [(Step::ChangePin, 2), (Step::ChangePuk, 0)] {
            let failure = Failure::from(Error::WrongPin { retries }.context(step));
            assert!(
                failure
                    .message
                    .contains(&format!("{retries} attempts remaining")),
                "{}",
                failure.message
            );
        }
        let blocked = Failure::from(Error::Blocked.context(Step::ChangePin));
        assert_eq!(blocked.message, "change PIN: PIN/PUK blocked");
        assert!(!blocked.message.contains("attempts"));
    }

    /// `change_credential` and `attest` wrap selection errors in their step.
    #[test]
    fn ambiguous_card_hint_survives_steps() {
        let ambiguous = || Error::Ambiguous { matches: 2 };
        for error in [
            ambiguous(),
            ambiguous().context(Step::ChangePin),
            ambiguous().context(Step::ChangePuk),
            ambiguous().context(Step::Attest(pivry::Slot::AUTHENTICATION)),
        ] {
            let message = Failure::from(error).message;
            assert!(message.ends_with("; use -g to select one"), "{message}");
        }
    }

    #[test]
    fn exit_status_follows_pivy_tool_only_under_its_name() {
        use ExitStatus::*;
        let wrong = |retries| Error::WrongPin { retries };
        let cases = [
            (Error::InvalidInput("x"), Usage, Usage),
            (
                Error::Ambiguous { matches: 2 }.context(Step::ChangePin),
                NoCard,
                NoCard,
            ),
            (wrong(2).context(Step::VerifyPin), Pin, Pin),
            (Error::LastAttempt, Pin, Pin),
            (wrong(0), Locked, Locked),
            (Error::Blocked.context(Step::VerifyPin), Locked, Locked),
            (wrong(2).context(Step::ChangePuk), Failure, Pin),
            (Error::Blocked.context(Step::ResetPin), Failure, Pin),
            (Error::WrongManagementKey, Failure, Pin),
            (Error::CardState("x"), Failure, CardState),
            (Error::NotYubiKey, Failure, CardState),
            (Error::CardChanged, Failure, Failure),
        ];
        for (error, pivy, pivry) in cases {
            let failure = super::Failure::from(error);
            let statuses = (failure.tool_status(true), failure.tool_status(false));
            assert_eq!(statuses, (pivy, pivry), "{}", failure.message);
        }
        assert_eq!(super::Failure::from("x").tool_status(false), Failure);
    }

    #[test]
    fn reader_names_in_failures_are_escaped() {
        let failure = Failure::from(Error::Unreadable(vec!["reader\u{1b}[2J".into()]));
        assert_eq!(
            failure.message,
            "cannot read card in 1 reader(s); uniqueness unknown (reader\\u{1b}[2J)"
        );
        assert!(!failure.message.contains('\u{1b}'));
    }
}
