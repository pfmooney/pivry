// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The error type pivry exposes to callers. This module gives PIV status
//! words and PC/SC error kinds their general meaning. Code that reads a
//! status in context tests it where it decides: an absent object in
//! `card.rs` and `tool/read.rs`, a rejected key rotation in `tool/setup.rs`.

use crate::prompt::PromptError;
use pcsc::ErrorKind as PcscKind;
use piv::{Slot, Status};
use std::{convert::Infallible, fmt, io};

#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    NoCard,
    Ambiguous {
        matches: usize,
    },
    /// Cards in these readers could not be read, so a unique match cannot
    /// be proven. Display omits the names; user-facing callers add them.
    Unreadable(Vec<String>),
    /// Removed, reset, or replaced by a card with another GUID.
    CardChanged,
    /// A fresh session could not authenticate the card, so a cached PIN was
    /// withheld until the user enters it again.
    CachedPinWithheld,
    /// PIN or PUK rejected.
    WrongPin {
        retries: u8,
    },
    /// PIN or PUK blocked.
    Blocked,
    /// One PIN attempt remains; the operation will not risk it.
    LastAttempt,
    /// Security status not satisfied.
    AuthRequired,
    WrongManagementKey,
    /// Requested data object or key is absent.
    NotFound,
    EmptySlot(Slot),
    SlotOccupied(Slot),
    NotYubiKey,
    OnCardComparison,
    Unsupported(&'static str),
    /// The caller's input, or a request built from it, is not acceptable.
    InvalidInput(&'static str),
    /// The card holds what the operation cannot use or accept: its keys,
    /// certificates or policies are not set up for it.
    CardState(&'static str),
    Io(io::Error),
    Card(CardFault),
    Prompt(PromptError),
    /// A `known_cards` problem: malformed, insecure, or an entry conflict.
    KnownCards(String),
    /// An invalid `agent.toml`.
    Config(String),
    Step(Step, Box<Error>),
}

/// Agent policy class of an [`Error`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    CardLost,
    BadCredential,
    Other,
}

/// Operation context for [`Error::Step`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Step {
    ReadChuid,
    ReadSlot(Slot),
    PrintedInformation,
    VerifyPin,
    ChangePin,
    ChangePuk,
    ResetPin,
    AuthenticateAdmin,
    RotateAdminKey,
    SaveAdminKey,
    Initialize,
    Generate(Slot),
    Certify(Slot),
    Attest(Slot),
}

/// Card or reader failure without policy meaning.
#[derive(Debug)]
pub struct CardFault(Fault);

#[derive(Debug)]
enum Fault {
    Status(Status),
    Pcsc(pcsc::Error),
    MalformedResponse,
    BufferTooSmall,
    InvalidData(&'static str),
    ObjectFormat(piv::ObjectFormatError),
}

impl Error {
    /// The error inside any [`Error::Step`] wrappers; match on this.
    pub fn root(&self) -> &Self {
        let mut error = self;
        while let Self::Step(_, inner) = error {
            error = inner;
        }
        error
    }

    pub fn kind(&self) -> ErrorKind {
        match self.root() {
            Self::NoCard | Self::CardChanged => ErrorKind::CardLost,
            Self::Card(CardFault(Fault::Pcsc(e))) if e.kind() == PcscKind::Service => {
                ErrorKind::CardLost
            }
            Self::WrongPin { .. } | Self::Blocked | Self::WrongManagementKey => {
                ErrorKind::BadCredential
            }
            _ => ErrorKind::Other,
        }
    }

    /// Whether a cached PIN must be discarded. A rejected PUK does not.
    pub fn invalidates_pin(&self) -> bool {
        match self {
            Self::Step(Step::ChangePuk, inner) => inner.kind() == ErrorKind::CardLost,
            Self::Step(_, inner) => inner.invalidates_pin(),
            Self::WrongPin { .. } | Self::Blocked | Self::CachedPinWithheld => true,
            e => e.kind() == ErrorKind::CardLost,
        }
    }

    pub fn context(self, step: Step) -> Self {
        Self::Step(step, Box::new(self))
    }

    /// Interpret a management-key authentication failure.
    pub(crate) fn admin_auth<E: Into<Self>>(error: piv::Error<E>) -> Self {
        match error {
            piv::Error::Status(Status::SECURITY_STATUS_NOT_SATISFIED) => Self::WrongManagementKey,
            e => e.into(),
        }
    }

    /// The card rejected a command's parameters or lacks the function, as
    /// firmware without a requested key policy does.
    pub(crate) fn is_unsupported_parameter<E>(error: &piv::Error<E>) -> bool {
        matches!(
            error,
            piv::Error::Status(
                Status::INCORRECT_DATA | Status::FUNCTION_NOT_SUPPORTED | Status::INS_NOT_SUPPORTED
            )
        )
    }

    pub(crate) fn invalid_data() -> Self {
        Self::Card(CardFault(Fault::InvalidData("PIV data")))
    }

    fn from_status(status: Status) -> Self {
        if let Some(retries) = status.retries() {
            return Self::WrongPin { retries };
        }
        match status {
            Status::AUTH_BLOCKED => Self::Blocked,
            Status::SECURITY_STATUS_NOT_SATISFIED => Self::AuthRequired,
            s if s.is_absent() => Self::NotFound,
            Status::FUNCTION_NOT_SUPPORTED
            | Status::INS_NOT_SUPPORTED
            | Status::CLA_NOT_SUPPORTED => Self::Unsupported("card function"),
            _ => Self::Card(CardFault(Fault::Status(status))),
        }
    }
}

impl<E: Into<Error>> From<piv::Error<E>> for Error {
    fn from(error: piv::Error<E>) -> Self {
        match error {
            piv::Error::Transport(e) => e.into(),
            piv::Error::Status(status) => Self::from_status(status),
            piv::Error::SecureMemory(e) => Self::Io(e),
            piv::Error::Compression(e) => Self::Io(e),
            piv::Error::ObjectFormat(piv::ObjectFormatError::Memory(e)) => Self::Io(e),
            piv::Error::ObjectFormat(e) => Self::Card(CardFault(Fault::ObjectFormat(e))),
            piv::Error::Unsupported(what) => Self::Unsupported(what),
            piv::Error::UnsupportedCompression => Self::Unsupported("certificate compression type"),
            piv::Error::MalformedResponse => Self::Card(CardFault(Fault::MalformedResponse)),
            piv::Error::BufferTooSmall => Self::Card(CardFault(Fault::BufferTooSmall)),
            piv::Error::InvalidData(context) => Self::Card(CardFault(Fault::InvalidData(context))),
        }
    }
}

impl From<piv::SecretError> for Error {
    fn from(error: piv::SecretError) -> Self {
        match error {
            piv::SecretError::InvalidPin => {
                Self::InvalidInput("PIN must contain 1 to 8 bytes without FF")
            }
            piv::SecretError::InvalidManagementKey => {
                Self::InvalidInput("management key length does not match its algorithm")
            }
            piv::SecretError::Memory(e) => Self::Io(e),
        }
    }
}

impl From<pcsc::Error> for Error {
    fn from(error: pcsc::Error) -> Self {
        match error.kind() {
            PcscKind::Removed | PcscKind::Reset => Self::CardChanged,
            PcscKind::Service | PcscKind::Malformed | PcscKind::Other => {
                Self::Card(CardFault(Fault::Pcsc(error)))
            }
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<PromptError> for Error {
    fn from(error: PromptError) -> Self {
        Self::Prompt(error)
    }
}

impl From<Infallible> for Error {
    fn from(never: Infallible) -> Self {
        match never {}
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoCard => f.write_str("no matching PIV card found"),
            Self::Ambiguous { matches } => {
                write!(f, "{matches} PIV cards match; select one by GUID")
            }
            // Reader names stay out of Display so logged errors omit them.
            Self::Unreadable(readers) => write!(
                f,
                "cannot read card in {} reader(s); uniqueness unknown",
                readers.len()
            ),
            Self::CardChanged => f.write_str("PIV card removed or changed"),
            Self::CachedPinWithheld => f.write_str("cached PIN withheld after reconnect"),
            Self::WrongPin { retries } => {
                write!(f, "incorrect PIN/PUK ({retries} attempts remaining)")
            }
            Self::Blocked => f.write_str("PIN/PUK blocked"),
            Self::LastAttempt => f.write_str("one PIN attempt remaining; not risking it"),
            Self::AuthRequired => f.write_str("card requires authentication"),
            Self::WrongManagementKey => f.write_str("management key rejected"),
            Self::NotFound => f.write_str("not found on card"),
            Self::EmptySlot(slot) => write!(f, "slot {slot} is empty"),
            Self::SlotOccupied(slot) => write!(f, "slot {slot} already contains a certificate"),
            Self::NotYubiKey => f.write_str("card is not a YubiKey"),
            Self::OnCardComparison => f.write_str("card requires on-card comparison, not a PIN"),
            Self::Unsupported(what) => write!(f, "unsupported: {what}"),
            Self::InvalidInput(what) | Self::CardState(what) => f.write_str(what),
            Self::Io(e) => fmt::Display::fmt(e, f),
            Self::Card(e) => fmt::Display::fmt(e, f),
            Self::Prompt(e) => fmt::Display::fmt(e, f),
            Self::KnownCards(what) => write!(f, "known_cards: {what}"),
            Self::Config(what) => write!(f, "agent.toml: {what}"),
            Self::Step(step, inner) => write!(f, "{step}: {inner}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Card(e) => Some(e),
            Self::Prompt(e) => Some(e),
            Self::Step(_, inner) => Some(inner),
            _ => None,
        }
    }
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReadChuid => f.write_str("read CHUID"),
            Self::ReadSlot(slot) => write!(f, "read slot {slot}"),
            Self::PrintedInformation => f.write_str("Printed Information"),
            Self::VerifyPin => f.write_str("verify PIN"),
            Self::ChangePin => f.write_str("change PIN"),
            Self::ChangePuk => f.write_str("change PUK"),
            Self::ResetPin => f.write_str("reset PIN"),
            Self::AuthenticateAdmin => f.write_str("management key authentication"),
            Self::RotateAdminKey => f.write_str("management key rotation"),
            Self::SaveAdminKey => f.write_str("save management key in Printed Information"),
            Self::Initialize => f.write_str("initialize card objects"),
            Self::Generate(slot) => write!(f, "generate slot {slot}"),
            Self::Certify(slot) => write!(f, "sign certificate for slot {slot}"),
            Self::Attest(slot) => write!(f, "attest slot {slot}"),
        }
    }
}

impl fmt::Display for CardFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Fault::Status(status) => write!(f, "card status {:04X}", u16::from(*status)),
            Fault::Pcsc(e) => fmt::Display::fmt(e, f),
            Fault::MalformedResponse => f.write_str("malformed or oversized APDU response"),
            Fault::BufferTooSmall => f.write_str("APDU response exceeds destination buffer"),
            Fault::InvalidData(context) => write!(f, "invalid PIV data: {context}"),
            Fault::ObjectFormat(e) => fmt::Display::fmt(e, f),
        }
    }
}

impl std::error::Error for CardFault {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.0 {
            Fault::Pcsc(e) => Some(e),
            Fault::ObjectFormat(e) => Some(e),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sw(raw: u16) -> Status {
        Status::try_from(raw).unwrap()
    }

    #[test]
    fn unreadable_display_omits_reader_names() {
        let error = Error::Unreadable(vec!["Yubico YubiKey".into(), "other".into()]);
        assert_eq!(
            error.to_string(),
            "cannot read card in 2 reader(s); uniqueness unknown"
        );
    }

    fn status(status: Status) -> Error {
        piv::Error::<Infallible>::Status(status).into()
    }

    #[test]
    fn status_mapping() {
        // Step context must preserve retry detail in both display and root cause.
        {
            let error = status(sw(0x63c2)).context(Step::Generate(Slot::AUTHENTICATION));
            assert_eq!(
                error.to_string(),
                "generate slot 9A: incorrect PIN/PUK (2 attempts remaining)"
            );
            let nested = error.context(Step::VerifyPin);
            assert!(matches!(nested.root(), Error::WrongPin { retries: 2 }));
        }
        assert!(matches!(status(sw(0x63c2)), Error::WrongPin { retries: 2 }));
        assert!(matches!(status(sw(0x63c0)), Error::WrongPin { retries: 0 }));
        assert!(matches!(status(Status::AUTH_BLOCKED), Error::Blocked));
        assert!(matches!(
            status(Status::SECURITY_STATUS_NOT_SATISFIED),
            Error::AuthRequired
        ));
        assert!(matches!(status(Status::NOT_FOUND), Error::NotFound));
        assert!(matches!(
            status(Status::REFERENCED_DATA_NOT_FOUND),
            Error::NotFound
        ));
        assert!(matches!(status(Status::INCORRECT_DATA), Error::Card(_)));
        assert!(matches!(
            status(Status::FUNCTION_NOT_SUPPORTED),
            Error::Unsupported(_)
        ));
        assert!(matches!(
            status(Status::INS_NOT_SUPPORTED),
            Error::Unsupported(_)
        ));
        assert!(matches!(
            status(Status::CLA_NOT_SUPPORTED),
            Error::Unsupported(_)
        ));
        let other = status(Status::NO_DIAGNOSIS);
        assert!(matches!(other, Error::Card(_)));
        assert_eq!(other.to_string(), "card status 6F00");
        assert!(matches!(
            Error::admin_auth(piv::Error::<Infallible>::Status(
                Status::SECURITY_STATUS_NOT_SATISFIED
            )),
            Error::WrongManagementKey
        ));
        assert!(matches!(
            Error::admin_auth(piv::Error::<Infallible>::Status(sw(0x63c1))),
            Error::WrongPin { retries: 1 }
        ));
    }

    #[test]
    fn object_format_cause_survives_conversion() {
        let error: Error =
            piv::Error::<Infallible>::from(piv::ObjectFormatError::UnsupportedVersion).into();
        assert_eq!(error.to_string(), "unsupported PIV object version");
        assert_eq!(
            std::error::Error::source(&error).unwrap().to_string(),
            "unsupported PIV object version"
        );
        assert_eq!(
            std::error::Error::source(&error)
                .unwrap()
                .source()
                .unwrap()
                .to_string(),
            "unsupported PIV object version"
        );
    }

    #[test]
    fn kind_and_pin_policy() {
        let cases = [
            (Error::NoCard, ErrorKind::CardLost, true),
            (Error::CardChanged, ErrorKind::CardLost, true),
            (Error::CachedPinWithheld, ErrorKind::Other, true),
            (Error::Ambiguous { matches: 2 }, ErrorKind::Other, false),
            (status(sw(0x63c1)), ErrorKind::BadCredential, true),
            (status(Status::AUTH_BLOCKED), ErrorKind::BadCredential, true),
            (Error::WrongManagementKey, ErrorKind::BadCredential, false),
            (
                status(Status::SECURITY_STATUS_NOT_SATISFIED),
                ErrorKind::Other,
                false,
            ),
            (status(Status::NOT_FOUND), ErrorKind::Other, false),
            (
                status(sw(0x63c0)).context(Step::Generate(Slot::AUTHENTICATION)),
                ErrorKind::BadCredential,
                true,
            ),
            (
                status(sw(0x63c1)).context(Step::ChangePuk),
                ErrorKind::BadCredential,
                false,
            ),
            (
                status(Status::AUTH_BLOCKED).context(Step::ChangePuk),
                ErrorKind::BadCredential,
                false,
            ),
            (
                status(sw(0x63c1)).context(Step::ChangePin),
                ErrorKind::BadCredential,
                true,
            ),
            (
                Error::CardChanged.context(Step::ChangePuk),
                ErrorKind::CardLost,
                true,
            ),
            (
                Error::CardChanged.context(Step::VerifyPin),
                ErrorKind::CardLost,
                true,
            ),
        ];
        for (error, kind, invalidates) in cases {
            assert_eq!(error.kind(), kind, "{error}");
            assert_eq!(error.invalidates_pin(), invalidates, "{error}");
        }
    }
}
