// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Executable tool commands.

pub mod admin;
pub mod attest;
pub mod crypto;
pub mod init;
pub mod lifecycle;
pub mod pin;
pub mod read;
pub mod setup;

use crate::{
    cli::{ToolCommand, ToolOperation, ToolOptions},
    error::Failure,
    trust,
};
use pivry::{Arena, PinCode, Puk, SecretBuffer, Slot, card::Selector};

/// Execute an implemented operation. `None` leaves legacy scaffolding to the
/// caller; only real operations install terminal-restoring signal handlers.
pub fn run(arena: &Arena, command: &ToolCommand) -> Option<Result<(), Failure>> {
    use ToolOperation as T;
    let execute: fn(&Arena, &ToolCommand) -> Result<(), Failure> = match command.operation {
        T::List => read::list,
        T::Pinfo => read::pinfo,
        T::Pubkey => |arena, command| read::slot(arena, command, pivry::tool::pubkey),
        T::Cert => |arena, command| read::slot(arena, command, pivry::tool::cert),
        T::Version => read::version,
        T::Attest => attest::run,
        T::Init => init::run,
        T::Setup => setup::run,
        T::Generate | T::Import | T::WriteCert | T::ReqCert | T::DeleteCert | T::UpdateKeyhist => {
            lifecycle::run
        }
        T::ChangePin | T::ChangePuk | T::ResetPin => pin::run,
        T::SetAdmin => admin::set_admin,
        T::FactoryReset => admin::factory_reset,
        T::Sign | T::Ecdh | T::Auth => crypto::run,
        T::Box | T::Unbox | T::BoxInfo | T::Bench | T::Sgdebug => return None,
    };
    Some((|| {
        if let Some(message) = command.pivy_unsupported {
            return Err(Failure::usage(message));
        }
        execute(arena, command)
    })())
}

/// Tool commands accept a blank card (no CHUID) when no GUID is given, as
/// pivy does. The agent's selector stays strict. `-g` takes an enrolled
/// label as well as a GUID prefix.
fn selector(options: &ToolOptions) -> Result<Selector, Failure> {
    let guid = (options.guid.as_deref()).map(|card| trust::tool_guid(card, options.pivy));
    Ok(Selector::new(guid.transpose()?).allow_blank())
}

/// The slot operand of an operation that takes one.
fn slot(command: &ToolCommand) -> Result<Slot, Failure> {
    (command.slot).ok_or_else(|| Failure::usage("expected one slot"))
}

/// Whether a `-P` value is the current secret or a new one to set.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PinArg {
    Current,
    New,
}

/// The `-P` value at `index`. It already lives in argv and parser strings.
/// A new value must pass [`pivry::valid_pin`]. A current one need only be
/// what the card takes (1 to 8 bytes), as pivy's `assert_pin` allows.
fn secret_arg<S, E>(
    arena: &Arena,
    command: &ToolCommand,
    index: usize,
    kind: PinArg,
    wrap: fn(SecretBuffer) -> Result<S, E>,
) -> Result<Option<S>, Failure>
where
    E: Into<pivry::Error>,
{
    let Some(value) = command.options.pins.get(index) else {
        return Ok(None);
    };
    if kind == PinArg::New && !pivry::valid_pin(value.as_bytes()) {
        return Err(pivry::Error::InvalidInput(
            "PIN and PUK must be 4 to 8 ASCII letters and digits",
        )
        .into());
    }
    let buffer = SecretBuffer::copy_from(arena, value.as_bytes()).map_err(pivry::Error::from)?;
    Ok(Some(wrap(buffer).map_err(Into::into)?))
}

fn pin_arg(a: &Arena, c: &ToolCommand, i: usize, k: PinArg) -> Result<Option<PinCode>, Failure> {
    secret_arg(a, c, i, k, PinCode::from_buffer)
}

fn puk_arg(a: &Arena, c: &ToolCommand, i: usize, k: PinArg) -> Result<Option<Puk>, Failure> {
    secret_arg(a, c, i, k, Puk::from_buffer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selector_allows_blank_cards() {
        let selector = selector(&ToolOptions::default()).unwrap();
        // The agent refuses exactly the selectors that admit blank cards.
        assert!(pivry::card::PcscSource::new(&Arena::new().unwrap(), selector).is_err());
    }
}
