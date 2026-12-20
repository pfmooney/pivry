// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Read-only card inspection commands.

use super::{PinArg, pin_arg, selector};
use crate::{cli::ToolCommand, error::Failure, prompt::TtyPrompts, render};
use pivry::{Arena, Slot, TerminalText, card::Selector};
use std::io::{self, Write};

type SlotRead = fn(&Arena, &Selector, Slot) -> Result<String, pivry::Error>;

/// `pubkey` or `cert`.
pub(super) fn slot(arena: &Arena, command: &ToolCommand, read: SlotRead) -> Result<(), Failure> {
    let slot = super::slot(command)?;
    let output = read(arena, &selector(&command.options)?, slot)?;
    io::stdout()
        .write_all(output.as_bytes())
        .map_err(|error| format!("write slot output: {error}").into())
}

pub(super) fn version(_: &Arena, _: &ToolCommand) -> Result<(), Failure> {
    println!("{}", env!("CARGO_PKG_VERSION"));
    Ok(())
}

pub(super) fn list(arena: &Arena, command: &ToolCommand) -> Result<(), Failure> {
    let options = &command.options;
    if options.json && options.parseable {
        return Err(Failure::usage("-j and -p cannot be combined"));
    }
    let report = pivry::tool::list(arena, &selector(options)?, options.all_retired)?;
    for skipped in &report.skipped {
        eprintln!(
            "{}: warning: {}: {}",
            options.program(),
            TerminalText(&skipped.reader),
            TerminalText(&skipped.error.to_string())
        );
    }
    for card in &report.cards {
        for error in &card.errors {
            eprintln!(
                "{}: warning: {}: {}",
                options.program(),
                TerminalText(&card.reader),
                TerminalText(&error.to_string())
            );
        }
        if options.json {
            println!("{}", render::list_json(card));
        } else if options.parseable {
            println!("{}", render::list_parseable(card));
        } else {
            print!("{}", render::list_text(card));
        }
    }
    Ok(())
}

pub(super) fn pinfo(arena: &Arena, command: &ToolCommand) -> Result<(), Failure> {
    let options = &command.options;
    if options.pins.len() > 1 {
        return Err(Failure::usage("pinfo accepts at most one -P value"));
    }
    let pin = pin_arg(arena, command, 0, PinArg::Current)?;
    let card = selector(options)?;
    let information = pivry::tool::pinfo(arena, &card, pin, &TtyPrompts::terminal())?;
    print!("{}", render::pinfo(&information));
    Ok(())
}
