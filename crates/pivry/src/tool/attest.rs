// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Output a slot attestation certificate followed by the YubiKey device chain.

use super::{selector, slot};
use crate::{cli::ToolCommand, error::Failure};
use pivry::Arena;
use std::io::{self, Write};

pub fn run(arena: &Arena, command: &ToolCommand) -> Result<(), Failure> {
    let card = selector(&command.options)?;
    let pem = pivry::tool::attest(arena, &card, slot(command)?)?.to_pem()?;
    io::stdout()
        .write_all(pem.as_bytes())
        .map_err(|error| format!("write attestation chain: {error}").into())
}
