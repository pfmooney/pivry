// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Direct signing, ECDH, and proof-of-possession commands.

use super::{PinArg, pin_arg, selector, slot};
use crate::{
    cli::{ToolCommand, ToolOperation},
    error::Failure,
    prompt::TtyPrompts,
};
use pivry::{Arena, SecureStdout, ssh::KeyKind};
use std::io::{self, Read, Write};

pub fn run(arena: &Arena, command: &ToolCommand) -> Result<(), Failure> {
    let slot = slot(command)?;
    if command.options.pins.len() > 1 {
        return Err(Failure::usage(
            "sign, ecdh, and auth accept at most one -P value",
        ));
    }
    let pin = pin_arg(arena, command, 0, PinArg::Current)?;
    let selector = selector(&command.options)?;
    let algorithm = command
        .options
        .algorithm
        .as_deref()
        .map(str::parse::<KeyKind>)
        .transpose()
        .map_err(|_| Failure::usage("unsupported signing algorithm for -a"))?;
    let options = pivry::tool::CryptoOptions {
        slot,
        algorithm,
        pin: pin.as_ref(),
        force: command.options.force,
    };
    let prompts = TtyPrompts::terminal();
    match command.operation {
        ToolOperation::Sign => {
            let input = read_input(&mut io::stdin(), 16_384)?;
            let signature = pivry::tool::sign(arena, &selector, options, &input, &prompts)?;
            io::stdout().write_all(&signature).map_err(crypto_write_err)
        }
        ToolOperation::Ecdh => {
            let input = read_input(&mut io::stdin(), 8192)?;
            let input = std::str::from_utf8(&input)
                .map_err(|_| Failure::from("ECDH input must be SSH public key text"))?;
            let secret = pivry::tool::ecdh(arena, &selector, options, input, &prompts)?;
            SecureStdout::new()
                .and_then(|mut out| out.write_all(secret.expose()))
                .map_err(crypto_write_err)
        }
        ToolOperation::Auth => {
            let input = read_input(&mut io::stdin(), 16_384)?;
            let input = std::str::from_utf8(&input)
                .map_err(|_| Failure::from("auth input must be SSH public key text"))?;
            pivry::tool::auth(arena, &selector, options, input, &prompts)?;
            Ok(())
        }
        _ => Err("not a signing tool command".into()),
    }
}

fn crypto_write_err(err: io::Error) -> Failure {
    format!("write cryptographic output: {err}").into()
}

fn read_input(reader: &mut impl Read, limit: usize) -> Result<Vec<u8>, Failure> {
    let mut input = Vec::new();
    reader
        .take((limit + 1) as u64)
        .read_to_end(&mut input)
        .map_err(|error| format!("read stdin: {error}"))?;
    if input.len() > limit {
        return Err(Failure::usage(format!(
            "input too long (max {limit} bytes)"
        )));
    }
    Ok(input)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stdin_limit_preserves_binary_data() {
        let data = [0, 0xff, 1, 2];
        assert_eq!(read_input(&mut data.as_slice(), 4).unwrap(), data);
        let error = read_input(&mut data.as_slice(), 3).unwrap_err();
        assert_eq!(error.class, crate::error::Class::Usage);
    }
}
