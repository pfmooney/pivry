// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! YubiKey management key replacement and factory reset.

use super::{
    PinArg, init, pin_arg, selector,
    setup::{recover, write_key},
};
use crate::{cli::ToolCommand, error::Failure, prompt::TtyPrompts, secure_input::read_answer};
use pivry::{
    Arena, Hex, ManagementTouchPolicy, SecureStdout, TerminalText, TouchPolicy,
    card::CardSource,
    tool::{NewAdminKeySource, SetAdminParams},
};
use std::{
    io::{self, Write},
    time::Instant,
};

pub(super) fn set_admin(arena: &Arena, command: &ToolCommand) -> Result<(), Failure> {
    let params = set_admin_params(arena, command)?;
    match pivry::tool::set_admin(arena, params, &TtyPrompts::terminal()) {
        Ok(Some(key)) => {
            if let Err(error) = SecureStdout::new()
                .and_then(|mut out| write_key(arena, &mut out, "Admin key", &key))
            {
                write_key(arena, &mut io::stderr().lock(), "Recovery admin key", &key).map_err(
                    |fallback| {
                        format!("write new admin key: {error}; stderr recovery failed: {fallback}")
                    },
                )?;
                return Err(format!("write new admin key: {error}").into());
            }
            Ok(())
        }
        Ok(None) => Ok(()),
        Err(failure) => Err(recover(arena, failure)?.into()),
    }
}

fn set_admin_params(arena: &Arena, command: &ToolCommand) -> Result<SetAdminParams, Failure> {
    let options = &command.options;
    if options.pins.len() > 1 {
        return Err(Failure::usage("unsupported option for set-admin"));
    }
    let touch = match options.touch_policy {
        None | Some(TouchPolicy::Never) => ManagementTouchPolicy::Never,
        Some(TouchPolicy::Always) => ManagementTouchPolicy::Always,
        // Parsing takes only never, always and cached.
        Some(_) => return Err(Failure::usage("set-admin does not support cached touch")),
    };
    Ok(SetAdminParams {
        card: selector(options)?,
        auth: init::admin_auth(arena, command)?,
        new_key: NewAdminKeySource::parse(
            arena,
            (command.new_key.as_deref()).ok_or_else(|| Failure::usage("set-admin needs a key"))?,
        )?,
        new_algorithm: options.new_admin_algorithm,
        touch,
        save: !options.no_save_admin,
        pin: pin_arg(arena, command, 0, PinArg::Current)?,
    })
}

pub(super) fn factory_reset(arena: &Arena, command: &ToolCommand) -> Result<(), Failure> {
    let options = &command.options;
    let mut card = selector(options)?.unique(arena)?;
    let serial = card.with_session(|session| Ok(pivry::tool::yubikey(session)?.serial().ok()))?;
    eprintln!("Resetting PIV card on {}", TerminalText(card.reader()));
    if let Some(guid) = card.guid() {
        eprintln!("GUID: {}", Hex(&guid.0));
    }
    if let Some(serial) = serial {
        eprintln!("Serial #{serial}");
    }
    eprintln!(
        "WARNING: factory reset erases all PIV keys and certificates. The PIN and PUK must already be blocked."
    );
    let deadline = Instant::now() + crate::prompt::PROMPT_TIMEOUT;
    let answer = read_answer("Type 'YES' to continue: ", deadline)
        .map_err(|e| format!("reset confirmation: {e}"))?;
    if answer.strip_suffix('\r').unwrap_or(&answer) != "YES" {
        // pivy treats a declined reset as success; only its personality does.
        if options.pivy {
            return Ok(());
        }
        return Err("factory reset not confirmed".into());
    }
    pivry::tool::factory_reset_selected(&mut card)?;
    io::stderr()
        .lock()
        .flush()
        .map_err(|e| format!("flush reset output: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{Dispatch, PersonalityCommand};

    fn parse(args: &[&str]) -> ToolCommand {
        let args = args.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let Dispatch::Command(PersonalityCommand::Tool(command)) =
            crate::cli::parse(&args).unwrap()
        else {
            panic!("tool command");
        };
        command
    }

    #[test]
    fn set_admin_args_select_key_algorithm_touch_and_pin() {
        let arena = Arena::new().unwrap();
        let command = parse(&[
            "pivry",
            "tool",
            "set-admin",
            "random",
            "-R",
            "-N",
            "aes256",
            "-t",
            "always",
            "-P",
            "123456",
        ]);
        let params = set_admin_params(&arena, &command).unwrap();
        assert!(matches!(params.new_key, NewAdminKeySource::Random));
        assert_eq!(
            params.new_algorithm,
            Some(pivry::ManagementAlgorithm::Aes256)
        );
        assert_eq!(params.touch, ManagementTouchPolicy::Always);
        assert!(!params.save);
        assert_eq!(params.pin.unwrap().len(), 6);
        let bad = parse(&["pivry", "tool", "set-admin", "default", "-t", "cached"]);
        let error = set_admin_params(&arena, &bad).unwrap_err();
        assert_eq!(error.class, crate::error::Class::Usage);
        let bad = parse(&["pivry", "tool", "set-admin", "zzzz"]);
        assert!(set_admin_params(&arena, &bad).is_err());
    }

    #[test]
    fn factory_reset_rejects_hidden_options_before_reader_access() {
        let command = parse(&["pivy-tool", "factory-reset", "-P", "123456"]);
        let error = crate::tool::run(&Arena::new().unwrap(), &command).unwrap();
        let status = error.unwrap_err().tool_status(true);
        assert_eq!(status, crate::error::ExitStatus::Usage);
        let argv = ["pivry", "tool", "factory-reset", "-P", "123456"].map(String::from);
        assert!(crate::cli::parse(&argv).is_err());
    }
}
