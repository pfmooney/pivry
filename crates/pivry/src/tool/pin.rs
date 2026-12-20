// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! PIN and PUK changes for the tool personality.

use super::{PinArg::*, pin_arg, puk_arg, selector};
use crate::{
    cli::{ToolCommand, ToolOperation},
    error::Failure,
    prompt::TtyPrompts,
};
use pivry::{
    Arena,
    tool::{Credential, change_credential},
};

/// Execute a parsed PIN or PUK change or a PUK-based PIN reset. `-P` supplies the current value, then
/// the new value; missing values are prompted for. Explicit `-P` values
/// already live in process arguments, so prefer the prompts.
pub fn run(arena: &Arena, command: &ToolCommand) -> Result<(), Failure> {
    tracing::info!(operation = ?command.operation, "credential change requested");
    let which = credential(arena, command)?;
    let card = selector(&command.options)?;
    change_credential(arena, &card, which, &TtyPrompts::terminal())?;
    Ok(())
}

fn credential(arena: &Arena, command: &ToolCommand) -> Result<Credential, Failure> {
    Ok(match command.operation {
        ToolOperation::ChangePin => Credential::Pin {
            current: pin_arg(arena, command, 0, Current)?,
            new: pin_arg(arena, command, 1, New)?,
        },
        ToolOperation::ChangePuk => Credential::Puk {
            current: puk_arg(arena, command, 0, Current)?,
            new: puk_arg(arena, command, 1, New)?,
        },
        ToolOperation::ResetPin => Credential::ResetPin {
            puk: puk_arg(arena, command, 0, Current)?,
            new: pin_arg(arena, command, 1, New)?,
        },
        _ => return Err("not a PIN/PUK change command".into()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{Dispatch, PersonalityCommand};

    fn credential(command: &ToolCommand) -> Result<Credential, Failure> {
        super::credential(&Arena::new().unwrap(), command)
    }

    fn parse(argv: &[&str]) -> ToolCommand {
        let argv: Vec<_> = argv.iter().map(|arg| (*arg).to_owned()).collect();
        let Dispatch::Command(PersonalityCommand::Tool(command)) =
            crate::cli::parse(&argv).unwrap()
        else {
            panic!("expected parsed tool command");
        };
        command
    }

    #[test]
    fn explicit_values_select_credential() {
        let pin = parse(&["pivry", "tool", "change-pin", "-P", "1234", "-P", "567890"]);
        assert!(matches!(
            credential(&pin),
            Ok(Credential::Pin { current: Some(c), new: Some(n) }) if c.len() == 4 && n.len() == 6
        ));
        let puk = parse(&["pivry", "tool", "change-puk", "-P", "12345678"]);
        assert!(matches!(
            credential(&puk),
            Ok(Credential::Puk { current: Some(c), new: None }) if c.len() == 8
        ));
        let none = parse(&["pivry", "tool", "change-pin"]);
        assert!(matches!(
            credential(&none),
            Ok(Credential::Pin {
                current: None,
                new: None
            })
        ));
    }

    #[test]
    fn invalid_explicit_value_is_rejected() {
        for operation in ["change-pin", "change-puk"] {
            for value in ["", "123", "123456789", "12-34"] {
                for argv in [
                    &["pivry", "tool", operation, "-P", "1234", "-P", value][..],
                    &["pivy-tool", operation, "-P", "1234", "-P", value],
                ] {
                    let failure = credential(&parse(argv)).unwrap_err();
                    assert!(failure.message.contains("4 to 8"), "{}", failure.message);
                    assert!(!failure.message.contains(value) || value.is_empty());
                }
            }
        }
    }

    #[test]
    fn current_value_need_only_fit_the_card() {
        for operation in ["change-pin", "change-puk", "reset-pin"] {
            for exe in [&["pivry", "tool"][..], &["pivy-tool"]] {
                let parse = |value| parse(&[exe, &[operation, "-P", value]].concat());
                for value in ["1", "123", "12-34", "pa ss"] {
                    assert!(credential(&parse(value)).is_ok(), "{operation} {value:?}");
                }
                for value in ["", "123456789"] {
                    let failure = credential(&parse(value)).unwrap_err();
                    assert!(failure.message.contains("1 to 8"), "{}", failure.message);
                }
            }
        }
    }

    #[test]
    fn reset_pin_uses_puk_then_new_pin() {
        let command = parse(&[
            "pivry",
            "tool",
            "reset-pin",
            "-P",
            "12345678",
            "-P",
            "246810",
        ]);
        assert!(matches!(
            credential(&command),
            Ok(Credential::ResetPin { puk: Some(puk), new: Some(pin) }) if puk.len() == 8 && pin.len() == 6
        ));
    }

    #[test]
    fn parser_rejects_unrelated_change_options() {
        for operation in ["change-pin", "change-puk"] {
            for option in ["-f", "-K", "-A", "-X"] {
                let mut argv = vec!["pivry", "tool", operation, option];
                if matches!(option, "-K" | "-A") {
                    argv.push("unused");
                }
                let argv: Vec<_> = argv.into_iter().map(str::to_owned).collect();
                assert!(
                    crate::cli::parse(&argv).is_err(),
                    "{operation} accepted {option}"
                );
            }
        }
    }
}
