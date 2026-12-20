// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Key and certificate lifecycle commands.

use super::{
    PinArg,
    init::{self, admin_auth},
    pin_arg, selector, slot,
};
use crate::{
    cli::{ToolCommand, ToolOperation, ToolOptions},
    error::{Class, Failure},
    prompt::TtyPrompts,
    secure_input::{read_secret_into, read_stdin_into},
};
use pivry::{Arena, PinPolicy, SecretBuffer, Slot, TouchPolicy, tool::KeyParams};
use std::io::{self, Read, Write};
use std::time::Instant;

pub fn run(arena: &Arena, command: &ToolCommand) -> Result<(), Failure> {
    let options = &command.options;
    if options.pins.len() > 1 {
        return Err(Failure::usage(
            "lifecycle commands accept at most one -P value",
        ));
    }
    let selector = selector(options)?;
    let auth = admin_auth(arena, command)?;
    let pin = pin_arg(arena, command, 0, PinArg::Current)?;
    let prompts = TtyPrompts::terminal();
    match command.operation {
        ToolOperation::Generate | ToolOperation::Import => {
            let op = <&str>::from(command.operation);
            if (options.definitions.iter()).any(|d| !d.starts_with("lifetime=")) {
                return Err(Failure::usage(format!(
                    "{op} supports only -D lifetime=..."
                )));
            }
            let params = KeyParams {
                selector: &selector,
                auth: &auth,
                slot: slot(command)?,
                pin: pin.as_ref(),
                force: options.force,
                pin_policy: options.pin_policy.unwrap_or(PinPolicy::Default),
                touch_policy: options.touch_policy.unwrap_or(TouchPolicy::Default),
                common_name: options.common_name.as_deref(),
                lifetime: init::definition(command, "lifetime").map_or(
                    Ok(pivry::tool::InitFields::DEFAULT_LIFETIME),
                    init::lifetime,
                )?,
            };
            if command.operation == ToolOperation::Generate {
                generate(arena, options, params, &prompts)?;
            } else {
                import(arena, params, &prompts)?;
            }
        }
        ToolOperation::ReqCert => {
            let slot = slot(command)?;
            let request = pivry::tool::req_cert(
                arena,
                &selector,
                slot,
                pin.as_ref(),
                options.force,
                options.common_name.as_deref(),
                &prompts,
            )?;
            io::stdout()
                .write_all(request.as_bytes())
                .map_err(|e| format!("write certificate request: {e}"))?;
        }
        ToolOperation::UpdateKeyhist => {
            pivry::tool::update_keyhist(arena, &selector, &auth, pin.as_ref(), &prompts)?;
        }
        ToolOperation::WriteCert | ToolOperation::DeleteCert => {
            let slot = slot(command)?;
            if command.operation == ToolOperation::WriteCert {
                let mut input = Vec::new();
                io::stdin()
                    .take(16_385)
                    .read_to_end(&mut input)
                    .map_err(|error| format!("read certificate: {error}"))?;
                pivry::tool::write_cert(
                    arena,
                    &selector,
                    &auth,
                    pin.as_ref(),
                    slot,
                    &input,
                    &prompts,
                )?;
            } else {
                pivry::tool::delete_cert(arena, &selector, &auth, pin.as_ref(), slot, &prompts)?;
            }
        }
        _ => return Err("not a certificate lifecycle command".into()),
    }
    Ok(())
}

fn generate(
    arena: &Arena,
    options: &ToolOptions,
    params: KeyParams<'_>,
    prompts: &TtyPrompts,
) -> Result<(), Failure> {
    let algorithm =
        (options.algorithm.as_deref()).ok_or_else(|| Failure::usage("generate requires -a"))?;
    let slot = params.slot;
    let line = pivry::tool::generate(arena, params, key_algorithm(algorithm)?, prompts)?;
    io::stdout()
        .write_all(line.as_bytes())
        .map_err(|e| format!("write public key: {e}"))?;
    if slot == Slot::CARD_AUTHENTICATION {
        warn_new_card_auth(&line);
    }
    Ok(())
}

fn import(arena: &Arena, params: KeyParams<'_>, prompts: &TtyPrompts) -> Result<(), Failure> {
    let mut input = SecretBuffer::new(arena, 16_385).map_err(pivry::Error::from)?;
    read_stdin_into(&mut input).map_err(|e| format!("read SSH private key: {e}"))?;
    if input.len() > 16_384 {
        return Err(Failure::usage("SSH private key exceeds 16384 bytes"));
    }
    let passphrase = if pivry::tool::import_needs_passphrase(&input)? {
        let mut secret = SecretBuffer::new(arena, 256).map_err(pivry::Error::from)?;
        read_secret_into(
            "Enter passphrase for key: ",
            &mut secret,
            255,
            Some(Instant::now() + crate::prompt::PROMPT_TIMEOUT),
        )
        .map_err(|e| format!("read SSH private key passphrase: {e}"))?;
        if secret.is_empty() {
            let message = "SSH private key passphrase required".into();
            let class = Class::Pin;
            return Err(Failure { class, message });
        }
        Some(secret)
    } else {
        None
    };
    Ok(pivry::tool::import(
        arena,
        params,
        &input,
        passphrase.as_ref(),
        prompts,
    )?)
}

/// Warn if a new 9E key left the card's enrolled entry stale. `line` is
/// pivy's `KEY PIV_slot_9E@GUID` output; a blank card has GUID zero.
fn warn_new_card_auth(line: &str) {
    let guid = line
        .trim_end()
        .rsplit_once('@')
        .and_then(|(_, hex)| Some(pivry::Guid(pivry::decode_hex(hex)?.try_into().ok()?)));
    if let (Some(guid), Ok(key)) = (guid, pivry::ssh::public_key_blob(line)) {
        crate::trust::warn_new_key(guid, Some(&key));
    }
}

fn key_algorithm(name: &str) -> Result<pivry::KeyAlgorithm, Failure> {
    Ok(match name.to_ascii_lowercase().as_str() {
        "eccp256" | "ecp256" | "p256" => pivry::KeyAlgorithm::EcP256,
        "eccp384" | "ecp384" | "p384" => pivry::KeyAlgorithm::EcP384,
        "ed25519" => pivry::KeyAlgorithm::Ed25519,
        "rsa2048" => pivry::KeyAlgorithm::Rsa2048,
        "rsa3072" => pivry::KeyAlgorithm::Rsa3072,
        "rsa4096" => pivry::KeyAlgorithm::Rsa4096,
        _ => {
            return Err(Failure::usage(
                "generate currently supports -a eccp256, eccp384, ed25519, rsa2048, rsa3072, or rsa4096",
            ));
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_algorithms_parse_and_policies_keep_unknown_card_values() {
        assert_eq!(
            key_algorithm("rsa3072").unwrap(),
            pivry::KeyAlgorithm::Rsa3072
        );
        assert_eq!(
            key_algorithm("rsa4096").unwrap(),
            pivry::KeyAlgorithm::Rsa4096
        );
        assert_eq!(
            key_algorithm("eccp384").unwrap(),
            pivry::KeyAlgorithm::EcP384
        );
        let pin = pivry::PinPolicy::from_id(0x88);
        assert!(matches!(pin, pivry::PinPolicy::Unknown { .. }) && pin.id() == 0x88);
        let touch = pivry::TouchPolicy::from_id(0x88);
        assert!(matches!(touch, pivry::TouchPolicy::Unknown { .. }) && touch.id() == 0x88);
    }
}
