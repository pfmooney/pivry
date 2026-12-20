// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use super::*;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CaOptions {
    pub path: Option<String>,
    pub definitions: Vec<String>,
    pub json_file: Option<String>,
    pub json: bool,
    pub debug: u8,
    pub key_level: u8,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaCommand {
    pub options: CaOptions,
    pub operation: String,
    pub args: Vec<String>,
}

pub(super) fn command() -> Command {
    let operations = [
        ("setup", "Create a new CA with an empty PIV card", ""),
        ("shell", "Start a CA shell in pivy-agent", "K"),
        ("show", "Show CA information", ""),
        ("list-tpl", "List known base templates", ""),
        ("sign-config", "Re-sign the CA configuration", "D J"),
        ("sign-req", "Sign a certificate signing request", "D J j"),
        ("revoke-cert", "Revoke a certificate", ""),
        ("revoke-serial", "Revoke a certificate by serial number", ""),
        ("sign-crl", "Sign a new certificate revocation list", ""),
        ("rotate-pin", "Generate a new CA card PIN", ""),
    ];
    let mut command = Command::new("ca")
        .about("PIV-backed certificate authority")
        .arg_required_else_help(true);
    for (name, description, specific) in operations {
        let mut leaf = Command::new(name)
            .about(description)
            .arg(option("p", 'p', "DIR", "Directory containing pivy-ca.json"))
            .arg(count("d", 'd', "Increase debug output"));
        for id in "D J j K".split_whitespace() {
            leaf = leaf.arg(
                match id {
                    "D" => repeat("D", 'D', "KEY=VALUE", "Define a certificate variable"),
                    "J" => option("J", 'J', "FILE", "Read certificate variables from JSON"),
                    "j" => flag("j", 'j', "Output JSON"),
                    "K" => count("K", 'K', "Increase key security level"),
                    _ => unreachable!(),
                }
                .hide(!specific.split_whitespace().any(|visible| visible == id)),
            );
        }
        let args = match name {
            "list-tpl" => Some(
                operands()
                    .num_args(0..=1)
                    .value_name("TEMPLATE")
                    .help("Template to show"),
            ),
            "sign-req" => Some(
                operands()
                    .num_args(0..=2)
                    .value_names(["PATH", "TEMPLATE"])
                    .help("CSR path and optional template"),
            ),
            "revoke-cert" => Some(
                operands()
                    .num_args(0..=1)
                    .value_name("PATH")
                    .help("Certificate path"),
            ),
            "revoke-serial" => Some(
                operands()
                    .num_args(1)
                    .required(true)
                    .value_name("HEX")
                    .help("Certificate serial number"),
            ),
            _ => None,
        };
        if let Some(args) = args {
            leaf = leaf.arg(args);
        }
        command = command.subcommand(leaf);
    }
    command
}
pub(super) fn parse(m: &ArgMatches) -> Result<PersonalityCommand, String> {
    let (operation, m) = m
        .subcommand()
        .ok_or_else(|| "missing CA operation".to_string())?;
    let options = CaOptions {
        path: one(m, "p"),
        definitions: many(m, "D")
            .iter()
            .map(|v| defined(v))
            .collect::<Result<_, _>>()?,
        json_file: one(m, "J"),
        json: yes(m, "j"),
        debug: times(m, "d"),
        key_level: times(m, "K"),
    };
    let operation = operation.to_string();
    let (min, max) = match operation.as_str() {
        "setup" | "shell" | "show" | "sign-config" | "sign-crl" | "rotate-pin" => (0, 0),
        "list-tpl" | "revoke-cert" => (0, 1),
        "sign-req" => (0, 2),
        "revoke-serial" => (1, 1),
        _ => return Err(format!("unknown ca operation {operation}")),
    };
    let args = many(m, "args");
    arity(&args, min, max, &operation)?;
    Ok(PersonalityCommand::Ca(CaCommand {
        options,
        operation,
        args,
    }))
}
