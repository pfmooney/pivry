// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use super::*;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LuksOptions {
    pub template: Option<String>,
    pub debug: bool,
    pub sector_size: Option<u64>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LuksCommand {
    pub options: LuksOptions,
    pub operation: String,
    pub args: Vec<String>,
}

pub(super) fn command() -> Command {
    let operations = [
        ("unlock", "Unlock and activate a LUKS device"),
        ("rekey", "Update LUKS metadata for a new template"),
        ("format", "Set up a new LUKS device"),
    ];
    let mut command = Command::new("luks")
        .about("LUKS encryption operations")
        .arg_required_else_help(true);
    for (name, description) in operations {
        let mut leaf = Command::new(name)
            .about(description)
            .arg(option(
                "t",
                't',
                "TEMPLATE",
                "Encryption template name or path",
            ))
            .arg(flag("d", 'd', "Debug output"));
        leaf = leaf.arg(option("s", 's', "BYTES", "LUKS sector size").hide(name != "format"));
        let args = if name == "unlock" {
            operands()
                .num_args(2)
                .required(true)
                .value_names(["DEVICE", "MAPPER"])
                .help("LUKS device followed by mapper name")
        } else {
            operands()
                .num_args(1)
                .required(true)
                .value_name("DEVICE")
                .help("LUKS device")
        };
        command = command.subcommand(leaf.arg(args));
    }
    command
}
pub(super) fn parse(m: &ArgMatches) -> Result<PersonalityCommand, String> {
    let (operation, m) = m
        .subcommand()
        .ok_or_else(|| "missing LUKS operation".to_string())?;
    let operation = operation.to_string();
    let args = many(m, "args");
    match operation.as_str() {
        "unlock" => arity(&args, 2, 2, &operation)?,
        "rekey" | "format" => arity(&args, 1, 1, &operation)?,
        _ => return Err(format!("unknown luks operation {operation}")),
    };
    Ok(PersonalityCommand::Luks(LuksCommand {
        options: LuksOptions {
            template: one(m, "t"),
            debug: yes(m, "d"),
            sector_size: one(m, "s").map(|v| unsigned_base0(&v, "-s")).transpose()?,
        },
        operation,
        args,
    }))
}
