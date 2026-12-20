// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use super::*;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ZfsOptions {
    pub template: Option<String>,
    pub debug: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZfsCommand {
    pub options: ZfsOptions,
    pub operation: String,
    pub args: Vec<String>,
}

pub(super) fn command() -> Command {
    let operations = [
        ("unlock", "Unlock an encrypted ZFS filesystem"),
        (
            "rekey",
            "Change an encrypted filesystem's key configuration",
        ),
        ("zfs-create", "Create a filesystem with encryption keys"),
        ("zpool-create", "Create a pool with encryption keys"),
    ];
    let mut command = Command::new("zfs")
        .about("ZFS encryption operations")
        .arg_required_else_help(true);
    for (name, description) in operations {
        let mut args = operands().required(true);
        args = if name.ends_with("create") {
            args.num_args(1..)
        } else {
            args.num_args(1)
        };
        command = command.subcommand(
            Command::new(name)
                .about(description)
                .arg(option(
                    "t",
                    't',
                    "TEMPLATE",
                    "Encryption template name or path",
                ))
                .arg(flag("d", 'd', "Debug output"))
                .arg(
                    args.value_name(if name.ends_with("create") {
                        "ZFS_ARG"
                    } else {
                        "DATASET"
                    })
                    .help(if name.ends_with("create") {
                        "Arguments to pass to zfs or zpool create"
                    } else {
                        "Encrypted ZFS dataset"
                    }),
                ),
        );
    }
    command
}
pub(super) fn parse(m: &ArgMatches) -> Result<PersonalityCommand, String> {
    let (operation, m) = m
        .subcommand()
        .ok_or_else(|| "missing ZFS operation".to_string())?;
    let operation = operation.to_string();
    let args = many(m, "args");
    match operation.as_str() {
        "unlock" | "rekey" => arity(&args, 1, 1, &operation)?,
        "zfs-create" | "zpool-create" => arity(&args, 1, usize::MAX, &operation)?,
        _ => return Err(format!("unknown zfs operation {operation}")),
    };
    Ok(PersonalityCommand::Zfs(ZfsCommand {
        options: ZfsOptions {
            template: one(m, "t"),
            debug: yes(m, "d"),
        },
        operation,
        args,
    }))
}
