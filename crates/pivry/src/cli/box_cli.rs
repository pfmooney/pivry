// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, strum::EnumString)]
#[strum(serialize_all = "lowercase")]
pub enum BoxType {
    #[strum(to_string = "tpl", serialize = "template")]
    Template,
    Key,
    Stream,
    Challenge,
}
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BoxOptions {
    pub batch: bool,
    pub key_length: Option<u64>,
    pub interactive: bool,
    pub raw_input: bool,
    pub raw_output: bool,
    pub template_file: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoxCommand {
    pub kind: BoxType,
    pub operation: String,
    pub options: BoxOptions,
    pub args: Vec<String>,
}

pub(super) fn command() -> Command {
    // (name, description, visible option ids)
    type Operation = (&'static str, &'static str, &'static str);
    let kinds: [(&str, &str, &[Operation]); 4] = [
        (
            "tpl",
            "Manage encryption templates",
            &[
                ("create", "Create a template", "i f"),
                ("edit", "Edit an existing template", "i f"),
                ("show", "Show template contents", "r f"),
                ("list", "List stored templates", ""),
            ],
        ),
        (
            "key",
            "Encrypt and decrypt small keys",
            &[
                (
                    "generate",
                    "Generate random key material in an ebox",
                    "R l f",
                ),
                ("lock", "Encrypt existing key material", "r R f"),
                ("info", "Show key ebox information", "r"),
                ("unlock", "Decrypt a key ebox", "b r R"),
                (
                    "relock",
                    "Re-encrypt a key ebox to a new template",
                    "b r R f",
                ),
            ],
        ),
        (
            "stream",
            "Encrypt and decrypt streaming data",
            &[
                ("encrypt", "Encrypt streaming data", "f"),
                ("decrypt", "Decrypt streaming data", "b"),
            ],
        ),
        (
            "challenge",
            "Inspect and answer recovery challenges",
            &[
                ("info", "Show recovery challenge information", ""),
                ("respond", "Respond to a recovery challenge", ""),
            ],
        ),
    ];
    let mut command = Command::new("box")
        .about("Encrypted box operations")
        .arg_required_else_help(true);
    for (kind, description, operations) in kinds {
        let mut group = Command::new(kind)
            .about(description)
            .arg_required_else_help(true);
        if kind == "tpl" {
            group = group.visible_alias("template");
        }
        for &(name, description, ids) in operations {
            let mut leaf = Command::new(name).about(description);
            for id in "b l i r R f".split_whitespace() {
                leaf = leaf.arg(
                    match id {
                        "b" => flag("b", 'b', "Batch mode; do not prompt"),
                        "l" => option("l", 'l', "BYTES", "Generated key length in bytes"),
                        "i" => flag("i", 'i', "Interactive template editing"),
                        "r" => flag("r", 'r', "Read raw input without base64 decoding"),
                        "R" => flag("R", 'R', "Write raw output without base64 encoding"),
                        "f" => option("f", 'f', "FILE", "Full path to template file"),
                        _ => unreachable!(),
                    }
                    .hide(!ids.split_whitespace().any(|visible| visible == id)),
                );
            }
            let args = match (kind, name) {
                ("tpl", "create" | "edit") => Some(
                    operands()
                        .value_name("TEMPLATE_OR_BUILDER")
                        .help("Template name and optional builder instructions"),
                ),
                ("tpl", "show") => Some(
                    operands()
                        .num_args(0..=1)
                        .value_name("TEMPLATE")
                        .help("Template name or path"),
                ),
                ("key", "generate" | "lock") | ("stream", "encrypt") => Some(
                    operands()
                        .num_args(0..=1)
                        .value_name("TEMPLATE")
                        .help("Encryption template name or path"),
                ),
                ("key", "relock") => Some(
                    operands()
                        .num_args(0..=2)
                        .value_names(["TEMPLATE", "FILE"])
                        .help("New template and optional input file"),
                ),
                ("key", "unlock") | ("stream", "decrypt") => Some(
                    operands()
                        .num_args(0..=1)
                        .value_name("FILE")
                        .help("Input file (defaults to stdin)"),
                ),
                _ => None,
            };
            if let Some(args) = args {
                leaf = leaf.arg(args);
            }
            group = group.subcommand(leaf);
        }
        command = command.subcommand(group);
    }
    command
}
pub(super) fn parse(m: &ArgMatches) -> Result<PersonalityCommand, String> {
    let (kind_name, group) = m
        .subcommand()
        .ok_or_else(|| "missing box type".to_string())?;
    let kind = kind_name
        .parse::<BoxType>()
        .map_err(|_| "box type must be tpl, key, stream, or challenge".to_string())?;
    let (operation, m) = group
        .subcommand()
        .ok_or_else(|| "missing box operation".to_string())?;
    let operation = operation.to_string();
    let options = BoxOptions {
        batch: yes(m, "b"),
        key_length: one(m, "l").map(|v| unsigned_base0(&v, "-l")).transpose()?,
        interactive: yes(m, "i"),
        raw_input: yes(m, "r"),
        raw_output: yes(m, "R"),
        template_file: one(m, "f"),
    };
    if options.key_length.is_some() && (kind != BoxType::Key || operation != "generate") {
        return Err("-l is only valid for box key generate".into());
    }
    let (min, max) = match (kind, operation.as_str()) {
        (BoxType::Template, "list") => (0, 0),
        (BoxType::Template, "show") => (0, 1),
        (BoxType::Template, "create" | "edit") => {
            (usize::from(options.template_file.is_none()), usize::MAX)
        }
        (BoxType::Key, "info") => (0, 0),
        (BoxType::Key, "unlock") => (0, 1),
        (BoxType::Key, "relock") => (usize::from(options.template_file.is_none()), 2),
        (BoxType::Key, "generate" | "lock") => (usize::from(options.template_file.is_none()), 1),
        (BoxType::Stream, "decrypt") => (0, 1),
        (BoxType::Stream, "encrypt") => (usize::from(options.template_file.is_none()), 1),
        (BoxType::Challenge, "info" | "respond") => (0, 0),
        _ => return Err(format!("unknown box operation {kind:?} {operation}")),
    };
    let args = many(m, "args");
    arity(&args, min, max, &format!("box {operation}"))?;
    Ok(PersonalityCommand::Box(BoxCommand {
        kind,
        operation,
        options,
        args,
    }))
}
