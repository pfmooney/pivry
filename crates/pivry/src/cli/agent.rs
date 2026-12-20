// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use super::*;

/// `pivry agent run`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RunAgent {
    pub foreground: bool,
    pub config: Option<String>,
    pub socket: Option<String>,
    pub cards: Vec<String>,
    pub no_pin_cache: bool,
    pub debug: u8,
    /// Hidden test harness: no card, no config.
    pub no_card: bool,
}

/// `pivry agent status|unlock|lock|reload`, sent over `SSH_AUTH_SOCK`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlCommand {
    Status { json: bool },
    Unlock(Vec<String>),
    Lock(Vec<String>),
    Reload,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AgentOptions {
    pub bind_address: Option<String>,
    pub csh: bool,
    pub sh: bool,
    pub foreground: bool,
    pub debug: u8,
    pub log_commands: bool,
    pub confirm: u8,
    pub allow_9d: bool,
    pub fingerprint_hash: Option<String>,
    pub guid: Option<GuidPrefix>,
    pub card_auth_key: Option<String>,
    pub kill: bool,
    pub any_uid: bool,
    pub users: Vec<String>,
    pub any_zone: bool,
    pub zones: Vec<String>,
    pub slot_filters: Vec<String>,
    pub no_pin_cache: bool,
}
/// `pivry agent enroll|forget|revoke`, which edit `known_cards`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustCommand {
    Enroll {
        label: String,
        card: Option<String>,
        force: bool,
    },
    Forget {
        card: String,
        revoked: bool,
    },
    Revoke {
        card: String,
        reason: Option<String>,
    },
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentCommand {
    pub options: AgentOptions,
    pub command: Vec<String>,
}

fn card_operand() -> Arg {
    Arg::new("card")
        .required(true)
        .value_name("CARD")
        .help("Enrolled label or GUID prefix")
}
fn cards_operand(help: &'static str) -> Arg {
    Arg::new("cards")
        .num_args(0..)
        .value_name("CARD")
        .help(help)
}
fn subcommands() -> [Command; 8] {
    [
        Command::new("run")
            .about("Serve enrolled cards on an SSH agent socket")
            .arg(
                Arg::new("foreground")
                    .long("foreground")
                    .action(ArgAction::SetTrue)
                    .help("Print no shell variables when -a names the socket"),
            )
            .arg(Arg::new("config").long("config").value_name("PATH").help(
                "Config file (default: agent.toml in $PIVRY_CONFIG_DIR or $XDG_CONFIG_HOME/pivry)",
            ))
            .arg(option(
                "a",
                'a',
                "SOCKET",
                "Socket path (default: a new private one)",
            ))
            .arg(
                Arg::new("card")
                    .long("card")
                    .value_name("CARD")
                    .action(ArgAction::Append)
                    .help("Serve exactly these cards: label or GUID prefix"),
            )
            .arg(
                Arg::new("no-pin-cache")
                    .long("no-pin-cache")
                    .action(ArgAction::SetTrue)
                    .help("Prompt for a PIN on each private operation; never retain it"),
            )
            .arg(count("d", 'd', "Increase debug output"))
            .arg(
                Arg::new("no-card")
                    .long("no-card")
                    .action(ArgAction::SetTrue)
                    .hide(true),
            ),
        Command::new("status")
            .about("Show the served cards and whether each is unlocked")
            .arg(flag("j", 'j', "Output JSON")),
        Command::new("unlock")
            .about("Enter a card's PIN on this terminal and cache it in the agent")
            .arg(cards_operand(
                "Label or GUID prefix (default: each present, locked card)",
            )),
        Command::new("lock")
            .about("Drop cached PINs")
            .arg(cards_operand("Label or GUID prefix (default: every card)")),
        Command::new("reload").about("Re-read agent.toml and known_cards"),
        Command::new("enroll")
            .about("Trust a card: record its 9E key in known_cards as LABEL")
            .arg(Arg::new("label").required(true).value_name("LABEL"))
            .arg(option(
                "g",
                'g',
                "CARD",
                "GUID prefix, or the label of an enrolled card to re-enroll",
            ))
            .arg(
                Arg::new("force")
                    .long("force")
                    .action(ArgAction::SetTrue)
                    .help("Enroll a revoked card again"),
            ),
        Command::new("forget")
            .about("Delete a card's known_cards entry")
            .arg(card_operand())
            .arg(
                Arg::new("revoked")
                    .long("revoked")
                    .action(ArgAction::SetTrue)
                    .help("Match only revoked entries, by label or GUID prefix"),
            ),
        Command::new("revoke")
            .about("Mark a lost or compromised card revoked in known_cards")
            .arg(card_operand())
            .arg(
                Arg::new("reason")
                    .long("reason")
                    .value_name("TEXT")
                    .help("Recorded with the date in the entry's comment"),
            ),
    ]
}
fn trust(name: &str, m: &ArgMatches) -> Dispatch {
    let card = || one(m, "card").expect("required");
    Dispatch::Trust(match name {
        "enroll" => TrustCommand::Enroll {
            label: one(m, "label").expect("required"),
            card: one(m, "g"),
            force: yes(m, "force"),
        },
        "forget" => TrustCommand::Forget {
            card: card(),
            revoked: yes(m, "revoked"),
        },
        _ => TrustCommand::Revoke {
            card: card(),
            reason: one(m, "reason"),
        },
    })
}
pub(super) fn command() -> Command {
    Command::new("agent")
        .about("SSH agent for enrolled PIV cards")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .disable_help_subcommand(true)
        .subcommands(subcommands())
}
pub(super) fn parse(m: &ArgMatches) -> Result<Dispatch, String> {
    let (name, m) = m.subcommand().expect("subcommand required");
    let cards = || many(m, "cards");
    Ok(match name {
        "run" => Dispatch::Run(RunAgent {
            foreground: yes(m, "foreground"),
            config: one(m, "config"),
            socket: one(m, "a"),
            cards: many(m, "card"),
            no_pin_cache: yes(m, "no-pin-cache"),
            debug: times(m, "d"),
            no_card: yes(m, "no-card"),
        }),
        "status" => Dispatch::Control(ControlCommand::Status { json: yes(m, "j") }),
        "unlock" => Dispatch::Control(ControlCommand::Unlock(cards())),
        "lock" => Dispatch::Control(ControlCommand::Lock(cards())),
        "reload" => Dispatch::Control(ControlCommand::Reload),
        name => trust(name, m),
    })
}
/// Invoking the binary with `pivy-agent` as `argv[0]` selects pivy's
/// single-card command line.
pub(super) fn pivy_command() -> Command {
    Command::new("pivy-agent")
        .about("Run a foreground SSH agent for one PIV card")
        .override_usage("pivy-agent [OPTIONS] -g <HEX>")
        .arg(
            Arg::new("no-pin-cache")
                .long("no-pin-cache")
                .action(ArgAction::SetTrue)
                .help("Prompt for a PIN on each private operation; never retain it"),
        )
        .arg(count("C", 'C', "Require confirmation"))
        .arg(flag(
            "D",
            'D',
            "Suppress shell output when -a names the socket",
        ))
        .arg(count("d", 'd', "Increase debug output"))
        .arg(flag("s", 's', "Emit sh environment"))
        .arg(option("a", 'a', "PATH", "Bind address"))
        .arg(option("g", 'g', "HEX", "Select card GUID"))
        .arg(option("K", 'K', "KEY", "Card authentication key"))
        .arg(flag("m", 'm', "Allow slot 9d"))
        .arg(flag("U", 'U', "Any UID"))
        .arg(repeat("S", 'S', "SLOTS", "Slot filter"))
        .arg(repeat("u", 'u', "USER", "Allowed user"))
        // Parse unsupported pivy options so callers get a specific error.
        .args(
            [
                flag("c", 'c', "Emit csh environment"),
                flag("k", 'k', "Kill agent"),
                flag("i", 'i', "Log commands"),
                option("E", 'E', "HASH", "Fingerprint hash"),
                option("P", 'P', "PIN", "Reserved by pivy-agent; unsupported"),
                flag("Z", 'Z', "Any zone"),
                repeat("z", 'z', "ZONE", "Allowed zone"),
                Arg::new("args")
                    .num_args(0..)
                    .value_name("COMMAND")
                    .trailing_var_arg(true),
            ]
            .map(|arg| arg.hide(true)),
        )
}
pub(super) fn parse_pivy(m: &ArgMatches) -> Result<Dispatch, String> {
    if one(m, "P").is_some() {
        return Err("-P is not supported by pivy-agent".into());
    }
    let options = AgentOptions {
        bind_address: one(m, "a"),
        csh: yes(m, "c"),
        sh: yes(m, "s"),
        foreground: yes(m, "D"),
        debug: times(m, "d"),
        log_commands: yes(m, "i"),
        confirm: times(m, "C"),
        allow_9d: yes(m, "m"),
        fingerprint_hash: one(m, "E"),
        guid: one(m, "g").map(|v| guid_prefix(&v, true)).transpose()?,
        card_auth_key: one(m, "K"),
        kill: yes(m, "k"),
        any_uid: yes(m, "U"),
        users: many(m, "u"),
        any_zone: yes(m, "Z"),
        zones: many(m, "z"),
        slot_filters: many(m, "S"),
        no_pin_cache: yes(m, "no-pin-cache"),
    };
    let command = many(m, "args");
    // A `pivry agent` subcommand is refused as a command to run.
    let subcommand = |c: &String| subcommands().iter().any(|s| s.get_name() == c);
    if command.first().is_some_and(subcommand) {
        return Err("pivy-agent has no subcommands; use `pivry agent`".into());
    }
    if options.csh && options.sh {
        return Err("-c and -s conflict".into());
    }
    if options.guid.is_none() && !options.kill {
        return Err("pivy-agent requires -g GUID".into());
    }
    Ok(Dispatch::Command(PersonalityCommand::Agent(AgentCommand {
        options,
        command,
    })))
}
