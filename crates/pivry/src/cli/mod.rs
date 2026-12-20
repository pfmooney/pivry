// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Parser for the single pivry binary and its pivy-compatible `argv[0]` aliases.
//! Commands without execution support are still parsed for scoped help.

use pivry::card::GuidPrefix;
use std::path::Path;

use clap::{Arg, ArgAction, ArgMatches, Command, error::ErrorKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq, strum::EnumString, strum::IntoStaticStr)]
#[strum(serialize_all = "lowercase")]
pub enum Personality {
    #[strum(to_string = "tool", serialize = "pivy-tool", serialize = "pivry-tool")]
    Tool,
    /// pivry's agent interface, also as `pivry-agent`.
    #[strum(to_string = "agent", serialize = "pivry-agent")]
    Agent,
    /// pivy's flags, reachable only as `argv[0]`.
    #[strum(to_string = "pivy-agent")]
    PivyAgent,
    #[strum(to_string = "box", serialize = "pivy-box", serialize = "pivry-box")]
    Box,
    #[strum(to_string = "ca", serialize = "pivy-ca", serialize = "pivry-ca")]
    Ca,
    #[strum(to_string = "zfs", serialize = "pivy-zfs", serialize = "pivry-zfs")]
    Zfs,
    #[strum(to_string = "luks", serialize = "pivy-luks", serialize = "pivry-luks")]
    Luks,
}
impl Personality {
    pub fn name(self) -> &'static str {
        self.into()
    }
}

mod agent;
mod box_cli;
mod ca;
mod luks;
mod tool;
mod zfs;

pub use agent::{AgentCommand, AgentOptions, ControlCommand, RunAgent, TrustCommand};
pub use box_cli::{BoxCommand, BoxOptions, BoxType};
pub use ca::{CaCommand, CaOptions};
pub use luks::{LuksCommand, LuksOptions};
pub use tool::{ArgSecret, ToolCommand, ToolOperation, ToolOptions};
pub use zfs::{ZfsCommand, ZfsOptions};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PersonalityCommand {
    Tool(ToolCommand),
    Agent(AgentCommand),
    Box(BoxCommand),
    Ca(CaCommand),
    Zfs(ZfsCommand),
    Luks(LuksCommand),
}
impl PersonalityCommand {
    pub fn personality(&self) -> Personality {
        match self {
            Self::Tool(_) => Personality::Tool,
            Self::Agent(_) => Personality::PivyAgent,
            Self::Box(_) => Personality::Box,
            Self::Ca(_) => Personality::Ca,
            Self::Zfs(_) => Personality::Zfs,
            Self::Luks(_) => Personality::Luks,
        }
    }
}
/// Options accepted by every personality.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Globals {
    pub strict_memory: bool,
}
const STRICT_MEMORY: &str = "--strict-memory";
fn strict_memory() -> Arg {
    Arg::new("strict-memory")
        .long("strict-memory")
        .global(true)
        .action(ArgAction::SetTrue)
        .help("Fail instead of using secure memory that cannot be locked or protected")
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)] // built once per process; Box would only complicate matching
pub enum Dispatch {
    Help(String),
    /// `pivry agent run`.
    Run(RunAgent),
    Command(PersonalityCommand),
    /// `pivry agent enroll|forget|revoke`.
    Trust(TrustCommand),
    /// `pivry agent status|unlock|lock|reload`.
    Control(ControlCommand),
}

/// A `-g` GUID prefix; `pivy`: 1 to 16 whole bytes of hex, as pivy takes it.
pub(crate) fn guid_prefix(text: &str, pivy: bool) -> Result<GuidPrefix, String> {
    match text.parse::<GuidPrefix>() {
        Ok(prefix) if !pivy || text.len().is_multiple_of(2) => Ok(prefix),
        Err(error) if !pivy => Err(error.to_string()),
        _ => Err("GUID must be 1–16 bytes of even-length hexadecimal".into()),
    }
}
fn arity(args: &[String], min: usize, max: usize, command: &str) -> Result<(), String> {
    if args.len() < min || args.len() > max {
        let expected = if max == usize::MAX {
            format!("at least {min}")
        } else if min == max {
            min.to_string()
        } else {
            format!("{min}–{max}")
        };
        Err(format!(
            "{command} expects {expected} argument(s); got {}",
            args.len()
        ))
    } else {
        Ok(())
    }
}
fn defined(text: &str) -> Result<String, String> {
    if text.split_once('=').is_some_and(|(key, _)| !key.is_empty()) {
        Ok(text.into())
    } else {
        Err("-D requires KEY=VALUE".into())
    }
}
fn unsigned_base0(text: &str, option: &str) -> Result<u64, String> {
    let (digits, radix) =
        if let Some(rest) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
            (rest, 16)
        } else if text.len() > 1 && text.starts_with('0') {
            (&text[1..], 8)
        } else {
            (text, 10)
        };
    if digits.is_empty() {
        return Err(format!("{option} requires a nonnegative integer"));
    }
    u64::from_str_radix(digits, radix)
        .map_err(|_| format!("{option} requires a nonnegative integer"))
}
fn flag(id: &'static str, short: char, help: &'static str) -> Arg {
    Arg::new(id)
        .short(short)
        .action(ArgAction::SetTrue)
        .help(help)
}
fn count(id: &'static str, short: char, help: &'static str) -> Arg {
    Arg::new(id)
        .short(short)
        .action(ArgAction::Count)
        .help(help)
}
fn option(id: &'static str, short: char, value: &'static str, help: &'static str) -> Arg {
    Arg::new(id).short(short).value_name(value).help(help)
}
fn repeat(id: &'static str, short: char, value: &'static str, help: &'static str) -> Arg {
    option(id, short, value, help).action(ArgAction::Append)
}
fn operands() -> Arg {
    Arg::new("args").num_args(0..).value_name("ARGS")
}
/// Keep compatibility parsing and scoped help without advertising a command
/// that cannot run. A user may ask for help at any depth in its command tree.
fn unimplemented_command(command: Command) -> Command {
    fn notice(command: Command) -> Command {
        command
            .before_help("This command is not implemented yet.")
            .mut_subcommands(notice)
    }
    notice(command).hide(true)
}
fn commands() -> [Command; 6] {
    [
        tool::command(false),
        agent::command(),
        unimplemented_command(box_cli::command()),
        unimplemented_command(ca::command()),
        unimplemented_command(zfs::command()),
        unimplemented_command(luks::command()),
    ]
}
fn root_command() -> Command {
    let mut app = Command::new("pivry")
        .about("PIV tools in one binary")
        .multicall(true)
        .subcommand(
            Command::new("pivry")
                .about("PIV tools in one binary")
                .arg_required_else_help(true)
                .arg(strict_memory())
                .subcommands(commands()),
        );
    // argv[0] pivy-tool keeps getopt's any-flag-anywhere; pivry-tool is `pivry tool`.
    let mut top = commands();
    top[0] = tool::command(true);
    for (command, aliases) in top.into_iter().zip([
        &["pivy-tool"][..],
        &["pivry-agent"],
        &["pivy-box", "pivry-box"],
        &["pivy-ca", "pivry-ca"],
        &["pivy-zfs", "pivry-zfs"],
        &["pivy-luks", "pivry-luks"],
    ]) {
        app = app.subcommand(command.aliases(aliases).arg(strict_memory()));
    }
    app.subcommand(tool::command(false).name("pivry-tool").arg(strict_memory()))
        .subcommand(agent::pivy_command().arg(strict_memory()))
}
fn one(m: &ArgMatches, id: &str) -> Option<String> {
    m.get_one::<String>(id).cloned()
}
fn many(m: &ArgMatches, id: &str) -> Vec<String> {
    // Some leaf commands have no positional operands at all.
    if id == "args" && m.try_contains_id(id).is_err() {
        return Vec::new();
    }
    m.get_many::<String>(id)
        .map(|v| v.cloned().collect())
        .unwrap_or_default()
}
fn yes(m: &ArgMatches, id: &str) -> bool {
    m.get_flag(id)
}
fn times(m: &ArgMatches, id: &str) -> u8 {
    m.get_count(id)
}
/// A global flag given at any level of the subcommand chain.
fn anywhere(m: &ArgMatches, id: &str) -> bool {
    (m.try_contains_id(id).is_ok() && yes(m, id))
        || m.subcommand().is_some_and(|(_, m)| anywhere(m, id))
}
/// `pivy`: `pivy-tool`, the top-level `tool`.
fn dispatch(name: &str, m: &ArgMatches, pivy: bool) -> Result<Dispatch, String> {
    let personality = name
        .parse::<Personality>()
        .map_err(|_| format!("unknown command {name}"))?;
    match personality {
        Personality::Agent => return agent::parse(m),
        Personality::PivyAgent => return agent::parse_pivy(m),
        _ => {}
    }
    let legacy = match personality {
        Personality::Tool => tool::parse(m, pivy)?,
        Personality::Box => box_cli::parse(m)?,
        Personality::Ca => ca::parse(m)?,
        Personality::Zfs => zfs::parse(m)?,
        Personality::Luks => luks::parse(m)?,
        Personality::Agent | Personality::PivyAgent => unreachable!(),
    };
    Ok(Dispatch::Command(legacy))
}
/// Short options that take a value anywhere under `command`.
fn value_shorts(command: &Command) -> String {
    let mut shorts: String = command
        .get_arguments()
        .filter(|arg| arg.get_action().takes_values())
        .filter_map(Arg::get_short)
        .collect();
    for sub in command.get_subcommands() {
        shorts += &value_shorts(sub);
    }
    shorts
}
/// Legacy getopt accepted short options before the operation. Move that prefix
/// to the selected leaf so each operation can own and document its options.
fn normalize_legacy_options(argv: &mut Vec<String>) -> Result<(), String> {
    let (personality, start) = if argv.first().is_some_and(|v| v == "pivry") {
        (argv.get(1).and_then(|v| v.parse().ok()), 2)
    } else {
        (argv.first().and_then(|v| v.parse().ok()), 1)
    };
    let Some(personality) = personality else {
        return Ok(());
    };
    if matches!(personality, Personality::Agent | Personality::PivyAgent) {
        return Ok(());
    }
    if personality == Personality::Box {
        // Earlier scaffolding also accepted box flags ahead of the type or
        // between the type and operation, though pivy-box documents them last.
        let scan = |from: usize| -> Result<usize, String> {
            let mut index = from;
            while let Some(arg) = argv.get(index) {
                if arg == STRICT_MEMORY {
                    index += 1;
                    continue;
                }
                if !arg.starts_with('-') || arg == "-" || arg == "-h" || arg.starts_with("--") {
                    break;
                }
                let mut value_follows = false;
                for (offset, short) in arg[1..].char_indices() {
                    // pivy-box's getopt string; -P and -o take a value there
                    // but are then refused, as clap refuses them here.
                    if "lPof".contains(short) {
                        value_follows = offset + short.len_utf8() == arg.len() - 1;
                        break;
                    }
                }
                if value_follows {
                    if index + 1 == argv.len() {
                        return Err(format!("{arg} requires a value"));
                    }
                    index += 1;
                }
                index += 1;
            }
            Ok(index)
        };
        let kind = scan(start)?;
        if kind >= argv.len() || argv[kind].starts_with('-') {
            return Ok(());
        }
        let operation = scan(kind + 1)?;
        if operation >= argv.len() || argv[operation].starts_with('-') {
            return Ok(());
        }
        if kind > start || operation > kind + 1 {
            let mut reordered = argv[..start].to_vec();
            reordered.push(argv[kind].clone());
            reordered.push(argv[operation].clone());
            reordered.extend_from_slice(&argv[start..kind]);
            reordered.extend_from_slice(&argv[kind + 1..operation]);
            reordered.extend_from_slice(&argv[operation + 1..]);
            *argv = reordered;
        }
        return Ok(());
    }
    let takes_value = value_shorts(&match personality {
        Personality::Tool => tool::command(true),
        Personality::Ca => ca::command(),
        Personality::Zfs => zfs::command(),
        Personality::Luks => luks::command(),
        _ => return Ok(()),
    });
    let mut index = start;
    while index < argv.len() {
        let arg = &argv[index];
        if arg == STRICT_MEMORY {
            index += 1;
            continue;
        }
        if arg == "--" || arg == "-h" || arg == "--help" || !arg.starts_with('-') || arg == "-" {
            break;
        }
        if arg.starts_with("--") {
            break;
        }
        let mut consumes_next = false;
        for (offset, short) in arg[1..].char_indices() {
            if takes_value.contains(short) {
                consumes_next = offset + short.len_utf8() == arg.len() - 1;
                break;
            }
        }
        if consumes_next {
            if index + 1 == argv.len() {
                return Err(format!("{arg} requires a value"));
            }
            index += 1;
        }
        index += 1;
    }
    if index > start && index < argv.len() && !argv[index].starts_with('-') {
        let prefix: Vec<_> = argv.drain(start..index).collect();
        let operation_index = start;
        argv.splice(operation_index + 1..operation_index + 1, prefix);
    }
    Ok(())
}
/// Parse arguments including `argv[0]` using clap multicall.
pub fn parse(argv: &[String]) -> Result<Dispatch, String> {
    parse_with_globals(argv).map(|(dispatch, _)| dispatch)
}
/// [`parse`], also returning options shared by every personality.
pub fn parse_with_globals(argv: &[String]) -> Result<(Dispatch, Globals), String> {
    let executable = argv.first().map(String::as_str).unwrap_or("pivry");
    let basename = Path::new(executable)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("pivry");
    let basename = basename.strip_suffix(".exe").unwrap_or(basename);
    let root = root_command();
    if argv.last().is_some_and(|arg| arg == "--version")
        && let Some(command) = root.find_subcommand(basename)
        && (argv.len() == 2
            || (basename == "pivry"
                && argv.len() == 3
                && command.find_subcommand(&argv[1]).is_some()))
    {
        let name = if basename == "pivry" && argv.len() == 3 {
            format!("pivry {}", argv[1])
        } else {
            basename.to_owned()
        };
        let help = format!("{name} {}\n", env!("CARGO_PKG_VERSION"));
        return Ok((Dispatch::Help(help), Globals::default()));
    }
    let mut normalized = argv.to_vec();
    if normalized.is_empty() {
        normalized.push("pivry".into());
    }
    normalized[0] = basename.into();
    old_agent_flags(&normalized)?;
    normalize_legacy_options(&mut normalized)?;
    let matches = match root.try_get_matches_from(normalized) {
        Ok(matches) => matches,
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::DisplayHelp
                    | ErrorKind::DisplayVersion
                    | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
            ) =>
        {
            return Ok((Dispatch::Help(error.to_string()), Globals::default()));
        }
        Err(error) => return Err(error.to_string()),
    };
    let globals = Globals {
        strict_memory: anywhere(&matches, "strict-memory"),
    };
    let (name, matches) = matches
        .subcommand()
        .ok_or_else(|| "missing pivry command".to_string())?;
    let parsed = if name == "pivry" {
        let (name, matches) = matches
            .subcommand()
            .ok_or_else(|| "missing pivry personality".to_string())?;
        dispatch(name, matches, false)
    } else {
        dispatch(name, matches, name == "tool")
    };
    Ok((parsed?, globals))
}
/// `pivry agent` takes subcommands; pivy's flags (`-g …`) moved to
/// `pivy-agent`. Help and `--strict-memory` still go to clap.
fn old_agent_flags(argv: &[String]) -> Result<(), String> {
    let mut args = argv.iter().filter(|arg| *arg != STRICT_MEMORY);
    let first = match args.next().map(String::as_str) {
        Some("pivry") if args.next().is_some_and(|arg| arg == "agent") => args.next(),
        Some("pivry-agent") => args.next(),
        _ => None,
    };
    match first {
        Some(arg) if arg.starts_with('-') && !matches!(arg.as_str(), "-h" | "--help") => {
            Err(format!(
                "`pivry agent` takes a subcommand, not {arg}; pivy's agent flags are \
             `pivy-agent`'s (a link named pivy-agent to pivry)"
            ))
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn p(args: &[&str]) -> Result<Dispatch, String> {
        parse(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }
    #[test]
    fn personality_aliases_keep_canonical_names() {
        for (name, alias) in [
            ("tool", "pivy-tool"),
            ("agent", "pivry-agent"),
            ("pivy-agent", "pivy-agent"),
            ("box", "pivy-box"),
            ("ca", "pivy-ca"),
            ("zfs", "pivy-zfs"),
            ("luks", "pivry-luks"),
        ] {
            let personality: Personality = alias.parse().unwrap();
            assert_eq!(personality.name(), name);
            assert_eq!(name.parse::<Personality>(), Ok(personality));
        }
        assert!("PIVY-TOOL".parse::<Personality>().is_err());
    }
    #[test]
    fn typed_options_and_clap_errors() {
        let parsed = p(&[
            "pivy-tool",
            "-ddj",
            "-P1234",
            "-P",
            "5678",
            "-D",
            "cn=Ada",
            "-t",
            "CACHED",
            "list",
        ]);
        let Ok(Dispatch::Command(PersonalityCommand::Tool(tool))) = parsed else {
            panic!("unexpected parse result: {parsed:?}");
        };
        assert_eq!(tool.options.debug, 2);
        assert!(tool.options.json);
        let pins: Vec<&str> = tool.options.pins.iter().map(|pin| &**pin).collect();
        assert_eq!(pins, ["1234", "5678"]);
        assert!(
            !format!("{tool:?}").contains("1234"),
            "PINs stay out of Debug"
        );
        assert_eq!(tool.options.definitions, ["cn=Ada"]);
        assert_eq!(tool.options.touch_policy, Some(pivry::TouchPolicy::Cached));
        assert!(p(&["pivy-tool", "-a"]).unwrap_err().contains("value"));
        assert!(
            p(&["pivy-tool", "-Q", "list"])
                .unwrap_err()
                .contains("unexpected argument")
        );
        assert!(p(&["pivy-tool", "attest", "not-a-slot"]).is_err());
        let Ok(Dispatch::Command(PersonalityCommand::Tool(attest))) =
            p(&["pivy-tool", "attest", "piv-auth"])
        else {
            panic!("attest slot should parse");
        };
        assert_eq!(attest.slot, Some(pivry::Slot::AUTHENTICATION));
    }
    /// The letters `normalize_legacy_options` lets take the next argv
    /// element are the ones pivy's getopt strings mark with `:`.
    #[test]
    fn legacy_value_letters_match_pivy_getopt() {
        let sorted = |letters: &str| {
            let mut letters: Vec<char> = letters.chars().collect();
            letters.sort_unstable();
            letters.dedup();
            String::from_iter(letters)
        };
        let values = |getopt: &str| {
            let bytes = getopt.as_bytes();
            let marked = (1..bytes.len()).filter(|&i| bytes[i] == b':');
            String::from_iter(marked.map(|i| char::from(bytes[i - 1])))
        };
        for (command, getopt) in [
            (tool::command(true), "djpg:P:a:fK:k:n:t:i:u:RXA:N:r:D:T:"),
            (ca::command(), "p:D:J:jK"),
            (zfs::command(), "t:d"),
            (luks::command(), "t:ds:"),
        ] {
            let derived = value_shorts(&command);
            assert_eq!(sorted(&derived), sorted(&values(getopt)), "{getopt}");
        }
        // pivy-box's "bl:irRP:i:o:f:" gives -P and -o values too, then
        // refuses them; its second `i:` is dead, getopt matches the first.
        assert_eq!(sorted(&value_shorts(&box_cli::command())), "fl");
    }
    #[test]
    fn agent_subcommands_parse() {
        assert_eq!(
            p(&[
                "pivry",
                "agent",
                "run",
                "-a",
                "/tmp/a",
                "--no-card",
                "--foreground"
            ]),
            Ok(Dispatch::Run(RunAgent {
                socket: Some("/tmp/a".into()),
                no_card: true,
                foreground: true,
                ..RunAgent::default()
            }))
        );
        assert_eq!(
            p(&[
                "pivry-agent",
                "run",
                "--config",
                "/c",
                "--card",
                "work",
                "--card",
                "0123",
                "--no-pin-cache",
                "-dd",
            ]),
            Ok(Dispatch::Run(RunAgent {
                config: Some("/c".into()),
                cards: vec!["work".into(), "0123".into()],
                no_pin_cache: true,
                debug: 2,
                ..RunAgent::default()
            }))
        );
        for (argv, command) in [
            (&["status", "-j"][..], ControlCommand::Status { json: true }),
            (&["unlock"], ControlCommand::Unlock(Vec::new())),
            (
                &["unlock", "work", "spare"],
                ControlCommand::Unlock(vec!["work".into(), "spare".into()]),
            ),
            (&["lock", "work"], ControlCommand::Lock(vec!["work".into()])),
            (&["reload"], ControlCommand::Reload),
        ] {
            let argv: Vec<_> = ["pivry", "agent"].iter().chain(argv).copied().collect();
            assert_eq!(p(&argv), Ok(Dispatch::Control(command)), "{argv:?}");
        }
        assert!(matches!(p(&["pivry", "agent"]), Ok(Dispatch::Help(h)) if h.contains("unlock")));
        assert!(
            matches!(p(&["pivry", "agent", "run", "--help"]), Ok(Dispatch::Help(h)) if !h.contains("no-card"))
        );
        let Ok(Dispatch::Command(PersonalityCommand::Agent(agent))) = p(&[
            "pivy-agent",
            "-g",
            "0011",
            "-d",
            "-C",
            "-m",
            "--no-pin-cache",
            "-K",
            "key",
        ]) else {
            panic!("pivy-agent flags should parse");
        };
        assert_eq!(agent.options.guid, "0011".parse().ok());
        assert_eq!((agent.options.debug, agent.options.confirm), (1, 1));
        assert!(agent.options.allow_9d && agent.options.no_pin_cache);
        assert_eq!(agent.options.card_auth_key.as_deref(), Some("key"));
        assert!(p(&["pivy-box", "key", "generate", "-l", "0x20", "template"]).is_ok());
        assert!(p(&["pivy-luks", "-s", "0x1000", "format", "/dev/x"]).is_ok());
        assert!(
            matches!(p(&["pivy-tool", "--help"]), Ok(Dispatch::Help(h)) if h.contains("PIV token administration"))
        );
        assert!(matches!(p(&["pivry", "--help"]), Ok(Dispatch::Help(h)) if h.contains("tool")));
        assert!(matches!(p(&["pivry"]), Ok(Dispatch::Help(h)) if h.contains("Usage: pivry")));
    }

    #[test]
    fn version_requires_a_known_command() {
        for args in [
            vec!["pivry", "--version"],
            vec!["pivy-agent", "--version"],
            vec!["pivry-agent", "--version"],
            vec!["pivy-tool", "--version"],
            vec!["pivry", "tool", "--version"],
            vec!["pivry", "agent", "--version"],
        ] {
            let Ok(Dispatch::Help(version)) = p(&args) else {
                panic!("version should render")
            };
            assert!(version.contains(env!("CARGO_PKG_VERSION")));
        }
        assert!(p(&["bogus", "--version"]).is_err());
        assert!(p(&["pivry", "bogus", "--version"]).is_err());
        assert!(p(&["pivry", "pivy-agent", "--version"]).is_err());
    }

    #[test]
    fn command_errors() {
        for (argv, reason) in [
            // pivy's flags moved to pivy-agent, which has no pivry alias.
            (vec!["pivry", "agent", "-g", "0011"], "`pivy-agent`"),
            (
                vec!["pivry", "--strict-memory", "agent", "-C"],
                "`pivy-agent`",
            ),
            (vec!["pivry-agent", "-g", "0011"], "`pivy-agent`"),
            (
                vec!["pivry", "pivy-agent", "-g", "0011"],
                "unrecognized subcommand",
            ),
            (vec!["pivry", "--socket", "/tmp/a"], "unexpected argument"),
            (vec!["pivy-agent", "-a", "/tmp/a"], "-g GUID"),
            (vec!["pivy-agent", "-P", "1234"], "-P is not supported"),
            (vec!["pivy-agent", "-g", "f"], "even-length"),
            (vec!["pivy-tool", "generate", "9a"], "-a <ALGORITHM>"),
            (
                vec!["pivy-tool", "-P", "a", "-P", "b", "-P", "c", "list"],
                "at most two -P",
            ),
            (
                vec!["pivy-box", "key", "info", "-l", "20"],
                "only valid for box key generate",
            ),
            (vec!["pivy-ca", "revoke-serial"], "<HEX>"),
            (vec!["pivy-luks", "unlock", "/dev/x"], "2 values required"),
            (vec!["pivy-tool", "-:", "list"], "unexpected argument '-:'"),
        ] {
            let error = p(&argv).unwrap_err();
            assert!(error.contains(reason), "{argv:?}: {error}");
        }
    }
    #[test]
    fn trust_subcommands_parse() {
        assert_eq!(
            p(&["pivry", "agent", "enroll", "work", "-g", "0123", "--force"]),
            Ok(Dispatch::Trust(TrustCommand::Enroll {
                label: "work".into(),
                card: Some("0123".into()),
                force: true,
            }))
        );
        assert_eq!(
            p(&["pivry-agent", "forget", "work", "--revoked"]),
            Ok(Dispatch::Trust(TrustCommand::Forget {
                card: "work".into(),
                revoked: true,
            }))
        );
        assert!(
            p(&["pivy-agent", "forget", "work"])
                .unwrap_err()
                .contains("pivry agent")
        );
        let Ok(Dispatch::Command(PersonalityCommand::Tool(setup))) =
            p(&["pivry", "tool", "-g", "work", "setup", "--enroll", "work"])
        else {
            panic!("setup --enroll should parse");
        };
        assert_eq!(setup.options.guid.as_deref(), Some("work"));
        assert_eq!(setup.options.enroll.as_deref(), Some("work"));
        // Only argv[0] pivy-tool takes `-g` hex as whole bytes.
        let pivy = |argv: &[&str]| match p(argv) {
            Ok(Dispatch::Command(PersonalityCommand::Tool(tool))) => tool.options.pivy,
            other => panic!("{argv:?} should parse: {other:?}"),
        };
        assert!(pivy(&["pivy-tool", "-g", "012", "list"]));
        for argv in [&["pivry", "tool"][..], &["pivry-tool"]] {
            assert!(!pivy(&[argv, &["-g", "012", "list"]].concat()), "{argv:?}");
        }
        assert!(p(&["pivry", "tool", "list", "--enroll", "x"]).is_err());
    }
    #[test]
    fn strict_memory_is_global() {
        let globals = |args: &[&str]| {
            parse_with_globals(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>())
                .unwrap_or_else(|error| panic!("{args:?}: {error}"))
                .1
                .strict_memory
        };
        for argv in [
            vec!["pivry", "--strict-memory", "tool", "list"],
            vec!["pivry", "tool", "--strict-memory", "list"],
            vec!["pivry", "tool", "list", "--strict-memory"],
            vec!["pivy-tool", "--strict-memory", "-d", "list"],
            vec!["pivy-tool", "-d", "--strict-memory", "list"],
            vec!["pivy-box", "--strict-memory", "key", "info"],
            vec!["pivry", "--strict-memory", "agent", "status"],
            vec!["pivry", "agent", "run", "--strict-memory"],
            vec!["pivy-agent", "--strict-memory", "-g", "0011"],
        ] {
            assert!(globals(&argv), "{argv:?}");
        }
        assert!(!globals(&["pivry", "tool", "list"]));
        assert!(!globals(&["pivry", "agent", "status"]));
    }
    #[test]
    fn hierarchical_help_is_scoped() {
        let help = |args: &[&str]| match p(args) {
            Ok(Dispatch::Help(help)) => help,
            other => panic!("expected help for {args:?}, got {other:?}"),
        };
        let root = help(&["pivry", "--help"]);
        assert!(root.contains("tool") && root.contains("agent"));
        for flag in ["-h", "--help"] {
            let agent = help(&["pivy-agent", flag]);
            assert!(
                agent.contains("-g <HEX>") && !agent.contains("COMMAND"),
                "{agent}"
            );
            for hidden in ["-k", "-c", "-i", "-E", "-Z", "-z", "-P"] {
                assert!(
                    !agent.split_whitespace().any(|word| word == hidden),
                    "{agent}"
                );
            }
            for name in ["pivry-tool", "pivy-tool"] {
                for op in ["write-cert", "delete-cert"] {
                    let cert = help(&[name, op, flag]);
                    assert!(!cert.contains("-a <ALGORITHM>"), "{cert}");
                    if op == "delete-cert" {
                        assert!(
                            cert.contains("5.7+")
                                && cert.contains("private key")
                                && cert.contains("key deletion fails"),
                            "{cert}"
                        );
                    }
                }
            }
        }
        for name in ["box", "ca", "zfs", "luks"] {
            assert!(!root.split_whitespace().any(|word| word == name), "{root}");
            assert!(help(&["pivry", name, "--help"]).contains("not implemented"));
        }
        for args in [
            &["pivry", "tool", "--help"][..],
            &["pivry-tool", "-h"],
            &["pivy-tool", "--help"],
        ] {
            let overview = help(args);
            assert!(overview.contains("list") && overview.contains("sign"));
            for hidden in ["Boxing:", "box", "unbox", "box-info", "bench", "sgdebug"] {
                assert!(
                    !overview.split_whitespace().any(|word| word == hidden),
                    "{overview}"
                );
            }
        }
        assert!(help(&["pivry", "tool", "bench", "-h"]).contains("not implemented"));
        let tool = help(&["pivry", "tool"]);
        for executable in [
            "list",
            "pinfo",
            "change-pin",
            "change-puk",
            "init",
            "setup",
            "attest",
        ] {
            assert!(tool.contains(executable), "missing {executable}");
        }
        let list = help(&["pivry", "tool", "list", "-h"]);
        assert!(list.contains("-j") && list.contains("Output JSON"));
        assert!(!list.contains("-a <ALGORITHM>"));
        let attest = help(&["pivry", "tool", "attest", "-h"]);
        assert!(attest.contains("<SLOT>"));
        assert!(!attest.contains("-j"));
        // One nested unimplemented example protects parent/child option scoping.
        let box_kind = help(&["pivry", "box", "key"]);
        assert!(box_kind.contains("generate") && box_kind.contains("unlock"));
        assert!(!box_kind.contains("-l <BYTES>"));
        let box_generate = help(&["pivry", "box", "key", "generate", "-h"]);
        assert!(box_generate.contains("not implemented"));
        assert!(box_generate.contains("-l <BYTES>"));
    }
    #[test]
    fn all_operations_are_routed() {
        // Legacy options can appear before or after their subcommand.
        {
            for args in [
                vec!["pivy-tool", "-a", "eccp256", "generate", "9a"],
                vec!["pivy-tool", "generate", "-a", "eccp256", "9a"],
                vec!["pivy-ca", "-D", "cn=Ada", "sign-req", "req.pem"],
                vec!["pivy-zfs", "-t", "default", "unlock", "tank/data"],
                vec!["pivy-luks", "-s", "0x1000", "format", "/dev/test"],
                vec!["pivy-box", "-l", "32", "key", "generate", "template"],
                vec!["pivy-box", "key", "-l", "32", "generate", "template"],
                vec!["pivy-box", "key", "generate", "-l", "32", "template"],
            ] {
                assert!(
                    matches!(p(&args), Ok(Dispatch::Command(_))),
                    "{args:?}: {:?}",
                    p(&args)
                );
            }
        }
        {
            for argv in [
                vec!["/tmp/pivy-tool", "-dj", "list"],
                vec!["pivry", "tool", "-gABCD", "pubkey", "9a"],
                vec!["pivy-box", "key", "generate", "-l", "32", "template"],
                vec!["pivy-agent", "-g", "ABCD", "-C", "-C"],
                vec!["pivy-ca", "-D", "cn=Ada", "sign-req", "req.pem"],
                vec!["pivy-zfs", "zfs-create", "--", "tank/x"],
                vec!["pivy-luks", "-s", "4096", "format", "/dev/x"],
                vec!["pivry-luks", "format", "/dev/x"],
            ] {
                assert!(
                    matches!(p(&argv), Ok(Dispatch::Command(_))),
                    "{argv:?}: {:?}",
                    p(&argv)
                );
            }
        }
        // Executable commands are all covered; each unimplemented family has one
        // representative to guard top-level routing without mirroring clap.
        let tool_operations = [
            "list",
            "pinfo",
            "init",
            "setup",
            "change-pin",
            "change-puk",
            "attest",
        ];
        for name in tool_operations {
            let mut args = vec!["pivry", "tool", name];
            if name == "attest" {
                args.push("9a");
            }
            assert!(
                matches!(p(&args), Ok(Dispatch::Command(PersonalityCommand::Tool(_)))),
                "{args:?}: {:?}",
                p(&args)
            );
        }
        for (kind, names) in [
            ("tpl", &["show"][..]),
            ("key", &["generate"][..]),
            ("stream", &["decrypt"][..]),
            ("challenge", &["info"][..]),
        ] {
            for name in names {
                let mut args = vec!["pivry", "box", kind, name];
                if matches!(
                    (kind, *name),
                    ("tpl", "create" | "edit")
                        | ("key", "generate" | "lock" | "relock")
                        | ("stream", "encrypt")
                ) {
                    args.push("template");
                }
                assert!(
                    matches!(p(&args), Ok(Dispatch::Command(PersonalityCommand::Box(_)))),
                    "{args:?}: {:?}",
                    p(&args)
                );
            }
        }
        assert!(matches!(
            p(&["pivry", "ca", "sign-req"]),
            Ok(Dispatch::Command(PersonalityCommand::Ca(_)))
        ));
        assert!(matches!(
            p(&["pivry", "zfs", "unlock", "tank/data"]),
            Ok(Dispatch::Command(PersonalityCommand::Zfs(_)))
        ));
        assert!(matches!(
            p(&["pivry", "luks", "unlock", "/dev/test", "mapper"]),
            Ok(Dispatch::Command(PersonalityCommand::Luks(_)))
        ));
    }
}
