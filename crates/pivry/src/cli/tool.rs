// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use super::*;
use clap::parser::ValueSource;

/// A secret given in argv (`-P`, `-K`, `set-admin`'s key), which `Debug`
/// leaves out.
#[derive(Clone, PartialEq, Eq)]
pub struct ArgSecret(pub String);

impl std::fmt::Debug for ArgSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ArgSecret(..)")
    }
}

impl std::ops::Deref for ArgSecret {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ToolOptions {
    pub debug: u8,
    pub json: bool,
    pub parseable: bool,
    /// `-g`: an enrolled label or a hex GUID prefix, resolved at run time.
    pub guid: Option<String>,
    /// `pivy-tool`: a `-g` GUID prefix is whole bytes, as pivy parses it,
    /// and failures exit with pivy's codes.
    pub pivy: bool,
    pub pins: Vec<ArgSecret>,
    pub algorithm: Option<String>,
    pub force: bool,
    pub admin_key: Option<ArgSecret>,
    pub public_key: Option<String>,
    pub common_name: Option<String>,
    pub touch_policy: Option<pivry::TouchPolicy>,
    pub pin_policy: Option<pivry::PinPolicy>,
    pub upn: Option<String>,
    pub no_save_admin: bool,
    pub all_retired: bool,
    pub admin_algorithm: Option<pivry::ManagementAlgorithm>,
    pub new_admin_algorithm: Option<pivry::ManagementAlgorithm>,
    pub principal: Option<String>,
    pub definitions: Vec<String>,
    pub template: Option<String>,
    /// `setup --enroll LABEL`.
    pub enroll: Option<String>,
}
impl ToolOptions {
    /// What messages start with: the program name, as pivy's do.
    pub fn program(&self) -> &'static str {
        if self.pivy { "pivy-tool" } else { "pivry tool" }
    }
}

/// Each variant's doc comment is its help text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, strum::IntoStaticStr, strum::EnumMessage)]
#[strum(serialize_all = "kebab-case")]
pub enum ToolOperation {
    /// List available PIV tokens
    List,
    /// Show the card's printed info
    Pinfo,
    /// Output a slot's SSH public key
    Pubkey,
    /// Output a slot's PEM certificate
    Cert,
    /// Print pivry's version
    Version,
    /// Write GUID and card capabilities
    Init,
    /// Initialize and configure a new YubiKey
    Setup,
    /// Generate a private key and self-signed certificate
    Generate,
    /// Import an SSH private key from stdin
    Import,
    /// Replace a slot's certificate from DER or PEM on stdin
    WriteCert,
    /// Generate a certificate signing request
    ReqCert,
    /// Clear the certificate and try to delete the private key on YubiKey 5.7+
    DeleteCert,
    /// Change the PIV PIN
    ChangePin,
    /// Change the PIV PUK
    ChangePuk,
    /// Reset the PIN with the PUK
    ResetPin,
    /// Factory reset a locked YubiKey PIV applet
    FactoryReset,
    /// Set the admin key
    SetAdmin,
    /// Regenerate the key history object
    UpdateKeyhist,
    /// Sign data from stdin
    Sign,
    /// Perform ECDH with a public key from stdin
    Ecdh,
    /// Verify a slot against a public key from stdin
    Auth,
    /// Output a YubiKey slot's attestation chain
    Attest,
    /// Encrypt stdin with an ECDH box
    Box,
    /// Decrypt an ECDH box from stdin
    Unbox,
    /// Show ECDH box metadata
    BoxInfo,
    /// Benchmark a slot's signing operation
    Bench,
    /// Show smartcard debug information
    Sgdebug,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolCommand {
    pub options: ToolOptions,
    pub operation: ToolOperation,
    /// The slot operand; clap requires it where the operation takes one.
    pub slot: Option<pivry::Slot>,
    /// `set-admin`'s new key.
    pub new_key: Option<ArgSecret>,
    /// `pivy-tool` registers every flag on every operation, and some
    /// operations fail at run time on a flag they do not take. `pivry tool`
    /// rejects those flags in clap instead.
    pub pivy_unsupported: Option<&'static str>,
}

enum Operand {
    Bare,
    Slot,
    MaybeSlot,
    NewKey,
}

/// What `pivy-tool` does with a flag outside an operation's own.
enum Stray {
    Ignore,
    /// Fail at run time with this message.
    Reject(&'static str),
    /// Fail at run time on these flags only.
    RejectSome(&'static str, &'static str),
    /// Not registered: a usage error, as under `pivry tool`.
    Unregistered,
}

struct Op {
    op: ToolOperation,
    /// The flag ids this operation takes, the only ones `pivry tool` registers.
    flags: &'static str,
    operand: Operand,
    stray: Stray,
}
const fn op(op: ToolOperation, flags: &'static str, operand: Operand) -> Op {
    Op {
        op,
        flags,
        operand,
        stray: Stray::Ignore,
    }
}
impl Op {
    const fn stray(self, stray: Stray) -> Self {
        Self { stray, ..self }
    }
    fn name(&self) -> &'static str {
        self.op.into()
    }
    fn about(&self) -> &'static str {
        strum::EnumMessage::get_documentation(&self.op).unwrap_or_default()
    }
}

/// Every flag id, in help order.
const IDS: &str = "d j p g P a f K k n t i u R X A N r D T";
const CHANGE: &str = "d g P";
const SIGN: &str = "d g P f a";
const CERT: &str = "d g P K A";

use {Operand as O, Stray as S, ToolOperation as T};
/// Executable operations grouped by help heading.
const OPS: [(&str, &[Op]); 3] = [
    (
        "Information",
        &[
            op(T::List, "d g j p X", O::Bare).stray(S::RejectSome("P", "-P is not used by list")),
            op(T::Pinfo, "d g P", O::Bare)
                .stray(S::RejectSome("j p", "-j and -p are not supported by pinfo")),
            op(T::Pubkey, "d g", O::Slot),
            op(T::Cert, "d g", O::Slot),
            op(T::Version, "", O::Bare),
            op(T::Attest, "d g", O::Slot),
        ],
    ),
    (
        "Configuration",
        &[
            op(T::Init, "d g K A D", O::Bare).stray(S::Reject("unsupported option for init")),
            op(T::Setup, "d g P f K n R A N D", O::Bare)
                .stray(S::Reject("unsupported option for setup")),
            op(T::Generate, "d g P a f K n t i A D", O::Slot).stray(S::RejectSome(
                "u r T",
                "generate does not yet support UPN, Kerberos principal, or custom templates",
            )),
            op(T::Import, "d g P f K n t i A D", O::Slot).stray(S::RejectSome(
                "a u r T",
                "import does not yet support algorithm override, UPN, Kerberos principal, \
                     or custom templates",
            )),
            op(T::WriteCert, CERT, O::Slot),
            op(T::ReqCert, "d g P f n", O::Slot).stray(S::RejectSome(
                "a u r T t i D",
                "req-cert supports only the existing certificate key and -n name",
            )),
            op(T::DeleteCert, CERT, O::Slot),
            op(T::ChangePin, CHANGE, O::Bare).stray(S::Unregistered),
            op(T::ChangePuk, CHANGE, O::Bare).stray(S::Unregistered),
            op(T::ResetPin, CHANGE, O::Bare).stray(S::Unregistered),
            op(T::FactoryReset, "d g", O::Bare)
                .stray(S::Reject("unsupported option for factory-reset")),
            op(T::SetAdmin, "d g P K t R A N", O::NewKey)
                .stray(S::Reject("unsupported option for set-admin")),
            op(T::UpdateKeyhist, CERT, O::Bare),
        ],
    ),
    (
        "Signing",
        &[
            op(T::Sign, SIGN, O::Slot),
            op(T::Ecdh, SIGN, O::Slot),
            op(T::Auth, SIGN, O::Slot),
        ],
    ),
];

const PARSE_ONLY: &[Op] = &[
    op(T::Sgdebug, "d g P f K A", O::Bare),
    op(T::Bench, SIGN, O::Slot),
    op(T::Box, "d g P f k", O::MaybeSlot),
    op(T::Unbox, "d P f", O::Bare),
    op(T::BoxInfo, "d", O::Bare),
];

fn ops() -> impl Iterator<Item = &'static Op> {
    OPS.iter().flat_map(|(_, ops)| ops.iter()).chain(PARSE_ONLY)
}
fn has(ids: &str, id: &str) -> bool {
    ids.split_whitespace().any(|i| i == id)
}

fn tool_arg(id: &str) -> Arg {
    match id {
        "d" => count(
            "d",
            'd',
            "Increase logging verbosity (TRACE shows redacted APDUs)",
        ),
        "j" => flag("j", 'j', "Output JSON"),
        "p" => flag("p", 'p', "Generate parseable output"),
        "g" => option(
            "g",
            'g',
            "CARD",
            "Select a PIV token by enrolled label, or GUID or prefix",
        ),
        "P" => repeat("P", 'P', "PIN", "PIN or PUK (repeat for new code)"),
        "a" => option(
            "a",
            'a',
            "ALGORITHM",
            "Choose or override the slot key algorithm",
        ),
        "f" => flag("f", 'f', "Try the PIN even with one attempt remaining"),
        "K" => option("K", 'K', "KEY", "Admin authentication key (hex or @file)"),
        "k" => option(
            "k",
            'k',
            "PUBKEY",
            "Use an SSH public key instead of a slot",
        ),
        "n" => option("n", 'n', "NAME", "Certificate common name"),
        "t" => option("t", 't', "POLICY", "Touch policy: never, always, or cached"),
        "i" => option("i", 'i', "POLICY", "PIN policy: never, always, or once"),
        "u" => option("u", 'u', "UPN", "Certificate user principal name"),
        "R" => flag("R", 'R', "Do not save admin key in printed info"),
        "X" => flag("X", 'X', "Enumerate all retired key slots"),
        "A" => option("A", 'A', "ALGORITHM", "Current admin key algorithm"),
        "N" => option("N", 'N', "ALGORITHM", "New admin key algorithm"),
        "r" => option("r", 'r', "PRINCIPAL", "Certificate Kerberos principal"),
        "D" => repeat("D", 'D', "KEY=VALUE", "Define a certificate parameter"),
        "T" => option("T", 'T', "TEMPLATE", "Certificate template"),
        _ => unreachable!("{id} is in IDS"),
    }
}
/// A leaf with its own flags, plus (for `pivy-tool`) every other flag hidden.
fn leaf(op: &Op, pivy: bool) -> Command {
    let mut leaf = Command::new(op.name()).about(op.about());
    if op.op == ToolOperation::DeleteCert {
        leaf = leaf.about(
            "Clear the slot's certificate. On YubiKey firmware 5.7+, first try to delete the \
             private key. Clearing the certificate can succeed even if key deletion fails.",
        );
    }
    let all = pivy && !matches!(op.stray, Stray::Unregistered);
    for id in IDS.split_whitespace() {
        let own = has(op.flags, id);
        if !own && !all {
            continue;
        }
        let mut arg = tool_arg(id)
            .hide(!own)
            .required(op.op == ToolOperation::Generate && id == "a");
        if op.op == ToolOperation::SetAdmin && id == "P" {
            arg = arg.help("PIN for protected Printed Information");
        } else if op.op == ToolOperation::SetAdmin && id == "t" {
            arg = arg.help("Management key touch policy: never or always");
        }
        leaf = leaf.arg(arg);
    }
    if op.op == ToolOperation::Setup {
        leaf = leaf.arg(
            Arg::new("enroll")
                .long("enroll")
                .value_name("LABEL")
                .help("Enroll the card in known_cards as LABEL"),
        );
    }
    let slot = || {
        operands()
            .value_name("SLOT")
            .value_parser(clap::value_parser!(pivry::Slot))
    };
    match op.operand {
        Operand::Bare => leaf,
        Operand::Slot => leaf.arg(slot().num_args(1).required(true).help("PIV key slot")),
        Operand::MaybeSlot => leaf.arg(
            slot()
                .num_args(0..=1)
                .help("Key slot (defaults to key management)"),
        ),
        Operand::NewKey => leaf.arg(
            operands()
                .num_args(1)
                .required(true)
                .value_name("KEY")
                .help("New admin key: hex, @file, default, or random"),
        ),
    }
}
/// `pivry tool`, or with `pivy`, the getopt-compatible `pivy-tool`.
pub(super) fn command(pivy: bool) -> Command {
    // Clap supports one heading for all subcommands. Render only this command's
    // overview from the same operation list; leaf help remains clap-generated.
    let mut help = String::from("{about-with-newline}\n{usage-heading} {usage}\n\n");
    let mut command = Command::new("tool")
        .about("PIV token administration")
        .arg_required_else_help(true);
    for (heading, ops) in OPS {
        help.push_str(heading);
        help.push_str(":\n");
        for op in ops {
            help.push_str(&format!("  {:<16}{}\n", op.name(), op.about()));
            command = command.subcommand(leaf(op, pivy));
        }
        help.push('\n');
    }
    help.push_str("Options:\n{options}");
    command.help_template(help).subcommands(
        PARSE_ONLY
            .iter()
            .map(|op| unimplemented_command(leaf(op, pivy))),
    )
}
pub(super) fn parse(m: &ArgMatches, pivy: bool) -> Result<PersonalityCommand, String> {
    let (name, m) = m
        .subcommand()
        .ok_or_else(|| "missing tool operation".to_string())?;
    let op = ops()
        .find(|op| op.name() == name)
        .ok_or_else(|| format!("unknown tool operation {name}"))?;
    // A leaf registers only some ids; read the others as absent.
    let get = |id: &str| m.try_get_one::<String>(id).ok().flatten().cloned();
    // `pivy-tool` ignores the value of a flag outside the operation's own.
    let own = |id: &str| get(id).filter(|_| has(op.flags, id));
    let yes = |id: &str| m.try_get_one::<bool>(id).ok().flatten() == Some(&true);
    let given = |id: &str| {
        m.try_contains_id(id).is_ok() && m.value_source(id) == Some(ValueSource::CommandLine)
    };
    let many = |id: &str| -> Vec<String> {
        let values = m.try_get_many::<String>(id).ok().flatten();
        values.map(|v| v.cloned().collect()).unwrap_or_default()
    };
    let pins: Vec<_> = many("P").into_iter().map(ArgSecret).collect();
    if pins.len() > 2 {
        return Err("at most two -P options are supported".into());
    }
    let options = ToolOptions {
        debug: m
            .try_get_one::<u8>("d")
            .ok()
            .flatten()
            .copied()
            .unwrap_or(0),
        json: yes("j"),
        parseable: yes("p"),
        guid: get("g"),
        pivy,
        pins,
        algorithm: get("a"),
        force: has(op.flags, "f") && yes("f"),
        admin_key: own("K").map(ArgSecret),
        public_key: get("k"),
        common_name: get("n"),
        touch_policy: policy(get("t"), "-t requires never, always, or cached")?,
        pin_policy: policy(get("i"), "-i requires never, always, or once")?,
        upn: get("u"),
        no_save_admin: yes("R"),
        all_retired: has(op.flags, "X") && yes("X"),
        admin_algorithm: own("A").as_deref().map(algorithm).transpose()?,
        new_admin_algorithm: own("N").as_deref().map(algorithm).transpose()?,
        principal: get("r"),
        definitions: many("D")
            .iter()
            .map(|v| defined(v))
            .collect::<Result<_, _>>()?,
        template: get("T"),
        enroll: get("enroll"),
    };
    let pivy_unsupported = match op.stray {
        Stray::Reject(message) => IDS
            .split_whitespace()
            .any(|id| !has(op.flags, id) && given(id))
            .then_some(message),
        Stray::RejectSome(ids, message) => ids.split_whitespace().any(given).then_some(message),
        Stray::Ignore | Stray::Unregistered => None,
    };
    Ok(PersonalityCommand::Tool(ToolCommand {
        options,
        operation: op.op,
        // The operand is a `Slot`, or for `set-admin`, a `String`.
        slot: m.try_get_one("args").ok().flatten().copied(),
        new_key: get("args").map(ArgSecret),
        pivy_unsupported,
    }))
}
fn algorithm(name: &str) -> Result<pivry::ManagementAlgorithm, String> {
    use pivry::ManagementAlgorithm::*;
    match name.to_ascii_lowercase().as_str() {
        "3des" | "tdes" => Ok(TripleDes),
        "aes128" | "aes-128" => Ok(Aes128),
        "aes192" | "aes-192" => Ok(Aes192),
        "aes256" | "aes-256" => Ok(Aes256),
        _ => Err("-A and -N require 3des, aes128, aes192, or aes256".into()),
    }
}
/// A `-t` or `-i` value, in any case; leaving it out is `default`.
fn policy<P: std::str::FromStr>(value: Option<String>, error: &str) -> Result<Option<P>, String> {
    match value.map(|v| v.to_ascii_lowercase()).as_deref() {
        None => Ok(None),
        Some("default") => Err(error.into()),
        Some(v) => v.parse().map(Some).map_err(|_| error.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `exe op [operand] -id [value]`, with values every validator accepts.
    fn parse(exe: &[&str], op: &str, id: &str) -> Result<ToolCommand, String> {
        let mut argv: Vec<String> = exe.iter().chain([&op]).map(|s| s.to_string()).collect();
        match op {
            "pubkey" | "cert" | "generate" | "import" | "write-cert" | "req-cert"
            | "delete-cert" | "sign" | "ecdh" | "auth" | "attest" | "bench" => {
                argv.push("9a".into())
            }
            "set-admin" => argv.push("random".into()),
            _ => {}
        }
        if op == "generate" && id != "a" {
            argv.extend(["-a".into(), "eccp256".into()]);
        }
        argv.push(format!("-{id}"));
        if !"djpfRX".contains(id) {
            let value = match id {
                "P" => "1234",
                "t" | "i" => "never",
                "D" => "lifetime=1d",
                "a" => "eccp256",
                "A" | "N" => "aes128",
                _ => "x",
            };
            argv.push(value.into());
        }
        match super::super::parse(&argv)? {
            Dispatch::Command(PersonalityCommand::Tool(tool)) => Ok(tool),
            other => panic!("{argv:?}: {other:?}"),
        }
    }

    /// Check every operation's route and the legacy exceptions to accepting
    /// stray flags. The rejected flags come from the module checks this parser
    /// replaced; one representative suffices where an operation rejects all
    /// stray flags.
    #[test]
    fn pivy_tool_preserves_legacy_flag_handling() {
        let refused = [
            ("list", "P"),
            ("pinfo", "j p"),
            ("init", "P"),
            ("setup", "j"),
            ("set-admin", "j"),
            ("factory-reset", "P"),
            ("generate", "u r T"),
            ("import", "a u r T"),
            ("req-cert", "a u r T t i D"),
        ];
        let names = "list pinfo pubkey cert version init setup generate import write-cert \
            req-cert delete-cert change-pin change-puk reset-pin factory-reset set-admin \
            update-keyhist sign ecdh auth attest box unbox box-info bench sgdebug";
        assert_eq!(ops().count(), names.split_whitespace().count());
        for op in names.split_whitespace() {
            let parsed =
                parse(&["pivy-tool"], op, "d").unwrap_or_else(|error| panic!("{op} -d: {error}"));
            assert_eq!(parsed.pivy_unsupported, None, "{op} -d");
        }
        for (op, ids) in refused {
            for id in ids.split_whitespace() {
                let parsed = parse(&["pivy-tool"], op, id)
                    .unwrap_or_else(|error| panic!("{op} -{id}: {error}"));
                assert!(parsed.pivy_unsupported.is_some(), "{op} -{id}");
            }
        }
        for (op, id) in [
            ("list", "K"),
            ("sign", "T"),
            ("write-cert", "a"),
            ("delete-cert", "a"),
        ] {
            let parsed =
                parse(&["pivy-tool"], op, id).unwrap_or_else(|error| panic!("{op} -{id}: {error}"));
            assert_eq!(parsed.pivy_unsupported, None, "{op} -{id}");
        }
        for op in ["change-pin", "change-puk", "reset-pin"] {
            let error = parse(&["pivy-tool"], op, "K").unwrap_err();
            assert!(error.contains("unexpected argument"), "{op} -K: {error}");
        }
    }

    #[test]
    fn only_list_scans_all_retired_slots_on_request() {
        for op in ops() {
            let result = parse(&["pivry", "tool"], op.name(), "X");
            if op.op == T::List {
                assert!(result.unwrap().options.all_retired);
            } else {
                let error = result.unwrap_err();
                assert!(
                    error.contains("unexpected argument '-X'"),
                    "{}: {error}",
                    op.name()
                );
            }
        }
    }

    #[test]
    fn unused_certificate_flags_are_legacy_only() {
        for (op, ids) in [
            ("write-cert", "X f"),
            ("delete-cert", "X f"),
            ("update-keyhist", "X f"),
            ("req-cert", "X K A"),
        ] {
            for id in ids.split_whitespace() {
                let error = parse(&["pivry-tool"], op, id).unwrap_err();
                assert!(error.contains("unexpected argument"), "{op} -{id}: {error}");
                let legacy = parse(&["pivy-tool"], op, id).unwrap();
                assert_eq!(legacy.pivy_unsupported, None);
                assert!(!legacy.options.force && !legacy.options.all_retired);
                assert!(legacy.options.admin_key.is_none());
                assert!(legacy.options.admin_algorithm.is_none());
            }
        }
        assert!(
            parse(&["pivry-tool"], "req-cert", "f")
                .unwrap()
                .options
                .force
        );
    }

    #[test]
    fn values_parse_in_any_case() {
        let policy = |v: &str| policy::<pivry::PinPolicy>(Some(v.into()), "bad");
        assert_eq!(policy("ONCE"), Ok(Some(pivry::PinPolicy::Once)));
        for bad in ["default", "cached", ""] {
            assert_eq!(policy(bad), Err("bad".into()));
        }
        let aes = Ok(pivry::ManagementAlgorithm::Aes192);
        assert_eq!(algorithm("AES-192"), aes);
        assert!(algorithm("des").unwrap_err().contains("-A and -N"));
        // pivy-tool does not read a flag the operation does not take.
        let sign = ["pivy-tool", "sign", "9a", "-A", "des"].map(String::from);
        assert!(super::super::parse(&sign).is_ok());
    }

    #[test]
    fn pivry_tool_scopes_flags_to_operations() {
        for (op, accepted, rejected) in [
            ("list", "j", "K"),
            ("pubkey", "g", "j"),
            ("generate", "a", "j"),
            ("write-cert", "A", "a"),
            ("delete-cert", "A", "a"),
            ("change-pin", "P", "K"),
            ("box", "k", "j"),
        ] {
            let parsed = parse(&["pivry", "tool"], op, accepted)
                .unwrap_or_else(|error| panic!("{op} -{accepted}: {error}"));
            assert_eq!(parsed.pivy_unsupported, None, "{op} -{accepted}");
            let error = parse(&["pivry", "tool"], op, rejected).unwrap_err();
            assert!(
                error.contains("unexpected argument"),
                "{op} -{rejected}: {error}"
            );
        }
        // Flags before the operation are moved after it, then checked.
        let prefix =
            super::super::parse(&["pivry", "tool", "-j", "pubkey", "9a"].map(String::from));
        assert!(prefix.unwrap_err().contains("unexpected argument '-j'"));
    }
}
