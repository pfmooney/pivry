// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Agent startup and shell output.

use crate::cli;
use pivry::Arena;

/// Stops the agent on the first SIGHUP, SIGINT or SIGTERM.
#[cfg(unix)]
struct SignalStop {
    stop: pivry::agent::socket::Stopper,
    handle: signal_hook::iterator::Handle,
    thread: Option<std::thread::JoinHandle<()>>,
}

#[cfg(unix)]
impl Drop for SignalStop {
    fn drop(&mut self) {
        self.handle.close();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(unix)]
fn shutdown_on_signal() -> Result<SignalStop, Box<dyn std::error::Error>> {
    use signal_hook::{
        consts::signal::{SIGHUP, SIGINT, SIGTERM},
        iterator::Signals,
    };
    let stop = pivry::agent::socket::Stopper::new();
    let mut signals = Signals::new([SIGHUP, SIGINT, SIGTERM])?;
    let handle = signals.handle();
    let stopper = stop.clone();
    crate::secure_input::shutdown_owned();
    let thread = std::thread::Builder::new()
        .name("pivry-signals".into())
        .spawn(move || {
            if signals.forever().next().is_some() {
                crate::secure_input::restore_on_shutdown();
                stopper.stop();
            }
        })?;
    Ok(SignalStop {
        stop,
        handle,
        thread: Some(thread),
    })
}

/// `pivry agent run`: serve enrolled cards under `agent.toml`.
#[cfg(unix)]
pub fn run(arena: &Arena, args: cli::RunAgent) -> Result<(), Box<dyn std::error::Error>> {
    use pivry::{
        Agent, AgentConfig,
        agent::{Managed, config::RunFlags, watch_readers},
        card::{NoCard, PcscSource},
    };
    let output = !args.foreground || args.socket.is_none();
    let config = AgentConfig {
        card_probes: Some(PROBES),
        prompts: prompt_provider()?,
        ..AgentConfig::default()
    };
    if args.no_card {
        tracing::info!(no_card = true, "starting agent server");
        return serve(Agent::new(arena, NoCard, config), args.socket, output);
    }
    let flags = RunFlags {
        cards: args.cards,
        no_pin_cache: args.no_pin_cache,
    };
    let path = args.config.as_deref().map(std::path::Path::new);
    let paths = crate::paths(path).map_err(|failure| failure.message)?;
    let explicit = path.is_some();
    let managed = Managed::load(&paths.config_file, explicit, &paths.known_cards, flags)?;
    tracing::info!("starting PIV agent for enrolled cards");
    let cards = arena.clone();
    let open = move |guid| PcscSource::card(&cards, guid);
    let agent = Agent::serving(arena, managed, open, config);
    watch_readers(arena, agent.reader_sink())?;
    serve(agent, args.socket, output)
}

#[cfg(unix)]
const PROBES: pivry::agent::CardProbes = pivry::agent::CardProbes {
    with_cached_pin: std::time::Duration::from_secs(30),
    without_cached_pin: std::time::Duration::from_secs(120),
    card_auth_max_age: std::time::Duration::from_secs(600),
};

#[cfg(unix)]
fn agent_config(
    options: &cli::AgentOptions,
) -> Result<pivry::AgentConfig, Box<dyn std::error::Error>> {
    use pivry::{AgentConfig, CardPolicy, ConfirmationMode, PinCacheMode, SlotFilter};
    if options.any_zone || !options.zones.is_empty() {
        return Err("agent zone policy (-Z/-z) is not implemented".into());
    }
    if options.fingerprint_hash.is_some() || options.log_commands {
        return Err("agent fingerprint/command-logging options are not implemented".into());
    }
    if options.csh {
        return Err("agent -c shell output is not implemented".into());
    }
    let card_auth = options
        .card_auth_key
        .as_deref()
        .map(|key| {
            pivry::ssh::public_key_blob(key)
                .map_err(|_| "agent -K requires a supported SSH public key")
        })
        .transpose()?;
    let mut slots = SlotFilter::default();
    for spec in &options.slot_filters {
        slots
            .apply(spec)
            .map_err(|error| format!("agent -S: {error}"))?;
    }
    // pivy's flags as one card policy.
    let policy = CardPolicy {
        slots,
        confirm: match options.confirm {
            0 => ConfirmationMode::Never,
            1 => ConfirmationMode::Cached,
            _ => ConfirmationMode::Always,
        },
        pin_cache: match options.no_pin_cache {
            true => PinCacheMode::Disabled,
            false => PinCacheMode::Enabled,
        },
        allow_9d: options.allow_9d,
    };
    Ok(AgentConfig {
        max_clients: AgentConfig::default().max_clients,
        policy,
        uids: uid_policy(options.any_uid, &options.users)?,
        card_auth,
        card_probes: Some(PROBES),
        prompts: prompt_provider()?,
    })
}

/// `pivy-agent`: one card from `-g`, pivy's flags, no config files.
#[cfg(unix)]
pub fn serve_legacy(
    arena: &Arena,
    command: cli::AgentCommand,
) -> Result<(), Box<dyn std::error::Error>> {
    use pivry::card::{PcscSource, Selector};
    let options = command.options;
    if !command.command.is_empty() {
        return Err("agent command execution is not implemented".into());
    }
    if options.kill {
        return Err("agent -k is not implemented".into());
    }
    let config = agent_config(&options)?;
    let source = PcscSource::new(arena, Selector::new(options.guid))
        .map_err(|error| format!("invalid GUID: {error}"))?;
    tracing::info!(confirmation = options.confirm, "starting PIV agent");
    let output = options.sh || options.bind_address.is_none() || !options.foreground;
    let agent = pivry::Agent::new(arena, source, config);
    serve(agent, options.bind_address, output)
}

/// Serve at `socket`, or a new private one; `output` prints the shell
/// variables once the socket is ready.
#[cfg(unix)]
fn serve(
    agent: pivry::Agent,
    socket: Option<String>,
    output: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    use pivry::agent::socket;
    let tempdir = match socket {
        None => Some(tempfile::Builder::new().prefix("ssh-").tempdir()?),
        Some(_) => None,
    };
    let socket = match (socket, &tempdir) {
        (Some(path), _) if !path.is_empty() => std::path::PathBuf::from(path),
        (Some(_), _) => return Err("agent -a requires a socket path".into()),
        (None, dir) => (dir.as_ref().unwrap().path()).join(format!("agent.{}", std::process::id())),
    };
    let stop = shutdown_on_signal()?;
    let socket_text = socket
        .to_str()
        .ok_or("socket path must be valid UTF-8 for shell output")?;
    socket::serve_until_ready(&socket, agent, &stop.stop, || {
        if output {
            println!(
                "SSH_AUTH_SOCK={}; export SSH_AUTH_SOCK;\nSSH_AGENT_PID={}; export SSH_AGENT_PID;",
                sh_quote(socket_text),
                std::process::id()
            );
        }
    })?;
    tracing::info!("PIV agent stopped");
    Ok(())
}

#[cfg(unix)]
fn prompt_provider()
-> Result<std::sync::Arc<dyn pivry::prompt::PromptProvider>, Box<dyn std::error::Error>> {
    use crate::prompt::{PromptThread, TtyPrompts};
    let prompts = PromptThread::spawn(TtyPrompts::from_env())?;
    Ok(std::sync::Arc::new(prompts))
}

/// Root and the agent's own UID, plus `users`; or any UID.
#[cfg(unix)]
fn uid_policy(any: bool, users: &[String]) -> Result<pivry::agent::UidPolicy, String> {
    use pivry::agent::UidPolicy;
    let mut policy = UidPolicy::default();
    for user in users {
        policy.allow(user_uid(user).ok_or_else(|| format!("agent -u: user '{user}' not found"))?);
    }
    Ok(if any { UidPolicy::any() } else { policy })
}

#[cfg(unix)]
fn user_uid(name: &str) -> Option<u32> {
    let name = std::ffi::CString::new(name).ok()?;
    // SAFETY: `passwd` is plain C data, for which all-zero is valid.
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut strings = vec![0; 16 * 1024];
    let mut found = std::ptr::null_mut();
    // SAFETY: `name` is NUL-terminated; `entry`, `strings` (for its stated
    // length) and `found` are valid for writes for the call.
    let status = unsafe {
        libc::getpwnam_r(
            name.as_ptr(),
            &mut entry,
            strings.as_mut_ptr(),
            strings.len(),
            &mut found,
        )
    };
    (status == 0 && !found.is_null()).then_some(entry.pw_uid)
}

#[cfg(unix)]
fn sh_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::cli::{Dispatch, PersonalityCommand};

    #[test]
    fn shell_output_quotes_socket_paths() {
        assert_eq!(sh_quote("/tmp/a b'c;$(x)"), "'/tmp/a b'\\''c;$(x)'");
    }

    #[test]
    fn unsupported_agent_options_keep_their_diagnostics() {
        for (args, message) in [
            (&["-k"][..], "agent -k"),
            (&["-c"], "agent -c"),
            (&["-i"], "command-logging"),
            (&["-E", "sha256"], "fingerprint"),
            (&["-Z"], "zone policy"),
            (&["-z", "global"], "zone policy"),
            (&["echo", "hello"], "command execution"),
        ] {
            let argv = ["pivy-agent", "-g", "0102"]
                .iter()
                .chain(args)
                .map(|s| s.to_string())
                .collect::<Vec<_>>();
            let Ok(Dispatch::Command(PersonalityCommand::Agent(command))) = cli::parse(&argv)
            else {
                panic!("agent options should parse: {args:?}");
            };
            let error = serve_legacy(&Arena::new().unwrap(), command).unwrap_err();
            assert!(error.to_string().contains(message), "{args:?}: {error}");
        }
    }

    #[test]
    fn invalid_agent_policy_is_rejected_before_startup() {
        {
            assert_eq!(user_uid("root"), Some(0));
            assert!(uid_policy(false, &["root".into()]).is_ok());
            assert!(uid_policy(true, &["no such user".into()]).is_err());
        }
        for (option, value) in [("-K", "00"), ("-u", "no such user")] {
            let argv = [
                "pivy-agent",
                "-g",
                "0102",
                option,
                value,
                "-a",
                "/tmp/unused",
            ]
            .map(str::to_owned);
            let Ok(Dispatch::Command(PersonalityCommand::Agent(command))) = cli::parse(&argv)
            else {
                panic!("agent options should parse");
            };
            assert!(
                serve_legacy(&Arena::new().unwrap(), command)
                    .unwrap_err()
                    .to_string()
                    .contains(option)
            );
        }
    }
}

#[cfg(not(unix))]
pub fn serve_legacy(_: &Arena, _: cli::AgentCommand) -> Result<(), Box<dyn std::error::Error>> {
    Err("Unix sockets are required for agent mode".into())
}

#[cfg(not(unix))]
pub fn run(_: &Arena, _: cli::RunAgent) -> Result<(), Box<dyn std::error::Error>> {
    Err("Unix sockets are required for agent mode".into())
}
