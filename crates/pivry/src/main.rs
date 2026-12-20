// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use pivry_cli::{
    agent,
    cli::{self, Dispatch, PersonalityCommand, TrustCommand},
    error::ExitStatus,
};
use std::process::ExitCode;

fn main() -> ExitCode {
    ExitCode::from(run() as u8)
}

fn run() -> ExitStatus {
    // An ignored SIGCHLD survives exec and would auto-reap prompt helpers,
    // so `try_wait` fails with ECHILD and their PIDs can be reused under us.
    // SAFETY: SIG_DFL is a valid disposition; no other threads exist yet.
    unsafe { libc::signal(libc::SIGCHLD, libc::SIG_DFL) };
    let argv: Vec<String> = match std::env::args_os().map(|arg| arg.into_string()).collect() {
        Ok(argv) => argv,
        Err(_) => {
            eprintln!("pivry: arguments must be valid UTF-8");
            return ExitStatus::Usage;
        }
    };
    let parsed = cli::parse_with_globals(&argv);
    if let Ok((ref dispatch, _)) = parsed
        && let Err(error) = pivry_cli::logging::init(dispatch)
    {
        eprintln!("pivry: {error}");
        return ExitStatus::Usage;
    }
    let strict = parsed.as_ref().is_ok_and(|(_, g)| g.strict_memory);
    if let Err(error) = disable_core_dumps() {
        if strict {
            eprintln!("pivry: secure memory: disabling core dumps: {error}");
            return ExitStatus::Failure;
        }
        eprintln!("pivry: warning: could not disable core dumps: {error}");
    }
    // Control requests stay inspectable until the agent has read their
    // executable (`control = "pivry"`); forget and revoke hold no secret.
    let late = matches!(
        parsed,
        Ok((
            Dispatch::Control(_)
                | Dispatch::Trust(TrustCommand::Forget { .. } | TrustCommand::Revoke { .. }),
            _
        ))
    );
    if !late && let Err(error) = harden(strict) {
        eprintln!("pivry: {error}");
        return ExitStatus::Failure;
    }
    // All secrets live here. Without --strict-memory, unprotected chunks are
    // used with a warning; with it, they are allocation errors.
    let arena = if strict {
        pivry::Arena::strict()
    } else {
        pivry::Arena::new()
    };
    let arena = match arena {
        Ok(arena) => arena,
        Err(error) => {
            eprintln!("pivry: secure memory: {error}");
            return ExitStatus::Failure;
        }
    };
    tracing::debug!(protection = ?arena.protection(), "secure memory arena mapped");
    match parsed.map(|(dispatch, _)| dispatch) {
        Ok(Dispatch::Help(help)) => {
            print!("{help}");
            ExitStatus::Success
        }
        Ok(Dispatch::Run(args)) => {
            if let Err(error) = agent::run(&arena, args) {
                eprintln!("pivry agent: {error}");
                return ExitStatus::Failure;
            }
            ExitStatus::Success
        }
        #[cfg(unix)]
        Ok(Dispatch::Control(command)) => {
            match pivry_cli::control::run(&arena, &command, || Ok(harden(strict)?)) {
                Ok(()) => ExitStatus::Success,
                Err(failure) => {
                    eprintln!("pivry agent: {}", failure.message);
                    ExitStatus::Failure
                }
            }
        }
        Ok(Dispatch::Command(PersonalityCommand::Agent(command))) => {
            if let Err(error) = agent::serve_legacy(&arena, command) {
                eprintln!("pivy-agent: {error}");
                return ExitStatus::Failure;
            }
            ExitStatus::Success
        }
        #[cfg(unix)]
        Ok(Dispatch::Command(PersonalityCommand::Tool(command))) => {
            match pivry_cli::tool::run(&arena, &command) {
                Some(Ok(())) => ExitStatus::Success,
                Some(Err(failure)) => {
                    eprintln!("{}: {}", command.options.program(), failure.message);
                    failure.tool_status(command.options.pivy)
                }
                None => {
                    let program = command.options.program();
                    eprintln!("{program}: parsed, but this operation is not implemented yet");
                    ExitStatus::Unimplemented
                }
            }
        }
        #[cfg(unix)]
        Ok(Dispatch::Trust(command)) => match pivry_cli::trust::run(&arena, &command) {
            Ok(()) => ExitStatus::Success,
            Err(failure) => {
                eprintln!("pivry agent: {}", failure.message);
                ExitStatus::Failure
            }
        },
        Ok(Dispatch::Command(command)) => {
            eprintln!(
                "pivry {}: parsed, but this operation is not implemented yet",
                command.personality().name()
            );
            ExitStatus::Unimplemented
        }
        Err(error) => {
            eprintln!("pivry: {error}\nTry --help for usage.");
            ExitStatus::Usage
        }
    }
}

/// Disable core dumps even when individual secret mappings are excluded.
fn disable_core_dumps() -> std::io::Result<()> {
    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `none` is a valid rlimit that outlives the call.
    match unsafe { libc::setrlimit(libc::RLIMIT_CORE, &none) } {
        0 => Ok(()),
        _ => Err(std::io::Error::last_os_error()),
    }
}

/// Prevent another process owned by the same user from inspecting this
/// one's memory; a failure is fatal only with `--strict-memory`.
fn harden(strict: bool) -> Result<(), String> {
    match pivry_cli::deny_same_uid_inspection() {
        Ok(()) => Ok(()),
        Err(error) if strict => Err(format!(
            "secure memory: denying process inspection: {error}"
        )),
        Err(error) => {
            eprintln!("pivry: warning: could not deny process inspection: {error}");
            Ok(())
        }
    }
}
