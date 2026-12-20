// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Process-wide tracing configuration. Libraries emit events but never install
//! a subscriber, so other callers can choose their own formatting and filters.

use crate::cli::{Dispatch, PersonalityCommand};
use std::io::IsTerminal;
use tracing_subscriber::EnvFilter;

fn verbosity(dispatch: &Dispatch) -> u8 {
    match dispatch {
        Dispatch::Help(_) | Dispatch::Trust(_) | Dispatch::Control(_) => 0,
        Dispatch::Run(command) => command.debug,
        Dispatch::Command(command) => match command {
            PersonalityCommand::Tool(command) => command.options.debug,
            PersonalityCommand::Agent(command) => command.options.debug,
            PersonalityCommand::Ca(command) => command.options.debug,
            PersonalityCommand::Zfs(command) => u8::from(command.options.debug),
            PersonalityCommand::Luks(command) => u8::from(command.options.debug),
            PersonalityCommand::Box(_) => 0,
        },
    }
}

fn filter(dispatch: &Dispatch, explicit: Option<&str>) -> Result<EnvFilter, String> {
    let directive = explicit.unwrap_or(match verbosity(dispatch) {
        0 => "warn",
        1 => "info",
        2 => "debug",
        _ => "trace",
    });
    EnvFilter::try_new(directive).map_err(|error| format!("invalid RUST_LOG filter: {error}"))
}

pub fn init(dispatch: &Dispatch) -> Result<(), String> {
    let explicit = std::env::var("RUST_LOG")
        .map(Some)
        .or_else(|error| match error {
            std::env::VarError::NotPresent => Ok(None),
            std::env::VarError::NotUnicode(_) => Err("RUST_LOG must be valid UTF-8".to_owned()),
        })?;
    let filter = filter(dispatch, explicit.as_deref())?;
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(std::io::stderr().is_terminal())
        .compact()
        .try_init()
        .map_err(|error| format!("could not initialize tracing: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli;

    #[test]
    fn verbosity_maps_to_levels_and_explicit_filter_wins() {
        // Legacy agent defaults and foreground mode share the same filter rules.
        {
            let argv = ["pivy-agent", "-g", "0102"].map(str::to_owned);
            let dispatch = cli::parse(&argv).unwrap();
            assert_eq!(filter(&dispatch, None).unwrap().to_string(), "warn");
        }
        {
            let argv = ["pivy-agent", "-D", "-d", "-g", "0102"].map(str::to_owned);
            let dispatch = cli::parse(&argv).unwrap();
            assert_eq!(filter(&dispatch, None).unwrap().to_string(), "info");
            let Dispatch::Command(PersonalityCommand::Agent(command)) = dispatch else {
                panic!("expected legacy agent command");
            };
            assert!(command.options.foreground);
        }
        {
            let argv = ["pivry", "agent", "run", "-dd"].map(str::to_owned);
            let dispatch = cli::parse(&argv).unwrap();
            assert_eq!(filter(&dispatch, None).unwrap().to_string(), "debug");
        }
        for (flags, expected) in [
            ("", "warn"),
            ("-d", "info"),
            ("-dd", "debug"),
            ("-ddd", "trace"),
        ] {
            let mut argv = vec!["pivry", "tool", "list"];
            if !flags.is_empty() {
                argv.push(flags);
            }
            let dispatch =
                cli::parse(&argv.into_iter().map(str::to_owned).collect::<Vec<_>>()).unwrap();
            assert_eq!(filter(&dispatch, None).unwrap().to_string(), expected);
            let explicit = filter(&dispatch, Some("piv=trace,pcsc=info"))
                .unwrap()
                .to_string();
            assert!(explicit.contains("piv=trace"));
            assert!(explicit.contains("pcsc=info"));
            assert_eq!(filter(&dispatch, Some("warn")).unwrap().to_string(), "warn");
            assert!(filter(&dispatch, Some("piv=notalevel")).is_err());
        }
    }
}
