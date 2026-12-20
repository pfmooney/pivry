// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Initialize the standard PIV identity objects on a selected card.

use super::selector;
use crate::{cli::ToolCommand, error::Failure};
use pivry::{
    Arena, Hex,
    tool::{AdminAuth, AdminKeySource, InitFields},
};
use std::time::Duration;

/// Write CCC, CHUID and Printed Information, then print the new GUID.
pub fn run(arena: &Arena, command: &ToolCommand) -> Result<(), Failure> {
    tracing::info!("tool init requested");
    let (previous, guid) = pivry::tool::init(
        arena,
        &selector(&command.options)?,
        admin_auth(arena, command)?,
        fields(command)?,
    )?;
    println!("{}", Hex(&guid.0));
    if let Some(previous) = previous {
        crate::trust::warn_new_guid(previous);
    }
    Ok(())
}

/// `-K` and `-A`.
pub(super) fn admin_auth(arena: &Arena, command: &ToolCommand) -> Result<AdminAuth, Failure> {
    let o = &command.options;
    Ok(AdminAuth {
        key: o
            .admin_key
            .as_deref()
            .map(|key| AdminKeySource::parse(arena, key))
            .transpose()?,
        algorithm: o.admin_algorithm,
    })
}

/// The last `-D key=value` for `key`.
pub(super) fn definition<'a>(command: &'a ToolCommand, key: &str) -> Option<&'a str> {
    command.options.definitions.iter().rev().find_map(|entry| {
        entry
            .split_once('=')
            .and_then(|(name, value)| (name == key).then_some(value))
    })
}

/// Identity fields from `-D` definitions.
pub(super) fn fields(command: &ToolCommand) -> Result<InitFields, Failure> {
    let value = |key| definition(command, key).map(str::to_owned);
    Ok(InitFields {
        agency_code: value("agency_code"),
        system_code: value("system_code"),
        credential_number: value("cred_number"),
        person_id: value("person_id"),
        name: value("name"),
        affiliation: value("affiliation"),
        issuer: value("issuer"),
        serial: value("serial"),
        lifetime: definition(command, "lifetime")
            .map_or(Ok(InitFields::DEFAULT_LIFETIME), lifetime)?,
    })
}

/// Seconds, or a count with an `h`, `d`, `w` or `y` (365 days) suffix.
pub(super) fn lifetime(value: &str) -> Result<Duration, Failure> {
    let (digits, factor) = match value.as_bytes().last() {
        Some(b'h') => (&value[..value.len() - 1], 3_600u64),
        Some(b'd') => (&value[..value.len() - 1], 86_400),
        Some(b'w') => (&value[..value.len() - 1], 604_800),
        Some(b'y') => (&value[..value.len() - 1], 31_536_000),
        _ => (value, 1),
    };
    digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(factor))
        .map(Duration::from_secs)
        .ok_or_else(|| Failure::usage("invalid lifetime definition"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{ArgSecret, ToolOperation, ToolOptions};
    use pivry::ManagementAlgorithm;

    fn command(definitions: &[&str]) -> ToolCommand {
        ToolCommand {
            options: ToolOptions {
                definitions: definitions.iter().map(|d| (*d).to_owned()).collect(),
                ..ToolOptions::default()
            },
            operation: ToolOperation::Init,
            slot: None,
            new_key: None,
            pivy_unsupported: None,
        }
    }

    #[test]
    fn definitions_fill_fields_and_lifetime() {
        let defined = fields(&command(&[
            "agency_code=1234",
            "name=First",
            "name=Example",
            "cred_number=5",
            "lifetime=2w",
        ]))
        .unwrap();
        assert_eq!(defined.agency_code.as_deref(), Some("1234"));
        assert_eq!(defined.credential_number.as_deref(), Some("5"));
        assert_eq!(defined.name.as_deref(), Some("Example"));
        assert_eq!(defined.serial, None);
        assert_eq!(defined.lifetime, Duration::from_secs(14 * 86_400));
        let default = fields(&command(&[])).unwrap();
        assert_eq!(default.lifetime, InitFields::DEFAULT_LIFETIME);
        assert_eq!(lifetime("90").unwrap(), Duration::from_secs(90));
        for bad in ["12q", "d", "-1d", "99999999999999999y"] {
            assert!(lifetime(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn admin_options() {
        let arena = Arena::new().unwrap();
        let admin_auth = |command: &ToolCommand| admin_auth(&arena, command);
        let mut command = command(&[]);
        let auth = admin_auth(&command).unwrap();
        assert!(auth.key.is_none() && auth.algorithm.is_none());
        command.options.admin_key = Some(ArgSecret("default".into()));
        let auth = admin_auth(&command).unwrap();
        assert!(matches!(auth.key, Some(AdminKeySource::Default)));
        command.options.admin_key = Some(ArgSecret("@/some/key".into()));
        command.options.admin_algorithm = Some(ManagementAlgorithm::Aes192);
        let auth = admin_auth(&command).unwrap();
        assert!(
            matches!(auth.key, Some(AdminKeySource::File(path)) if path.to_str() == Some("/some/key"))
        );
        assert_eq!(auth.algorithm, Some(ManagementAlgorithm::Aes192));
        command.options.admin_algorithm = None;
        command.options.admin_key = Some(ArgSecret("xyz".into()));
        assert!(admin_auth(&command).is_err());
    }
}
