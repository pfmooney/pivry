// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Configure a new YubiKey PIV applet with standard keys and credentials.

use super::{PinArg, init, pin_arg, puk_arg, selector};
use crate::{cli::ToolCommand, error::Failure, prompt::TtyPrompts, trust};
use pivry::{
    Arena, Error, Hex, ManagementKey, ProtectedView, SecretBuffer, SecureStdout, Slot, ssh,
    tool::{AdminKeyFailure, SetupParams, SetupReport},
};
use std::io::{self, Write};

const DEFINITIONS: [&str; 10] = [
    "agency_code",
    "system_code",
    "cred_number",
    "person_id",
    "lifetime",
    "name",
    "affiliation",
    "issuer",
    "serial",
    "cn",
];

/// Run the whole setup and print the new admin key before the SSH keys. On a
/// failed setup, print a possible recovery key to stderr.
pub fn run(arena: &Arena, command: &ToolCommand) -> Result<(), Failure> {
    let params = params(arena, command)?;
    let card = selector(&command.options)?.unique(arena)?;
    let enroll = command.options.enroll.as_deref();
    if let Some(label) = enroll {
        trust::check_enroll(label, card.guid())?;
    }
    match pivry::tool::setup(arena, card, params, &TtyPrompts::terminal()) {
        Ok(report) => {
            let card_auth = report
                .keys
                .iter()
                .find(|(slot, _)| *slot == Slot::CARD_AUTHENTICATION)
                .and_then(|(_, key)| key.to_bytes().ok());
            if let Err(error) =
                SecureStdout::new().and_then(|mut out| write_report(arena, &report, &mut out))
            {
                if let Some(key) = &report.admin_key {
                    write_key(arena, &mut io::stderr().lock(), "Admin key", key).map_err(
                        |fallback| {
                            format!(
                                "write setup output: {error}; stderr admin key failed: {fallback}"
                            )
                        },
                    )?;
                }
                return Err(format!("write setup output: {error}").into());
            }
            match (enroll, card_auth) {
                (Some(label), Some(key)) => trust::enroll_new(label, report.guid, key)?,
                (Some(_), None) => return Err("setup finished without a 9E key to enroll".into()),
                (None, key) => trust::warn_new_key(report.guid, key.as_deref()),
            }
            Ok(())
        }
        Err(failure) => {
            let error = recover(arena, failure)?;
            let hint = match error.root() {
                Error::SlotOccupied(_) => "; use a blank test token",
                Error::LastAttempt => "; use -f to override",
                _ => "",
            };
            let mut failure = Failure::from(error);
            failure.message.push_str(hint);
            Err(failure)
        }
    }
}

fn params(arena: &Arena, command: &ToolCommand) -> Result<SetupParams, Failure> {
    check_options(command)?;
    let o = &command.options;
    Ok(SetupParams {
        admin: init::admin_auth(arena, command)?,
        fields: init::fields(command)?,
        common_name: o
            .common_name
            .as_deref()
            .or_else(|| init::definition(command, "cn"))
            .map(str::to_owned),
        pin: pin_arg(arena, command, 0, PinArg::New)?,
        puk: puk_arg(arena, command, 1, PinArg::New)?,
        admin_algorithm: o.new_admin_algorithm,
        save_admin_key: !o.no_save_admin,
        force: o.force,
    })
}

fn check_options(command: &ToolCommand) -> Result<(), Failure> {
    let o = &command.options;
    for definition in &o.definitions {
        let (name, _) = definition
            .split_once('=')
            .ok_or_else(|| Failure::usage("invalid setup definition"))?;
        if !DEFINITIONS.contains(&name) {
            return Err(Failure::usage(format!(
                "unsupported setup definition: {name}"
            )));
        }
    }
    Ok(())
}

fn write_report(arena: &Arena, report: &SetupReport, out: &mut impl Write) -> io::Result<()> {
    if let Some(key) = &report.admin_key {
        write_key(arena, out, "Admin key", key)?;
    }
    let guid = Hex(&report.guid.0).to_string();
    for (slot, key) in &report.keys {
        writeln!(
            out,
            "{} {}",
            key.to_openssh().map_err(io::Error::other)?,
            ssh::key_comment(*slot, &guid)
        )?;
    }
    out.flush()
}

/// Write the recovery key to stderr if present, then return the original error.
pub(super) fn recover(arena: &Arena, failure: AdminKeyFailure) -> Result<Error, Failure> {
    let AdminKeyFailure {
        error,
        recovery_key,
    } = failure;
    if let Some(key) = &recovery_key {
        let label = "Recovery admin key (may be active)";
        write_key(arena, &mut io::stderr().lock(), label, key).map_err(|write| {
            format!("{error}; recovery key could not be written to stderr: {write}")
        })?;
    }
    Ok(error)
}

/// Write `label: <hex key>\n` with one `write_all` call. The line is encoded
/// in guarded storage, so the key leaves no heap copy as long as `out` is
/// unbuffered (stderr, [`SecureStdout`]).
pub(super) fn write_key(
    arena: &Arena,
    out: &mut impl Write,
    label: &str,
    key: &ManagementKey,
) -> io::Result<()> {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let key = key.protected();
    let key = key.protected_bytes();
    let len = label.len() + 2 + 2 * key.len() + 1;
    let mut line = SecretBuffer::new(arena, len)?;
    let spare = &mut line.spare_mut()[..len];
    let (head, rest) = spare.split_at_mut(label.len() + 2);
    head[..label.len()].copy_from_slice(label.as_bytes());
    head[label.len()..].copy_from_slice(b": ");
    let (pairs, tail) = rest.as_chunks_mut::<2>();
    for ([hi, lo], byte) in pairs.iter_mut().zip(key) {
        *hi = DIGITS[usize::from(byte >> 4)];
        *lo = DIGITS[usize::from(byte & 0xf)];
    }
    tail[0] = b'\n';
    line.commit(len).map_err(io::Error::other)?;
    out.write_all(line.expose())?;
    out.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{Dispatch, PersonalityCommand};

    fn parse(argv: &[&str]) -> ToolCommand {
        let argv: Vec<_> = argv.iter().map(|arg| (*arg).to_owned()).collect();
        let Dispatch::Command(PersonalityCommand::Tool(command)) =
            crate::cli::parse(&argv).unwrap()
        else {
            panic!("expected parsed tool command");
        };
        command
    }

    #[test]
    fn options_become_params() {
        let command = parse(&[
            "pivry", "tool", "setup", "-P", "123456", "-P", "12345678", "-R", "-N", "aes256", "-D",
            "cn=me", "-D", "name=Me",
        ]);
        let params = params(&Arena::new().unwrap(), &command).unwrap();
        assert_eq!(params.common_name.as_deref(), Some("me"));
        assert_eq!(params.fields.name.as_deref(), Some("Me"));
        assert_eq!(params.pin.map(|pin| pin.len()), Some(6));
        assert_eq!(params.puk.map(|puk| puk.len()), Some(8));
        assert_eq!(
            params.admin_algorithm,
            Some(pivry::ManagementAlgorithm::Aes256)
        );
        assert!(!params.save_admin_key && !params.force);
        let bad = parse(&["pivry", "tool", "setup", "-D", "upn=x"]);
        assert!(params_err(&bad).contains("unsupported setup definition"));
    }

    fn params_err(command: &ToolCommand) -> String {
        params(&Arena::new().unwrap(), command).unwrap_err().message
    }

    #[test]
    fn key_is_flushed_before_public_keys_and_write_failures_propagate() {
        // Exact hex output is part of recovery; it must precede public keys.
        {
            let arena = Arena::new().unwrap();
            let key = pivry::tool::AdminKeySource::parse(
                &arena,
                "0102030405060708010203040506070801020304050607ff",
            )
            .unwrap();
            let pivry::tool::AdminKeySource::Key(bytes) = key else {
                panic!("raw key");
            };
            let key = ManagementKey::from_protected(
                &arena,
                pivry::ManagementAlgorithm::TripleDes,
                &bytes,
            )
            .unwrap();
            let mut out = Vec::new();
            write_key(&arena, &mut out, "Admin key", &key).unwrap();
            assert_eq!(
                out,
                b"Admin key: 0102030405060708010203040506070801020304050607ff\n"
            );
        }
        let arena = Arena::new().unwrap();
        let pivry::tool::AdminKeySource::Key(bytes) =
            pivry::tool::AdminKeySource::parse(&arena, &"01".repeat(24)).unwrap()
        else {
            panic!("raw key");
        };
        let key =
            ManagementKey::from_protected(&arena, pivry::ManagementAlgorithm::TripleDes, &bytes)
                .unwrap();
        let report = SetupReport {
            guid: pivry::Guid([0; 16]),
            keys: vec![(
                pivry::Slot::AUTHENTICATION,
                ssh_key::PublicKey::from(ssh_key::public::Ed25519PublicKey([1; 32])),
            )],
            admin_key: Some(key),
            cached_touch: false,
        };
        struct Writer {
            bytes: Vec<u8>,
            flush_at: Vec<usize>,
            fail_after: Option<usize>,
        }
        impl Write for Writer {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                if self
                    .fail_after
                    .is_some_and(|limit| self.bytes.len() >= limit)
                {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
                self.bytes.extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                self.flush_at.push(self.bytes.len());
                Ok(())
            }
        }
        let mut out = Writer {
            bytes: Vec::new(),
            flush_at: Vec::new(),
            fail_after: None,
        };
        write_report(&arena, &report, &mut out).unwrap();
        let key_end = out.bytes.iter().position(|b| *b == b'\n').unwrap() + 1;
        assert_eq!(out.flush_at[0], key_end);
        assert!(
            std::str::from_utf8(&out.bytes[key_end..])
                .unwrap()
                .starts_with("ssh-ed25519 ")
        );
        assert!(
            out.bytes
                .ends_with(b" PIV_slot_9A 00000000000000000000000000000000\n")
        );

        let mut broken = Writer {
            bytes: Vec::new(),
            flush_at: Vec::new(),
            fail_after: Some(0),
        };
        assert_eq!(
            write_report(&arena, &report, &mut broken)
                .unwrap_err()
                .kind(),
            io::ErrorKind::BrokenPipe
        );
    }
}
