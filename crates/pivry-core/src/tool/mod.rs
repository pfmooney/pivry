// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Card administration behind `pivry tool`. Operations take typed parameters,
//! prompt through a [`PromptProvider`] and return data; callers render it.

mod admin;
mod attest;
mod credential;
mod crypto;
mod init;
mod lifecycle;
mod read;
mod setup;

pub use admin::{
    AdminAuth, AdminKeyFailure, AdminKeySource, NewAdminKeySource, SetAdminParams, factory_reset,
    factory_reset_selected, set_admin,
};
pub use attest::{Attestation, attest};
pub use credential::{Credential, change_credential};
pub use crypto::{CryptoOptions, auth, ecdh, sign};
pub use init::{InitFields, init};
pub use lifecycle::{
    KeyParams, certificate_der, delete_cert, generate, import, import_needs_passphrase, req_cert,
    update_keyhist, write_cert,
};
pub use read::{
    CardSummary, ListReport, PrintedInfoReport, SlotSummary, cert, list, pinfo, pubkey,
};
pub use setup::{SetupParams, SetupReport, setup};

use crate::{
    Error, Hex,
    prompt::{PromptProvider, SecretKind, SecretRequest, ask_puk as prompt_puk, ask_secret},
};
use buffers::Arena;
use piv::{Guid, Identity, PinCode, PinStatus, Puk, Session, Slot, Transport, YubiKey};

fn ask(arena: &Arena, prompts: &dyn PromptProvider, kind: SecretKind) -> Result<PinCode, Error> {
    Ok(ask_secret(
        arena,
        prompts,
        SecretRequest { kind, card: None },
    )?)
}

fn ask_puk(arena: &Arena, prompts: &dyn PromptProvider, kind: SecretKind) -> Result<Puk, Error> {
    Ok(prompt_puk(
        arena,
        prompts,
        SecretRequest { kind, card: None },
    )?)
}

/// Read a slot's identity; a slot without a certificate is `EmptySlot`.
fn slot_identity<T: Transport>(session: &mut Session<T>, slot: Slot) -> Result<Identity, Error>
where
    T::Error: Into<Error>,
{
    session
        .identity(slot)
        .map_err(Error::from)
        .map_err(|error| match error {
            Error::NotFound => Error::EmptySlot(slot),
            other => other,
        })
}

/// The retry guard, checked on a status read just before a PIN is tried: a
/// blocked PIN is [`Error::Blocked`], and its last attempt is spared
/// ([`Error::LastAttempt`]) unless `force`.
fn spare_last_attempt(status: PinStatus, force: bool) -> Result<(), Error> {
    match status {
        PinStatus::Unverified { retries: 0 } => Err(Error::Blocked),
        PinStatus::Unverified { retries: 1 } if !force => Err(Error::LastAttempt),
        _ => Ok(()),
    }
}

/// The card's YubiKey interface; any other card is [`Error::NotYubiKey`].
pub fn yubikey<T: Transport>(session: &mut Session<T>) -> Result<YubiKey<'_, T>, Error>
where
    T::Error: Into<Error>,
{
    session.yubikey().map_err(|error| match Error::from(error) {
        Error::Unsupported(_) => Error::NotYubiKey,
        error => error,
    })
}

/// A self-signed certificate's subject CN: `given`, or pivy's
/// `<slot name>@<first 4 GUID bytes in hex>`.
fn common_name(given: Option<&str>, slot: Slot, guid: Guid) -> String {
    given.map(str::to_owned).unwrap_or_else(|| {
        let name = slot.name().expect("every Slot is a named key slot");
        format!("{name}@{}", Hex(&guid.0[..4]))
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{AdminAuth, AdminKeySource};
    use crate::prompt::{
        ConfirmRequest, PromptError, PromptProvider, Reply, SecretKind, SecretReply, SecretRequest,
    };
    use piv::test_support::admin_key;
    use std::sync::Mutex;

    #[test]
    fn retry_guard_refuses_blocked_and_spares_last_attempt_unless_forced() {
        use super::{Error, PinStatus, spare_last_attempt};
        for force in [false, true] {
            let guard = |retries| spare_last_attempt(PinStatus::Unverified { retries }, force);
            assert!(matches!(guard(0), Err(Error::Blocked)));
            assert_eq!(matches!(guard(1), Err(Error::LastAttempt)), !force);
            assert!(guard(1).is_ok() == force && guard(2).is_ok() && guard(15).is_ok());
            assert!(spare_last_attempt(PinStatus::Verified, force).is_ok());
        }
    }

    /// Authenticates as `test_support::admin_auth` expects.
    pub(crate) fn scripted_admin() -> AdminAuth {
        AdminAuth {
            key: Some(AdminKeySource::Key(
                buffers::SecretBuffer::copy_from(&buffers::Arena::new().unwrap(), &admin_key())
                    .unwrap(),
            )),
            algorithm: Some(piv::ManagementAlgorithm::Aes192),
        }
    }

    /// Types scripted answers and records which secrets were asked for.
    pub(crate) struct Typist {
        answers: Mutex<Vec<&'static [u8]>>,
        asked: Mutex<Vec<SecretKind>>,
    }

    impl Typist {
        pub fn new(answers: &[&'static [u8]]) -> Self {
            Self {
                answers: Mutex::new(answers.iter().rev().copied().collect()),
                asked: Mutex::default(),
            }
        }

        pub fn asked(&self) -> Vec<SecretKind> {
            self.asked.lock().unwrap().clone()
        }
    }

    impl PromptProvider for Typist {
        fn secret(&self, req: SecretRequest, mut reply: SecretReply) {
            self.asked.lock().unwrap().push(req.kind);
            let answer = self
                .answers
                .lock()
                .unwrap()
                .pop()
                .expect("unexpected prompt");
            let buffer = reply.buffer_mut();
            buffer.spare_mut()[..answer.len()].copy_from_slice(answer);
            buffer.commit(answer.len()).unwrap();
            reply.finish();
        }
        fn confirm(&self, _: ConfirmRequest, reply: Reply<Result<(), PromptError>>) {
            reply.send(Err(PromptError::Unavailable));
        }
    }
}
