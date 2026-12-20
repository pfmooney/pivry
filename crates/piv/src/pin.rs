// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! PIN, PUK, and OCC verification over a selected PIV session.

use super::{Error, Session, Status, Transport, secure_append};
use crate::apdu::{authenticate, exchange, exchange_command, send_payload_into};
use crate::protocol::ins;
use crate::secret::{PinCode, Puk};
use buffers::{HeapBuffer, ProtectedView, SecretBuffer};

/// PIN reference understood by the PIV VERIFY command. The PUK is addressed
/// only through [`Puk`]-taking methods.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinCodeRef {
    Global,
    Application,
}

const PUK_REFERENCE: u8 = 0x81;

/// OCC fingerprint reference used by the PIV VERIFY command.
/// Biometric templates are distinct from PINs and are never padded as PINs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OccReference {
    Primary,
    Secondary,
}
impl OccReference {
    pub(super) fn reference(self) -> u8 {
        match self {
            Self::Primary => 0x96,
            Self::Secondary => 0x97,
        }
    }
}
impl PinCodeRef {
    pub(super) fn reference(self) -> u8 {
        match self {
            Self::Global => 0x00,
            Self::Application => 0x80,
        }
    }
}

/// Result of an empty VERIFY command; it does not consume a PIN attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinStatus {
    Verified,
    Unverified { retries: u8 },
}

impl<T: Transport> Session<T> {
    /// Queries authentication status. Unsupported empty VERIFY is returned as a status error.
    pub fn pin_status(&mut self, pin: PinCodeRef) -> Result<PinStatus, Error<T::Error>> {
        let (_, status) = exchange(
            &mut self.transport,
            &self.arena,
            &[0, ins::VERIFY, 0, pin.reference()],
        )?;
        if status == Status::SUCCESS {
            Ok(PinStatus::Verified)
        } else if let Some(retries) = status.retries() {
            Ok(PinStatus::Unverified { retries })
        } else {
            Err(Error::Status(status))
        }
    }
    /// Verifies a PIN. A 63Cx status reports remaining attempts through [`Status::retries`].
    /// The caller decides when to retry.
    pub fn verify_pin(&mut self, pin: PinCodeRef, value: &PinCode) -> Result<(), Error<T::Error>> {
        let _span = tracing::debug_span!("piv_verify_pin", reference = pin.reference()).entered();
        let mut command = SecretBuffer::new(&self.arena, 13).map_err(Error::SecureMemory)?;
        secure_append(&mut command, &[0, ins::VERIFY, 0, pin.reference(), 8])?;
        secure_append(&mut command, value.padded())?;
        authenticate(&mut self.transport, |t| exchange_command(t, command))?;
        Ok(())
    }

    /// Submit a caller-provided OCC fingerprint template to the card's VERIFY
    /// command. The caller must supply a correctly formatted template and use
    /// a contact interface or a contactless interface with secure messaging.
    /// This method performs no biometric capture or template validation.
    pub fn verify_occ(
        &mut self,
        finger: OccReference,
        template: &(impl ProtectedView + ?Sized),
    ) -> Result<(), Error<T::Error>> {
        let template = template.protected_bytes();
        if template.is_empty() {
            return Err(Error::Unsupported("OCC template length"));
        }
        let mut response = HeapBuffer::with_capacity(258);
        let extended_cmd_max = self.extended_cmd_max;
        authenticate(&mut self.transport, |t| {
            let status = send_payload_into(
                t,
                &self.arena,
                ins::VERIFY,
                0,
                finger.reference(),
                template,
                extended_cmd_max,
                false,
                &mut response,
            )?;
            Ok(((), status))
        })?;
        if !response.is_empty() {
            return Err(Error::InvalidData("PIN or OCC response"));
        }
        Ok(())
    }

    /// Clears the card's verified state for a PIN without consuming a retry.
    pub fn clear_pin(&mut self, pin: PinCodeRef) -> Result<(), Error<T::Error>> {
        let (_, status) = exchange(
            &mut self.transport,
            &self.arena,
            &[0, ins::VERIFY, 0xff, pin.reference()],
        )?;
        if status != Status::SUCCESS {
            return Err(Error::Status(status));
        }
        Ok(())
    }

    /// Returns the transport. Authentication commands arm its transaction to
    /// reset the card when it ends, clearing verified PIN state.
    pub fn finish(self) -> T {
        self.transport
    }

    /// Changes an application or global PIN. The card reports remaining attempts
    /// with status 63Cx. Both values are wiped from the temporary APDU buffer.
    pub fn change_pin(
        &mut self,
        pin: PinCodeRef,
        old: &PinCode,
        new: &PinCode,
    ) -> Result<(), Error<T::Error>> {
        let _span = tracing::info_span!("piv_change_pin", reference = pin.reference()).entered();
        self.pin_update(
            ins::CHANGE_REFERENCE,
            pin.reference(),
            old.padded(),
            new.padded(),
        )
    }

    /// Changes the PUK; remaining attempts are reported as for [`Self::change_pin`].
    pub fn change_puk(&mut self, old: &Puk, new: &Puk) -> Result<(), Error<T::Error>> {
        let _span = tracing::info_span!("piv_change_puk").entered();
        self.pin_update(
            ins::CHANGE_REFERENCE,
            PUK_REFERENCE,
            old.padded(),
            new.padded(),
        )
    }

    /// Resets a PIN using the PUK. The reference selects the PIN being reset.
    pub fn reset_pin(
        &mut self,
        pin: PinCodeRef,
        puk: &Puk,
        new: &PinCode,
    ) -> Result<(), Error<T::Error>> {
        self.pin_update(
            ins::RESET_RETRY,
            pin.reference(),
            puk.padded(),
            new.padded(),
        )
    }

    fn pin_update(
        &mut self,
        instruction: u8,
        reference: u8,
        old: &[u8; 8],
        new: &[u8; 8],
    ) -> Result<(), Error<T::Error>> {
        let mut command = SecretBuffer::new(&self.arena, 21).map_err(Error::SecureMemory)?;
        secure_append(&mut command, &[0, instruction, 0, reference, 16])?;
        secure_append(&mut command, old)?;
        secure_append(&mut command, new)?;
        authenticate(&mut self.transport, |t| exchange_command(t, command))?;
        Ok(())
    }
}
