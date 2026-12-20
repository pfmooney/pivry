// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! PIV management-key challenge response. The C implementation uses CBC with
//! a zero IV on exactly one block, equivalent to one block-cipher encryption.

use crate::{
    Error, ManagementAlgorithm, ManagementKey, Session, Status, Transport, authenticate,
    authenticate_reply, exchange, exchange_command, protocol::tag,
};
use aes::{
    Aes128, Aes192, Aes256,
    cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray},
};
use buffers::{Arena, ByteView, SecretBuffer};
use des::TdesEde3;
use std::ops::{Deref, DerefMut};

/// A session authenticated with the management key. Card writes, key
/// generation and import, and YubiKey administration require one.
pub struct Admin<'s, T: Transport> {
    pub(crate) session: &'s mut Session<T>,
}

impl<T: Transport> Deref for Admin<'_, T> {
    type Target = Session<T>;
    fn deref(&self) -> &Self::Target {
        self.session
    }
}

impl<T: Transport> DerefMut for Admin<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.session
    }
}

impl<T: Transport> Session<T> {
    /// Authenticate with the PIV 9B management key using the single-step
    /// challenge-response form. The authorization lasts for the current card
    /// transaction, not future transactions.
    pub fn authenticate(&mut self, key: &ManagementKey) -> Result<Admin<'_, T>, Error<T::Error>> {
        let algorithm = key.algorithm();
        let _span = tracing::debug_span!("piv_authenticate_management_key", algorithm = ?algorithm)
            .entered();
        let algorithm_id = algorithm.parameters().0;
        let key = key.bytes();
        let (data, status) = exchange(
            &mut self.transport,
            &self.arena,
            &[0, 0x87, algorithm_id, 0x9b, 4, 0x7c, 2, 0x81, 0, 0],
        )?;
        if status != Status::SUCCESS {
            return Err(Error::Status(status));
        }
        let challenge = authenticate_reply(data.bytes(), tag::authenticate::CHALLENGE)
            .ok_or(Error::InvalidData("management authentication response"))?;
        let encrypted = encrypt_challenge(&self.arena, algorithm, key, challenge)
            .ok_or(Error::InvalidData("management authentication response"))?;
        let mut command =
            SecretBuffer::new(&self.arena, 10 + encrypted.len()).map_err(Error::SecureMemory)?;
        let bytes = &mut command.spare_mut()[..10 + encrypted.len()];
        bytes[..9].copy_from_slice(&[
            0,
            0x87,
            algorithm_id,
            0x9b,
            (encrypted.len() + 4) as u8,
            0x7c,
            (encrypted.len() + 2) as u8,
            0x82,
            encrypted.len() as u8,
        ]);
        bytes[9..9 + encrypted.len()].copy_from_slice(encrypted.expose());
        bytes[9 + encrypted.len()] = 0;
        command
            .commit(10 + encrypted.len())
            .map_err(|_| Error::BufferTooSmall)?;
        authenticate(&mut self.transport, |t| exchange_command(t, command))?;
        Ok(Admin { session: self })
    }

    /// Admin access without authentication, for unit tests of write commands.
    #[cfg(test)]
    pub(crate) fn assume_admin(&mut self) -> Admin<'_, T> {
        Admin { session: self }
    }
}

pub(crate) fn encrypt_challenge(
    arena: &Arena,
    algorithm: ManagementAlgorithm,
    key: &[u8],
    challenge: &[u8],
) -> Option<SecretBuffer> {
    match algorithm {
        ManagementAlgorithm::TripleDes => {
            if challenge.len() != 8 {
                return None;
            }
            let cipher = TdesEde3::new_from_slice(key).ok()?;
            let mut block = SecretBuffer::new(arena, challenge.len()).ok()?;
            block.spare_mut()[..challenge.len()].copy_from_slice(challenge);
            cipher.encrypt_block(GenericArray::from_mut_slice(block.spare_mut()));
            block.commit(challenge.len()).ok()?;
            Some(block)
        }
        ManagementAlgorithm::Aes128 | ManagementAlgorithm::Aes192 | ManagementAlgorithm::Aes256 => {
            if challenge.len() != 16 {
                return None;
            }
            let mut block = SecretBuffer::new(arena, challenge.len()).ok()?;
            block.spare_mut()[..challenge.len()].copy_from_slice(challenge);
            match algorithm {
                ManagementAlgorithm::Aes128 => Aes128::new_from_slice(key)
                    .ok()?
                    .encrypt_block(GenericArray::from_mut_slice(block.spare_mut())),
                ManagementAlgorithm::Aes192 => Aes192::new_from_slice(key)
                    .ok()?
                    .encrypt_block(GenericArray::from_mut_slice(block.spare_mut())),
                ManagementAlgorithm::Aes256 => Aes256::new_from_slice(key)
                    .ok()?
                    .encrypt_block(GenericArray::from_mut_slice(block.spare_mut())),
                _ => unreachable!(),
            }
            block.commit(challenge.len()).ok()?;
            Some(block)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::Script;

    #[test]
    fn block_cipher_vectors() {
        let arena = Arena::new().unwrap();
        let plaintext: Vec<u8> = (0..16).map(|i| i * 0x11).collect();
        let key128: Vec<u8> = (0..16).collect();
        let key192: Vec<u8> = (0..24).collect();
        let key256: Vec<u8> = (0..32).collect();
        assert_eq!(
            encrypt_challenge(&arena, ManagementAlgorithm::Aes128, &key128, &plaintext)
                .unwrap()
                .expose(),
            [
                0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
                0xc5, 0x5a
            ]
        );
        assert_eq!(
            encrypt_challenge(&arena, ManagementAlgorithm::Aes192, &key192, &plaintext)
                .unwrap()
                .expose(),
            [
                0xdd, 0xa9, 0x7c, 0xa4, 0x86, 0x4c, 0xdf, 0xe0, 0x6e, 0xaf, 0x70, 0xa0, 0xec, 0x0d,
                0x71, 0x91
            ]
        );
        assert_eq!(
            encrypt_challenge(&arena, ManagementAlgorithm::Aes256, &key256, &plaintext)
                .unwrap()
                .expose(),
            [
                0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
                0x60, 0x89
            ]
        );
        let key3des = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67,
        ];
        assert_eq!(
            encrypt_challenge(
                &arena,
                ManagementAlgorithm::TripleDes,
                &key3des,
                &[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]
            )
            .unwrap()
            .expose(),
            [0x69, 0x17, 0x47, 0xfd, 0x88, 0xb6, 0xd2, 0x28]
        );
        assert!(
            encrypt_challenge(&arena, ManagementAlgorithm::TripleDes, &key3des, &[0; 7]).is_none()
        );
    }

    #[test]
    fn management_authentication_apdus() {
        let arena = Arena::new().unwrap();
        let key: Vec<u8> = (0..16).collect();
        let key = ManagementKey::from_buffer(
            ManagementAlgorithm::Aes128,
            SecretBuffer::copy_from(&arena, &key).unwrap(),
        )
        .unwrap();
        let challenge: Vec<u8> = (0..16).map(|i| i * 0x11).collect();
        let mut challenge_response = vec![0x7c, 0x12, 0x81, 0x10];
        challenge_response.extend(&challenge);
        challenge_response.extend([0x90, 0]);
        let mut answer = vec![0, 0x87, 0x08, 0x9b, 20, 0x7c, 18, 0x82, 16];
        answer.extend([
            0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
            0xc5, 0x5a,
        ]);
        answer.push(0);
        for (reply, accepted) in [([0x69, 0x82], false), ([0x90, 0], true)] {
            let mut script = Script::selected([
                (
                    vec![0, 0x87, 0x08, 0x9b, 4, 0x7c, 2, 0x81, 0, 0],
                    challenge_response.clone(),
                ),
                (answer.clone(), reply.to_vec()),
            ]);
            let mut session = Session::select(&mut script, &arena).unwrap();
            let result = session.authenticate(&key).map(drop);
            assert_eq!(result.is_ok(), accepted);
            session.finish();
            assert!(script.done());
            assert_eq!(script.reset(), accepted);
        }
    }
}
