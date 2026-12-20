// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use super::{
    Error, ObjectReadSizing, SHORT_APDU_REPLY_CAPACITY, Status, Transport, secure_append,
    tracing_apdu,
};
use buffers::{Arena, HeapBuffer, ReceiveBuffer, SecretBuffer};

// Non-object replies are key material, signatures, or command status. Large
// certificate and data objects use the separately sized GET DATA path.
const INITIAL_REPLY_CAPACITY: usize = 4096;

// Transmit a data-bearing PIV command. Commands are assembled directly in
// guarded storage, including when the source payload contains secret material.
// Extended APDUs are used only when both the card and transport advertise support.
pub(super) fn send_payload<T: Transport>(
    transport: &mut T,
    arena: &Arena,
    instruction: u8,
    p1: u8,
    p2: u8,
    payload: &[u8],
    extended_cmd_max: Option<usize>,
) -> Result<(HeapBuffer, Status), Error<T::Error>> {
    let mut response = HeapBuffer::with_capacity(INITIAL_REPLY_CAPACITY);
    let status = send_payload_into_with_sizing(
        transport,
        arena,
        instruction,
        p1,
        p2,
        payload,
        extended_cmd_max,
        true,
        &mut response,
        ObjectReadSizing::ChainedHeap,
    )?;
    Ok((response, status))
}

#[allow(clippy::too_many_arguments)] // private APDU primitive; args map 1:1 to ISO 7816 command fields
pub(super) fn send_payload_into<T: Transport, B: ReceiveBuffer>(
    transport: &mut T,
    arena: &Arena,
    instruction: u8,
    p1: u8,
    p2: u8,
    payload: &[u8],
    extended_cmd_max: Option<usize>,
    include_le: bool,
    response: &mut B,
) -> Result<Status, Error<T::Error>> {
    send_payload_into_with_sizing(
        transport,
        arena,
        instruction,
        p1,
        p2,
        payload,
        extended_cmd_max,
        include_le,
        response,
        ObjectReadSizing::Caller,
    )
}

#[allow(clippy::too_many_arguments)]
fn send_payload_into_with_sizing<T: Transport, B: ReceiveBuffer>(
    transport: &mut T,
    arena: &Arena,
    instruction: u8,
    p1: u8,
    p2: u8,
    payload: &[u8],
    extended_cmd_max: Option<usize>,
    include_le: bool,
    response: &mut B,
    sizing: ObjectReadSizing,
) -> Result<Status, Error<T::Error>> {
    if payload.is_empty() || payload.len() > 65_535 {
        return Err(Error::Unsupported("APDU payload length"));
    }
    let extended_max = extended_cmd_max.filter(|max| *max > 255 && payload.len() > 255);
    let mut chunks = payload.chunks(extended_max.unwrap_or(255)).peekable();
    loop {
        let chunk = chunks.next().expect("nonempty APDU payload");
        let last = chunks.peek().is_none();
        let header_len = if extended_max.is_some() { 7 } else { 5 };
        let le_len = if last && include_le {
            if extended_max.is_some() { 2 } else { 1 }
        } else {
            0
        };
        let mut command = SecretBuffer::new(arena, header_len + chunk.len() + le_len)
            .map_err(Error::SecureMemory)?;
        let bytes = &mut command.spare_mut()[..header_len + chunk.len() + le_len];
        bytes[..4].copy_from_slice(&[if last { 0 } else { 0x10 }, instruction, p1, p2]);
        if extended_max.is_some() {
            bytes[4..7].copy_from_slice(&[0, (chunk.len() >> 8) as u8, chunk.len() as u8]);
        } else {
            bytes[4] = chunk.len() as u8;
        }
        bytes[header_len..header_len + chunk.len()].copy_from_slice(chunk);
        bytes[header_len + chunk.len()..].fill(0);
        command
            .commit(header_len + chunk.len() + le_len)
            .map_err(|_| Error::BufferTooSmall)?;
        let result = exchange_into_with_sizing(transport, command, response, sizing)?;
        if last {
            return Ok(result);
        }
        // A non-final chunk only acknowledges receipt. Reply data here (direct,
        // via 61xx/GET RESPONSE, or with a 62xx/63xx warning) would answer a
        // truncated command.
        if !response.committed_bytes().is_empty() {
            response.clear();
            return Err(Error::MalformedResponse);
        }
        if result != Status::SUCCESS {
            return Ok(result);
        }
    }
}

// Sends a command that may leave the card authenticated. Unless the card
// definitively rejects it, the transaction is armed to end with a reset.
pub(super) fn authenticate<T: Transport, R>(
    transport: &mut T,
    send: impl FnOnce(&mut T) -> Result<(R, Status), Error<T::Error>>,
) -> Result<R, Error<T::Error>> {
    let result = send(transport);
    if !matches!(result, Ok((_, status)) if status.rejects_authentication()) {
        transport.require_reset();
    }
    match result? {
        (data, Status::SUCCESS) => Ok(data),
        (_, status) => Err(Error::Status(status)),
    }
}

/// Accepts a reply to a command that returns no data: 9000 with an empty body.
pub(super) fn expect_empty_success<E>(
    (data, status): (HeapBuffer, Status),
    context: &'static str,
) -> Result<(), Error<E>> {
    if status != Status::SUCCESS {
        return Err(Error::Status(status));
    }
    if !data.is_empty() {
        return Err(Error::InvalidData(context));
    }
    Ok(())
}

pub(super) fn guarded_command<E>(arena: &Arena, command: &[u8]) -> Result<SecretBuffer, Error<E>> {
    let mut guarded =
        SecretBuffer::new(arena, command.len().max(5)).map_err(Error::SecureMemory)?;
    secure_append(&mut guarded, command)?;
    Ok(guarded)
}

pub(super) fn exchange<T: Transport>(
    transport: &mut T,
    arena: &Arena,
    command: &[u8],
) -> Result<(HeapBuffer, Status), Error<T::Error>> {
    exchange_with_capacity(transport, arena, command, INITIAL_REPLY_CAPACITY)
}

pub(super) fn exchange_with_capacity<T: Transport>(
    transport: &mut T,
    arena: &Arena,
    command: &[u8],
    response_capacity: usize,
) -> Result<(HeapBuffer, Status), Error<T::Error>> {
    exchange_command_with_capacity(
        transport,
        guarded_command(arena, command)?,
        response_capacity,
    )
}

pub(super) fn exchange_command<T: Transport>(
    transport: &mut T,
    command: SecretBuffer,
) -> Result<(HeapBuffer, Status), Error<T::Error>> {
    exchange_command_with_capacity(transport, command, INITIAL_REPLY_CAPACITY)
}

fn exchange_command_with_capacity<T: Transport>(
    transport: &mut T,
    command: SecretBuffer,
    response_capacity: usize,
) -> Result<(HeapBuffer, Status), Error<T::Error>> {
    let mut response = HeapBuffer::with_capacity(response_capacity);
    let status = exchange_into_with_sizing(
        transport,
        command,
        &mut response,
        ObjectReadSizing::ChainedHeap,
    )?;
    Ok((response, status))
}

// Takes the guarded command and reuses it for Le corrections and GET
// RESPONSE: one guarded allocation per command. GET RESPONSE is bounded to
// avoid unbounded card-controlled allocation or loops.
/// The size of a GET DATA tag-53 response once its TLV length is available.
pub(super) fn object_response_len<E>(bytes: &[u8]) -> Result<Option<usize>, Error<E>> {
    let Some(&tag) = bytes.first() else {
        return Ok(None);
    };
    if tag != crate::protocol::tag::OBJECT_DATA as u8 {
        return Err(Error::MalformedResponse);
    }
    let Some(&first) = bytes.get(1) else {
        return Ok(None);
    };
    let (header, length) = match first {
        0..=0x7f => (2, usize::from(first)),
        0x81 => {
            let Some(&length) = bytes.get(2) else {
                return Ok(None);
            };
            if length == 0 {
                return Err(Error::MalformedResponse);
            }
            (3, usize::from(length))
        }
        0x82 => {
            let Some(&high) = bytes.get(2) else {
                return Ok(None);
            };
            let Some(&low) = bytes.get(3) else {
                return Ok(None);
            };
            if high == 0 {
                return Err(Error::MalformedResponse);
            }
            (4, usize::from(u16::from_be_bytes([high, low])))
        }
        _ => return Err(Error::MalformedResponse),
    };
    let total = header + length;
    if total > 65_536 {
        return Err(Error::MalformedResponse);
    }
    Ok(Some(total))
}

pub(super) fn exchange_into_with_sizing<T: Transport, B: ReceiveBuffer>(
    transport: &mut T,
    mut current: SecretBuffer,
    data: &mut B,
    sizing: ObjectReadSizing,
) -> Result<Status, Error<T::Error>> {
    data.clear();
    current.grow_to(5).map_err(Error::SecureMemory)?;
    let mut corrected = 0;
    let mut chained = false;
    let mut apdu_spare = if matches!(
        sizing,
        ObjectReadSizing::Heap | ObjectReadSizing::ChainedHeap
    ) {
        SHORT_APDU_REPLY_CAPACITY
    } else {
        2
    };
    for sequence in 0..256 {
        data.ensure_spare(apdu_spare)
            .map_err(|_| Error::BufferTooSmall)?;
        let spare = data.spare_mut();
        tracing_apdu::request(sequence, current.expose());
        let n = transport
            .transmit(current.expose(), spare)
            .map_err(Error::Transport)?;
        if n < 2 || n > spare.len() {
            return Err(Error::MalformedResponse);
        }
        let sw1 = spare[n - 2];
        let sw2 = spare[n - 1];
        tracing_apdu::response(
            sequence,
            current.expose(),
            u16::from_be_bytes([sw1, sw2]),
            &spare[..n - 2],
        );
        // The reply length 61xx/6Cxx announces (00 is 256), plus status
        // bytes. A fixed guarded buffer must hold it before the next transmit,
        // so an oversized announcement fails as BufferTooSmall rather than
        // as a transport error. A card exceeding its announcement is still
        // bounded by the receive slice, which never extends past capacity.
        let announced = usize::from(if sw2 == 0 { 256 } else { u16::from(sw2) }) + 2;
        if sw1 == 0x6c
            && corrected < 3
            && n == 2
            && let Some(width) = le_width(current.expose())
        {
            if matches!(sizing, ObjectReadSizing::Caller) {
                apdu_spare = announced;
            }
            let le = &[0, sw2][2 - width..];
            current
                .retain_range(0..current.len() - width)
                .map_err(|_| Error::BufferTooSmall)?;
            secure_append(&mut current, le)?;
            corrected += 1;
            continue;
        }
        if data.committed_bytes().len() + n - 2 > 65_536 {
            return Err(Error::MalformedResponse);
        }
        data.commit(n - 2).map_err(|_| Error::BufferTooSmall)?;
        let status = Status::try_from(u16::from_be_bytes([sw1, sw2]))
            .map_err(|_| Error::MalformedResponse)?;
        if sw1 != 0x61 {
            // After 61xx the command itself succeeded; a failing GET RESPONSE
            // says nothing about it, so it must not read as the command's status.
            if chained && status != Status::SUCCESS {
                return Err(Error::MalformedResponse);
            }
            return Ok(status);
        }
        if matches!(sizing, ObjectReadSizing::Heap)
            && let Some(total) = object_response_len(data.committed_bytes())?
        {
            if data.committed_bytes().len() >= total {
                return Err(Error::MalformedResponse);
            }
            data.ensure_spare(total + 2 - data.committed_bytes().len())
                .map_err(|_| Error::BufferTooSmall)?;
        }
        apdu_spare = announced;
        current.clear();
        current.spare_mut()[..5].copy_from_slice(&[
            0,
            crate::protocol::ins::GET_RESPONSE,
            0,
            0,
            sw2,
        ]);
        current.commit(5).map_err(|_| Error::BufferTooSmall)?;
        corrected = 0;
        chained = true;
    }
    Err(Error::MalformedResponse)
}

/// The framing of a command with a data field: header length (5 short, 7
/// extended), Lc, and whether an Le field follows. `None` for any other shape.
pub(super) fn payload_shape(bytes: &[u8]) -> Option<(usize, usize, bool)> {
    if bytes.len() < 5 {
        return None;
    }
    if bytes[4] == 0 {
        if bytes.len() < 7 {
            return None;
        }
        let len = u16::from_be_bytes([bytes[5], bytes[6]]) as usize;
        if len == 0 || !(bytes.len() == 7 + len || bytes.len() == 9 + len) {
            return None;
        }
        Some((7, len, bytes.len() == 9 + len))
    } else {
        let len = bytes[4] as usize;
        if !(bytes.len() == 5 + len || bytes.len() == 6 + len) {
            return None;
        }
        Some((5, len, bytes.len() == 6 + len))
    }
}

/// The width of the Le field a command ends with, if it has one.
fn le_width(command: &[u8]) -> Option<usize> {
    match payload_shape(command) {
        Some((header, _, true)) => Some(if header == 7 { 2 } else { 1 }),
        None if command.len() == 5 => Some(1),
        _ => None,
    }
}
