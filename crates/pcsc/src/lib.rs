// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Safe, scoped access to the system PC/SC provider.
//!
//! A context lists readers; each card owns a private context, so cards on
//! different threads never share provider state. A transaction exclusively
//! borrows its card. Explicit transaction finish reports errors; drop makes a
//! best-effort cleanup.

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
compile_error!("pcsc supports macOS and Linux");

use std::{
    ffi::{CStr, CString},
    fmt,
};

#[cfg(target_os = "macos")]
mod ffi {
    pub type Word = u32;
    pub type Long = i32;
    pub fn dword(word: Word) -> u32 {
        word
    }
    #[link(name = "PCSC", kind = "framework")]
    unsafe extern "C" {}
}
#[cfg(target_os = "linux")]
mod ffi {
    pub type Word = std::ffi::c_ulong;
    pub type Long = std::ffi::c_long;
    /// PC/SC DWORDs carry 32-bit values in a wider `unsigned long`.
    pub fn dword(word: Word) -> u32 {
        word as u32
    }
    #[link(name = "pcsclite")]
    unsafe extern "C" {}
}

#[repr(C)]
struct IoRequest {
    protocol: ffi::Word,
    length: ffi::Word,
}
unsafe extern "C" {
    fn SCardEstablishContext(
        scope: ffi::Word,
        reserved1: *const std::ffi::c_void,
        reserved2: *const std::ffi::c_void,
        context: *mut ffi::Long,
    ) -> ffi::Long;
    fn SCardReleaseContext(context: ffi::Long) -> ffi::Long;
    fn SCardListReaders(
        context: ffi::Long,
        groups: *const std::ffi::c_char,
        readers: *mut std::ffi::c_char,
        len: *mut ffi::Word,
    ) -> ffi::Long;
    fn SCardConnect(
        context: ffi::Long,
        reader: *const std::ffi::c_char,
        share: ffi::Word,
        protocols: ffi::Word,
        card: *mut ffi::Long,
        protocol: *mut ffi::Word,
    ) -> ffi::Long;
    fn SCardDisconnect(card: ffi::Long, disposition: ffi::Word) -> ffi::Long;
    fn SCardReconnect(
        card: ffi::Long,
        share: ffi::Word,
        protocols: ffi::Word,
        initialization: ffi::Word,
        protocol: *mut ffi::Word,
    ) -> ffi::Long;
    fn SCardBeginTransaction(card: ffi::Long) -> ffi::Long;
    fn SCardEndTransaction(card: ffi::Long, disposition: ffi::Word) -> ffi::Long;
    fn SCardTransmit(
        card: ffi::Long,
        send_pci: *const IoRequest,
        send: *const u8,
        send_len: ffi::Word,
        recv_pci: *mut IoRequest,
        recv: *mut u8,
        recv_len: *mut ffi::Word,
    ) -> ffi::Long;
    fn SCardStatus(
        card: ffi::Long,
        readers: *mut std::ffi::c_char,
        readers_len: *mut ffi::Word,
        state: *mut ffi::Word,
        protocol: *mut ffi::Word,
        atr: *mut u8,
        atr_len: *mut ffi::Word,
    ) -> ffi::Long;
    fn SCardGetStatusChange(
        context: ffi::Long,
        timeout: ffi::Word,
        states: *mut ReaderState,
        count: ffi::Word,
    ) -> ffi::Long;
}

/// `SCARD_READERSTATE`. pcsc-lite packs its structs on macOS
/// (`#pragma pack(1)` under `__APPLE__`), where DWORD is 32 bits.
#[repr(C)]
#[cfg_attr(target_os = "macos", repr(packed))]
struct ReaderState {
    reader: *const std::ffi::c_char,
    user: *mut std::ffi::c_void,
    current: ffi::Word,
    event: ffi::Word,
    atr_len: ffi::Word,
    atr: [u8; 33],
}
#[cfg(target_os = "macos")]
const _: () = assert!(std::mem::size_of::<ReaderState>() == 61);
#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
const _: () = assert!(std::mem::size_of::<ReaderState>() == 80);

/// PC/SC status with its original 32-bit status value retained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Error {
    repr: Repr,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Repr {
    Pcsc(u32),
    Malformed(&'static str),
    ReaderListChanged,
    ResetPending,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    Removed,
    Reset,
    Service,
    Malformed,
    Other,
}
impl Error {
    /// The provider status, if this error came from PC/SC rather than local validation.
    pub fn raw(self) -> Option<u32> {
        match self.repr {
            Repr::Pcsc(raw) => Some(raw),
            Repr::Malformed(_) | Repr::ReaderListChanged | Repr::ResetPending => None,
        }
    }
    /// Whether the reader or its card is not there, as opposed to a present
    /// card that fails (e.g. unresponsive), which [`Self::kind`] also counts
    /// as removed.
    pub fn is_absent(self) -> bool {
        matches!(
            self.raw(),
            Some(W_REMOVED_CARD | E_NO_SMARTCARD | E_READER_UNAVAILABLE | E_UNKNOWN_READER)
        )
    }
    pub fn kind(self) -> ErrorKind {
        let raw = match self.repr {
            Repr::Pcsc(raw) => raw,
            // ReaderListChanged never leaves `Context::readers`.
            Repr::Malformed(_) | Repr::ReaderListChanged => return ErrorKind::Malformed,
            Repr::ResetPending => return ErrorKind::Reset,
        };
        match raw {
            _ if self.is_absent() => ErrorKind::Removed,
            W_UNRESPONSIVE_CARD | F_COMM_ERROR => ErrorKind::Removed,
            W_RESET_CARD | W_UNPOWERED_CARD => ErrorKind::Reset,
            E_NO_SERVICE | E_SERVICE_STOPPED | E_INVALID_HANDLE => ErrorKind::Service,
            _ => ErrorKind::Other,
        }
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.repr {
            Repr::Pcsc(raw) => write!(f, "PC/SC error 0x{raw:08x}"),
            Repr::Malformed(reason) => write!(f, "malformed PC/SC data: {reason}"),
            Repr::ReaderListChanged => write!(f, "PC/SC reader list changed during read"),
            Repr::ResetPending => write!(f, "card reset pending reconnect"),
        }
    }
}
impl std::error::Error for Error {}
fn check(status: ffi::Long) -> Result<(), Error> {
    if status == 0 {
        Ok(())
    } else {
        tracing::debug!(status = status as u32, "PC/SC call failed");
        Err(Error {
            repr: Repr::Pcsc(status as u32),
        })
    }
}
// pcsclite.h status codes, without the SCARD_ prefix.
const E_INVALID_HANDLE: u32 = 0x80100003;
const INSUFFICIENT_BUFFER: u32 = 0x80100008;
const E_UNKNOWN_READER: u32 = 0x80100009;
const E_TIMEOUT: u32 = 0x8010000a;
const E_NO_SMARTCARD: u32 = 0x8010000c;
const F_COMM_ERROR: u32 = 0x80100013;
const E_READER_UNAVAILABLE: u32 = 0x80100017;
const E_NO_SERVICE: u32 = 0x8010001d;
const E_SERVICE_STOPPED: u32 = 0x8010001e;
const NO_READERS: u32 = 0x8010002e;
const W_UNRESPONSIVE_CARD: u32 = 0x80100066;
const W_UNPOWERED_CARD: u32 = 0x80100067;
const W_RESET_CARD: u32 = 0x80100068;
const W_REMOVED_CARD: u32 = 0x80100069;
fn malformed(reason: &'static str) -> Error {
    Error {
        repr: Repr::Malformed(reason),
    }
}
fn word(n: usize) -> Result<ffi::Word, Error> {
    ffi::Word::try_from(n).map_err(|_| malformed("size exceeds provider word"))
}

/// pcsc-lite's largest accepted receive length (64 KiB data plus APDU
/// header, Lc, Le, and SW). It rejects any larger `*pcbRecvLength` with
/// SCARD_E_INSUFFICIENT_BUFFER instead of treating it as spare space.
const MAX_BUFFER_SIZE_EXTENDED: usize = 4 + 3 + (1 << 16) + 3 + 2;
const _: () = assert!(MAX_BUFFER_SIZE_EXTENDED == 65548);
const SCOPE_SYSTEM: ffi::Word = 2;
const SHARE_SHARED: ffi::Word = 2;
const PROTOCOL_T0: ffi::Word = 1;
const PROTOCOL_T1: ffi::Word = 2;
const PROTOCOL_ANY: ffi::Word = PROTOCOL_T0 | PROTOCOL_T1;
const LEAVE_CARD: ffi::Word = 0;
const RESET_CARD: ffi::Word = 1;

/// Recovery owed by a card handle, ordered by severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum CardState {
    Ready,
    /// Our own successful transaction end reset the card. Reconnect to
    /// acknowledge it, without treating that reset as an identity change.
    /// An external reset before that reconnect merges into it uncounted;
    /// see [`Transaction::reconnects`].
    NeedsSelfReconnect,
    NeedsReconnect,
    NeedsReset,
}
impl CardState {
    fn after_error(self, error: Error) -> Self {
        match error.kind() {
            ErrorKind::Reset => self.max(Self::NeedsReconnect),
            _ => self,
        }
    }
    /// A failed ratcheted end may have left verified state on the card.
    fn after_failed_end(self, reset: bool, error: Error) -> Self {
        if reset {
            Self::NeedsReset
        } else {
            self.after_error(error)
        }
    }
    fn after_successful_end(self, reset: bool) -> Self {
        if reset && self == Self::Ready {
            Self::NeedsSelfReconnect
        } else {
            self
        }
    }
    fn reconnect_disposition(self) -> Option<ffi::Word> {
        match self {
            Self::Ready => None,
            Self::NeedsSelfReconnect | Self::NeedsReconnect => Some(LEAVE_CARD),
            Self::NeedsReset => Some(RESET_CARD),
        }
    }
    fn disconnect_disposition(self) -> ffi::Word {
        match self {
            Self::NeedsReset => RESET_CARD,
            Self::Ready | Self::NeedsSelfReconnect | Self::NeedsReconnect => LEAVE_CARD,
        }
    }
}
/// pcsc-lite refuses an end with a pending reset event before releasing the
/// lock, and `SCardReconnect` clears that event without releasing it. Other
/// failures release the lock (or lose it with the card or service).
fn end_kept_lock(error: Error) -> bool {
    error.kind() == ErrorKind::Reset
}
fn end_disposition(reset: bool) -> ffi::Word {
    if reset { RESET_CARD } else { LEAVE_CARD }
}

/// A resource-manager context. Its methods take `&mut self`, so provider
/// calls on one context never overlap.
pub struct Context {
    raw: ffi::Long,
}
impl Drop for Context {
    fn drop(&mut self) {
        // SAFETY: the context is established and no card handle uses it.
        unsafe {
            SCardReleaseContext(self.raw);
        }
    }
}
impl Context {
    pub fn establish() -> Result<Self, Error> {
        let _span = tracing::debug_span!("pcsc_context_establish").entered();
        let mut raw = 0;
        // SAFETY: output is valid and the reserved arguments are null as required by PC/SC.
        check(unsafe {
            SCardEstablishContext(SCOPE_SYSTEM, std::ptr::null(), std::ptr::null(), &mut raw)
        })?;
        Ok(Self { raw })
    }

    /// Reader names are C strings, preserving provider bytes without assuming UTF-8.
    pub fn readers(&mut self) -> Result<Vec<CString>, Error> {
        let _span = tracing::debug_span!("pcsc_readers").entered();
        // The reader list can change between the size query and the copy.
        // Bound retries so a rapidly changing system cannot keep this call forever.
        for _ in 0..3 {
            match self.readers_once() {
                Err(Error {
                    repr: Repr::ReaderListChanged,
                }) => continue,
                Err(error) if error.raw() == Some(INSUFFICIENT_BUFFER) => continue,
                result => return result,
            }
        }
        Err(malformed("reader list changed during retries"))
    }

    fn readers_once(&mut self) -> Result<Vec<CString>, Error> {
        let mut len = 0;
        // SAFETY: null buffer requests the size; output length is valid.
        let status =
            unsafe { SCardListReaders(self.raw, std::ptr::null(), std::ptr::null_mut(), &mut len) };
        if status as u32 == NO_READERS {
            return Ok(Vec::new());
        }
        check(status)?;
        if len == 0 {
            return Ok(Vec::new());
        }
        let mut bytes = vec![
            0u8;
            usize::try_from(len)
                .map_err(|_| malformed("reader list size overflows usize"))?
        ];
        // SAFETY: the buffer has the advertised size and remains allocated for the call.
        let status = unsafe {
            SCardListReaders(
                self.raw,
                std::ptr::null(),
                bytes.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if status as u32 == NO_READERS {
            return Ok(Vec::new());
        }
        check(status)?;
        let size =
            usize::try_from(len).map_err(|_| malformed("reader list size overflows usize"))?;
        if size > bytes.len() {
            return Err(Error {
                repr: Repr::ReaderListChanged,
            });
        }
        parse_multistring(&bytes[..size])
    }
}

fn parse_multistring(bytes: &[u8]) -> Result<Vec<CString>, Error> {
    if !bytes.ends_with(&[0, 0]) {
        return Err(malformed("reader list lacks double NUL terminator"));
    }
    let mut names = Vec::new();
    let mut remaining = bytes;
    while !remaining.is_empty() && remaining[0] != 0 {
        let end = remaining
            .iter()
            .position(|b| *b == 0)
            .ok_or_else(|| malformed("unterminated reader name"))?;
        names.push(
            CString::new(&remaining[..end]).map_err(|_| malformed("reader name contains NUL"))?,
        );
        remaining = &remaining[end + 1..];
    }
    if remaining.iter().any(|b| *b != 0) {
        return Err(malformed("reader list has trailing data"));
    }
    Ok(names)
}

/// Reader and card presence, as `SCardGetStatusChange` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReaderEvent {
    pub reader: CString,
    pub present: bool,
    /// The reader's insertion/removal counter, where the provider keeps one.
    pub counter: u16,
}

/// Watches readers on its own context. pcsc-lite reports added and removed
/// readers through its PnP notification reader. macOS PC/SC is not known to
/// support that reader, so there a reader added during a wait is noticed only
/// when the wait times out and the list is read again.
pub struct Monitor {
    ctx: Context,
    /// Each reader's last event state; `UNAWARE` (0) returns at once.
    known: Vec<(CString, ffi::Word)>,
}
#[cfg(target_os = "linux")]
const PNP: &CStr = c"\\\\?PnP?\\Notification";
const STATE_CHANGED: ffi::Word = 0x0002;
const STATE_PRESENT: ffi::Word = 0x0020;
impl Monitor {
    pub fn establish() -> Result<Self, Error> {
        Ok(Self {
            ctx: Context::establish()?,
            known: Vec::new(),
        })
    }

    /// Wait up to `timeout` for a change, then report every reader.
    pub fn wait(&mut self, timeout: std::time::Duration) -> Result<Vec<ReaderEvent>, Error> {
        let names = self.ctx.readers()?;
        #[cfg(target_os = "linux")]
        let names = {
            let mut names = names;
            names.push(PNP.to_owned());
            names
        };
        let last = |name: &CString| self.known.iter().find(|(n, _)| n == name).map(|k| k.1);
        let mut states: Vec<ReaderState> = (names.iter())
            .map(|name| ReaderState {
                reader: name.as_ptr(),
                user: std::ptr::null_mut(),
                current: last(name).unwrap_or(0),
                event: 0,
                atr_len: 0,
                atr: [0; 33],
            })
            .collect();
        if states.is_empty() {
            std::thread::sleep(timeout);
            return Ok(Vec::new());
        }
        // A 32-bit DWORD on the wire; u32::MAX would mean INFINITE.
        let millis = timeout.as_millis().min(u128::from(u32::MAX - 1)) as ffi::Word;
        // SAFETY: `states` holds `count` initialized entries whose reader
        // names (in `names`) outlive the call.
        let status = unsafe {
            SCardGetStatusChange(
                self.ctx.raw,
                millis,
                states.as_mut_ptr(),
                word(states.len())?,
            )
        };
        let changed = status != E_TIMEOUT as ffi::Long;
        if changed {
            check(status)?;
        }
        let state = |s: &ReaderState| {
            if changed {
                s.event & !STATE_CHANGED
            } else {
                s.current
            }
        };
        self.known = (names.into_iter().zip(&states))
            .map(|(name, s)| (name, state(s)))
            .collect();
        let event = |(reader, state): &(CString, ffi::Word)| ReaderEvent {
            reader: reader.clone(),
            present: state & STATE_PRESENT != 0,
            counter: (ffi::dword(*state) >> 16) as u16,
        };
        let readers = self.known.iter().map(event);
        #[cfg(target_os = "linux")]
        let readers = readers.filter(|r| r.reader.as_c_str() != PNP);
        Ok(readers.collect())
    }
}

/// A connected card on its own context, released after disconnect. A card
/// reset by another client is reconnected by the next [`Card::transaction`];
/// drop disconnects without changing card state unless a required reset is
/// still owed.
pub struct Card {
    /// Released by field drop, after [`Drop`] disconnects the handle.
    _ctx: Context,
    raw: ffi::Long,
    protocol: ffi::Word,
    reader: CString,
    state: CardState,
    reconnects: u64,
}

/// Snapshot of a connected card returned by PC/SC SCardStatus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardStatus {
    pub reader_name: CString,
    pub state: u32,
    pub protocol: u32,
    pub atr: Vec<u8>,
}
impl CardStatus {
    /// PC/SC reader event counter, incremented on insertion or removal.
    pub fn event_counter(&self) -> u16 {
        (self.state >> 16) as u16
    }

    /// Whether the reader currently reports a card (including a powered or
    /// protocol-selected card). PC/SC's low state bits are a bitfield here.
    pub fn is_present(&self) -> bool {
        self.state & 0x0004 != 0
    }
}
impl Card {
    /// Connects in shared mode using T=0 or T=1.
    pub fn connect(reader: &CStr) -> Result<Self, Error> {
        let ctx = Context::establish()?;
        let _span = tracing::debug_span!("pcsc_connect").entered();
        let mut raw = 0;
        let mut protocol = 0;
        // SAFETY: reader is NUL-terminated; both output pointers are valid.
        check(unsafe {
            SCardConnect(
                ctx.raw,
                reader.as_ptr(),
                SHARE_SHARED,
                PROTOCOL_ANY,
                &mut raw,
                &mut protocol,
            )
        })?;
        Ok(Self {
            _ctx: ctx,
            raw,
            protocol,
            reader: reader.to_owned(),
            state: CardState::Ready,
            reconnects: 0,
        })
    }

    /// Reader name passed to [`Card::connect`].
    pub fn reader(&self) -> &CStr {
        &self.reader
    }

    /// Query reader state, negotiated protocol, and ATR. The response buffers
    /// are bounded; unusually large provider data returns an error.
    pub fn status(&mut self) -> Result<CardStatus, Error> {
        let _span = tracing::trace_span!("pcsc_status").entered();
        const MAX_READER_NAMES: usize = 4096;
        const MAX_ATR: usize = 512;
        let mut readers = vec![0u8; MAX_READER_NAMES];
        let mut atr = vec![0u8; MAX_ATR];
        let mut readers_len = word(readers.len())?;
        let mut atr_len = word(atr.len())?;
        let mut state = 0;
        let mut protocol = 0;
        // SAFETY: buffers and length pointers remain valid for the duration of
        // the call, and the card handle is connected.
        check(unsafe {
            SCardStatus(
                self.raw,
                readers.as_mut_ptr().cast(),
                &mut readers_len,
                &mut state,
                &mut protocol,
                atr.as_mut_ptr(),
                &mut atr_len,
            )
        })?;
        let readers_len = usize::try_from(readers_len)
            .map_err(|_| malformed("status reader length overflows usize"))?;
        let atr_len =
            usize::try_from(atr_len).map_err(|_| malformed("status ATR length overflows usize"))?;
        if readers_len > readers.len() || atr_len > atr.len() {
            return Err(malformed("status output exceeds buffer"));
        }
        atr.truncate(atr_len);
        let status = CardStatus {
            reader_name: {
                let bytes = &readers[..readers_len];
                let end = bytes
                    .iter()
                    .position(|b| *b == 0)
                    .ok_or_else(|| malformed("status reader name lacks NUL"))?;
                if bytes[end..].iter().any(|b| *b != 0) {
                    return Err(malformed("status reader name has trailing data"));
                }
                CString::new(&bytes[..end])
                    .map_err(|_| malformed("status reader name contains NUL"))?
            },
            state: ffi::dword(state),
            protocol: ffi::dword(protocol),
            atr,
        };
        tracing::trace!(
            state = status.state,
            event_counter = status.event_counter(),
            "PC/SC card status"
        );
        Ok(status)
    }

    /// Query status after acknowledging a reset, without sending an APDU.
    /// An external reset counts as a reconnect; our own transaction-end reset
    /// does not. Callers still need to compare the reader event counter to
    /// detect removal and reinsertion during either kind of reset.
    pub fn probe_status(&mut self) -> Result<CardStatus, Error> {
        self.recover()?;
        match self.status() {
            Err(error) if error.kind() == ErrorKind::Reset => {
                self.state = CardState::NeedsReconnect;
                self.recover()?;
                self.status()
            }
            result => result,
        }
    }

    /// Begins an exclusive transaction, first reconnecting (and resetting, if
    /// owed) a handle left stale by a card reset. A reset reported at begin is
    /// recovered once. Callers cannot observe the reconnect and must
    /// re-establish card identity and application state in every transaction.
    pub fn transaction(&mut self) -> Result<Transaction<'_>, Error> {
        let _span = tracing::trace_span!("pcsc_transaction_begin").entered();
        self.recover()?;
        if let Err(error) = self.begin() {
            if error.kind() != ErrorKind::Reset {
                return Err(error);
            }
            self.state = CardState::NeedsReconnect;
            self.recover()?;
            self.begin()?;
        }
        Ok(Transaction {
            card: self,
            active: true,
            reset: false,
        })
    }

    fn begin(&mut self) -> Result<(), Error> {
        // SAFETY: the card is connected and mutably borrowed for the transaction.
        check(unsafe { SCardBeginTransaction(self.raw) })
    }

    /// The negotiated protocol and state change only after a successful reconnect.
    fn recover(&mut self) -> Result<(), Error> {
        let Some(initialization) = self.state.reconnect_disposition() else {
            return Ok(());
        };
        let self_reset = self.state == CardState::NeedsSelfReconnect;
        let _span = tracing::info_span!("pcsc_reconnect", state = ?self.state).entered();
        tracing::debug!(self_reset, "acknowledging card reset");
        let mut protocol = 0;
        // SAFETY: the handle is connected, the output pointer is valid, and the
        // mutable borrow prevents a concurrent transaction through this API.
        check(unsafe {
            SCardReconnect(
                self.raw,
                SHARE_SHARED,
                PROTOCOL_ANY,
                initialization,
                &mut protocol,
            )
        })?;
        self.protocol = protocol;
        self.state = CardState::Ready;
        if !self_reset {
            self.reconnects += 1;
        }
        Ok(())
    }
}
impl Drop for Card {
    fn drop(&mut self) {
        // SAFETY: the handle is connected; its context is released after this.
        unsafe {
            SCardDisconnect(self.raw, self.state.disconnect_disposition());
        }
    }
}

/// An exclusive transaction. Ending it (by [`Transaction::finish`] or drop)
/// leaves the card as is, unless [`Transaction::require_reset`] was called.
pub struct Transaction<'c> {
    card: &'c mut Card,
    active: bool,
    reset: bool,
}
impl Transaction<'_> {
    /// Extended APDUs require the negotiated T=1 protocol.
    pub fn supports_extended_apdu(&self) -> bool {
        self.card.protocol == PROTOCOL_T1
    }

    /// Internal reconnects of this card handle so far, including any made to
    /// begin this transaction. A change between transactions means the card
    /// was reset and possibly replaced by one that looks the same.
    ///
    /// An external reset between our own reset-at-end and the reconnect that
    /// acknowledges it is not counted: PC/SC reports both as one reset event.
    /// That reset cannot hide a swap, which PC/SC reports as a removal rather
    /// than a reset. Our reset already cleared any verified state, and another
    /// client can use the card between our transactions without resetting it,
    /// so the uncounted reset hides nothing a count would catch.
    pub fn reconnects(&self) -> u64 {
        self.card.reconnects
    }

    /// Ends this transaction by resetting the card, discarding any security
    /// state established in it. Irrevocable: there is no way back to leaving
    /// the card as is. If the reset fails, recovery is attempted immediately
    /// and retried on the next transaction or disconnect if necessary.
    pub fn require_reset(&mut self) {
        self.reset = true;
    }

    /// Sends a raw command APDU into a caller-provided response buffer.
    /// The returned slice includes the card's status bytes, if present.
    /// After a card reset is reported, every later transmit in this
    /// transaction fails with a reset error.
    pub fn transmit<'a>(
        &mut self,
        command: &[u8],
        response: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        if self.card.state != CardState::Ready {
            return Err(Error {
                repr: Repr::ResetPending,
            });
        }
        let started = std::time::Instant::now();
        tracing::trace!("PC/SC transmit");
        let pci = IoRequest {
            protocol: self.card.protocol,
            length: word(std::mem::size_of::<IoRequest>())?,
        };
        let cap = response.len().min(MAX_BUFFER_SIZE_EXTENDED);
        let response = &mut response[..cap];
        let mut len = word(response.len())?;
        let send_len = word(command.len())?;
        // SAFETY: all pointers remain valid for their supplied lengths and outputs do not alias.
        let status = unsafe {
            SCardTransmit(
                self.card.raw,
                &pci,
                command.as_ptr(),
                send_len,
                std::ptr::null_mut(),
                response.as_mut_ptr(),
                &mut len,
            )
        };
        check(status).inspect_err(|error| self.card.state = self.card.state.after_error(*error))?;
        let len = usize::try_from(len).map_err(|_| malformed("transmit length overflows usize"))?;
        tracing::trace!(
            elapsed_us = started.elapsed().as_micros() as u64,
            "PC/SC transmit completed"
        );
        response
            .get(..len)
            .ok_or_else(|| malformed("transmit response exceeds buffer"))
    }
    /// Ends the transaction, reporting the original failure even if a failed
    /// required reset is recovered immediately.
    pub fn finish(mut self) -> Result<(), Error> {
        let _span = tracing::trace_span!("pcsc_transaction_end").entered();
        self.end()
    }

    fn end(&mut self) -> Result<(), Error> {
        // SAFETY: this transaction is active and exclusively owns the card borrow.
        let status = unsafe { SCardEndTransaction(self.card.raw, end_disposition(self.reset)) };
        // A failed end is not safe to repeat: the provider may already have
        // ended the transaction even though it returned an error.
        self.active = false;
        match check(status) {
            Ok(()) => {
                self.card.state = self.card.state.after_successful_end(self.reset);
                Ok(())
            }
            Err(error) => {
                self.card.state = self.card.state.after_failed_end(self.reset, error);
                let kept_lock = end_kept_lock(error);
                // Recover now rather than on next use: do not leave a
                // potentially verified card idle after a failed reset
                // (`recover` keeps NeedsReset on failure, so the next use or
                // disconnect retries it), nor other clients locked out.
                let recovered = (self.reset || kept_lock) && self.card.recover().is_ok();
                if recovered && kept_lock {
                    // The reconnect cleared the reset event that refused the
                    // end, so this one releases the kept lock rather than
                    // repeating an end the provider already made.
                    // SAFETY: the card is connected and mutably borrowed.
                    unsafe {
                        SCardEndTransaction(self.card.raw, LEAVE_CARD);
                    }
                }
                Err(error)
            }
        }
    }
}
impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        if self.active {
            let _ = self.end();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles_are_send() {
        fn assert<T: Send + Sync + 'static>() {}
        assert::<Context>();
        assert::<Card>();
    }

    #[test]
    fn parses_reader_list_and_rejects_truncation() {
        let names = parse_multistring(b"Reader A\0Reader B\0\0").unwrap();
        assert_eq!(names[0].as_bytes(), b"Reader A");
        assert_eq!(names[1].as_bytes(), b"Reader B");
        assert!(parse_multistring(b"Reader A\0Reader B\0").is_err());
        assert!(parse_multistring(b"Reader A\0\0extra").is_err());
    }

    #[test]
    fn card_state_transitions() {
        use CardState::*;
        let reset = Error {
            repr: Repr::Pcsc(W_RESET_CARD),
        };
        let other = Error {
            repr: Repr::Pcsc(0x80100016),
        };
        assert_eq!(Ready.after_error(reset), NeedsReconnect);
        assert_eq!(Ready.after_error(other), Ready);
        assert_eq!(NeedsReset.after_error(reset), NeedsReset);
        assert_eq!(Ready.after_failed_end(false, other), Ready);
        assert_eq!(Ready.after_failed_end(false, reset), NeedsReconnect);
        assert_eq!(Ready.after_failed_end(true, other), NeedsReset);
        assert_eq!(NeedsReconnect.after_failed_end(true, reset), NeedsReset);
        assert_eq!(Ready.after_successful_end(true), NeedsSelfReconnect);
        assert_eq!(Ready.after_successful_end(false), Ready);
        assert_eq!(NeedsReconnect.after_successful_end(true), NeedsReconnect);
        assert!(end_kept_lock(reset));
        assert!(!end_kept_lock(other));
        let removed = Error {
            repr: Repr::Pcsc(W_REMOVED_CARD),
        };
        let service = Error {
            repr: Repr::Pcsc(E_NO_SERVICE),
        };
        for error in [removed, service] {
            assert_eq!(Ready.after_failed_end(false, error), Ready);
            assert!(!end_kept_lock(error));
        }
    }

    #[test]
    fn dispositions_follow_state_and_ratchet() {
        use CardState::*;
        assert_eq!(end_disposition(false), LEAVE_CARD);
        assert_eq!(end_disposition(true), RESET_CARD);
        assert_eq!(Ready.reconnect_disposition(), None);
        assert_eq!(NeedsReconnect.reconnect_disposition(), Some(LEAVE_CARD));
        assert_eq!(NeedsSelfReconnect.reconnect_disposition(), Some(LEAVE_CARD));
        assert_eq!(NeedsReset.reconnect_disposition(), Some(RESET_CARD));
        assert_eq!(Ready.disconnect_disposition(), LEAVE_CARD);
        assert_eq!(NeedsReconnect.disconnect_disposition(), LEAVE_CARD);
        assert_eq!(NeedsSelfReconnect.disconnect_disposition(), LEAVE_CARD);
        assert_eq!(NeedsReset.disconnect_disposition(), RESET_CARD);
    }

    #[test]
    fn classifies_card_lifecycle_errors_without_losing_status() {
        use ErrorKind::*;
        let pcsc = |raw| Error {
            repr: Repr::Pcsc(raw),
        };
        for (raw, kind, absent) in [
            (W_REMOVED_CARD, Removed, true),
            (E_NO_SMARTCARD, Removed, true),
            (E_READER_UNAVAILABLE, Removed, true),
            (E_UNKNOWN_READER, Removed, true),
            (W_UNRESPONSIVE_CARD, Removed, false),
            (F_COMM_ERROR, Removed, false),
            (W_RESET_CARD, Reset, false),
            (W_UNPOWERED_CARD, Reset, false),
            (E_NO_SERVICE, Service, false),
            (E_SERVICE_STOPPED, Service, false),
            (E_INVALID_HANDLE, Service, false),
            (0x80100011, Other, false), // E_INVALID_VALUE
        ] {
            assert_eq!(pcsc(raw).kind(), kind, "0x{raw:08x}");
            assert_eq!(pcsc(raw).raw(), Some(raw));
            assert_eq!(pcsc(raw).is_absent(), absent, "0x{raw:08x}");
        }
        assert_eq!(
            Error {
                repr: Repr::ResetPending
            }
            .kind(),
            Reset
        );
        assert_eq!(malformed("test").raw(), None);
        assert_eq!(malformed("test").kind(), ErrorKind::Malformed);
        assert_eq!(malformed("test").to_string(), "malformed PC/SC data: test");
    }

    #[test]
    fn status_presence_uses_low_state_bits() {
        let status = |state| CardStatus {
            reader_name: CString::new("reader").unwrap(),
            state,
            protocol: 0,
            atr: Vec::new(),
        };
        assert!(!status(0x0001).is_present());
        assert!(status(0x0004).is_present());
        assert!(status(0x0006).is_present());
        assert_eq!(status(0x1234_0006).event_counter(), 0x1234);
    }
}
