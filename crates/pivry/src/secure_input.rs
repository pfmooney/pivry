// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Bounded secret input from a Unix terminal.

use pivry::{ProtectedWriteError, ProtectedWriter, SecretBuffer};
use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

/// `active` is occupied only while a [`RawTerminal`] for that fd is alive;
/// the guard clears it on every exit path, so the fd stays open while listed.
#[derive(Default)]
struct TerminalState {
    stopping: bool,
    active: Option<(RawFd, libc::termios)>,
}

fn terminal_state() -> &'static Mutex<TerminalState> {
    static STATE: OnceLock<Mutex<TerminalState>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(TerminalState::default()))
}

/// Prevent another prompt from entering raw mode and restore an active one.
/// Call from a signal-listener thread, never from a signal handler.
pub fn restore_on_shutdown() {
    stop(terminal_state());
}

/// [`restore_on_shutdown`] against an explicit `state`.
fn stop(state: &Mutex<TerminalState>) {
    let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
    state.stopping = true;
    if let Some((fd, original)) = state.active.take() {
        // SAFETY: a listed fd belongs to a live `RawTerminal`, which borrows
        // it open and cannot clear the slot while this lock is held.
        if unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &original) } != 0 {
            tracing::warn!(error = %io::Error::last_os_error(), "terminal restore on shutdown failed");
        }
    }
}

/// Set once a long-lived listener owns SIGHUP, SIGINT and SIGTERM and calls
/// [`restore_on_shutdown`] itself, as the agent's does.
static SHUTDOWN_OWNED: AtomicBool = AtomicBool::new(false);

/// Declare that this process's signal listener restores the terminal.
/// Raw mode then skips installing a second listener whose default action
/// would cut a graceful shutdown short.
pub fn shutdown_owned() {
    SHUTDOWN_OWNED.store(true, Ordering::SeqCst);
}

/// Restore the terminal before delivering a terminating signal with its
/// normal process semantics. Held by each [`RawTerminal`] unless
/// [`shutdown_owned`]; closes and joins its listener on drop.
struct RawSignals {
    handle: signal_hook::iterator::Handle,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl RawSignals {
    fn new() -> io::Result<Self> {
        use signal_hook::{
            consts::signal::{SIGHUP, SIGINT, SIGTERM},
            iterator::Signals,
        };
        let mut signals = Signals::new([SIGHUP, SIGINT, SIGTERM])?;
        let handle = signals.handle();
        let thread = std::thread::Builder::new()
            .name("pivry-raw-signals".into())
            .spawn(move || {
                if let Some(signal) = signals.forever().next() {
                    restore_on_shutdown();
                    if let Err(error) = signal_hook::low_level::emulate_default_handler(signal) {
                        tracing::error!(%error, signal, "could not deliver default signal action");
                        std::process::exit(128 + signal);
                    }
                }
            })?;
        Ok(Self {
            handle,
            thread: Some(thread),
        })
    }
}

impl Drop for RawSignals {
    fn drop(&mut self) {
        self.handle.close();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Upper bound accepted by this helper. Callers should pass a tighter limit
/// for a PIN or a particular key format.
pub const MAX_INPUT_BYTES: usize = 4096;

struct RawTerminal<'a> {
    state: &'a Mutex<TerminalState>,
    fd: BorrowedFd<'a>,
    original: libc::termios,
    active: bool,
    /// Dropped after `Drop` restores the terminal.
    _signals: Option<RawSignals>,
}

impl<'a> RawTerminal<'a> {
    /// Enters raw mode on `fd`, recording it in `state` so a shutdown can
    /// restore it.
    fn enter(
        state: &'a Mutex<TerminalState>,
        fd: BorrowedFd<'a>,
        require_foreground: bool,
    ) -> io::Result<Self> {
        let raw_fd = fd.as_raw_fd();
        // Declared before the lock guard, so an early return unlocks before
        // joining a listener that may be waiting for the lock.
        let signals = if SHUTDOWN_OWNED.load(Ordering::SeqCst) {
            None
        } else {
            Some(RawSignals::new()?)
        };
        let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.stopping {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if guard.active.is_some() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if require_foreground {
            // A background process must not change the user's terminal settings.
            // SAFETY: fd is an open terminal and getpgrp has no preconditions.
            let foreground = unsafe { libc::tcgetpgrp(raw_fd) };
            if foreground < 0 {
                return Err(io::Error::last_os_error());
            }
            if foreground != unsafe { libc::getpgrp() } {
                return Err(io::Error::from_raw_os_error(libc::ENXIO));
            }
        }
        let mut original = std::mem::MaybeUninit::<libc::termios>::uninit();
        // SAFETY: fd is an open terminal and original has room for termios.
        if unsafe { libc::tcgetattr(raw_fd, original.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: tcgetattr initialized original on success.
        let original = unsafe { original.assume_init() };
        let mut raw = original;
        // SAFETY: raw is a valid termios value obtained from this terminal.
        unsafe { libc::cfmakeraw(&mut raw) };
        raw.c_cc[libc::VMIN] = 1;
        raw.c_cc[libc::VTIME] = 0;
        // SAFETY: fd and raw are valid; flush pending input before reading.
        if unsafe { libc::tcsetattr(raw_fd, libc::TCSAFLUSH, &raw) } != 0 {
            return Err(io::Error::last_os_error());
        }
        guard.active = Some((raw_fd, original));
        Ok(Self {
            state,
            fd,
            original,
            active: true,
            _signals: signals,
        })
    }

    /// Restores the saved configuration. On failure the guard stays active
    /// and keeps its slot, so a shutdown or `Drop` can try again. If a
    /// shutdown already took the slot, its restore stands and this one is
    /// skipped.
    fn restore(&mut self) -> io::Result<()> {
        if !self.active {
            return Ok(());
        }
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.active.is_some() {
            // SAFETY: this is the saved configuration for the same open fd.
            if unsafe { libc::tcsetattr(self.fd.as_raw_fd(), libc::TCSAFLUSH, &self.original) } != 0
            {
                return Err(io::Error::last_os_error());
            }
            guard.active = None;
        }
        self.active = false;
        Ok(())
    }
}

impl Drop for RawTerminal<'_> {
    /// Retries a restore that failed earlier. If that fails too, the slot is
    /// still cleared: the borrowed fd may close once this guard is gone.
    fn drop(&mut self) {
        if self.restore().is_err() {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.active = None;
        }
    }
}

/// Prompt on `/dev/tty` and read the typed bytes into guarded `secret`, whose
/// capacity must exceed `max_len`. Enter finishes input; Backspace removes
/// the last UTF-8 character; Ctrl-C and Ctrl-D cancel. Input over `max_len`
/// fails rather than truncating. Fails with `TimedOut` once `deadline`
/// passes. The terminal configuration is restored on success and error.
pub fn read_secret_into(
    prompt: &str,
    secret: &mut SecretBuffer,
    max_len: usize,
    deadline: Option<Instant>,
) -> io::Result<()> {
    read_secret_into_cancel(prompt, secret, max_len, deadline, &|| false)
}

/// Like `read_secret_into`, but stop a pending terminal read when its caller
/// no longer needs the answer.
pub fn read_secret_into_cancel(
    prompt: &str,
    secret: &mut SecretBuffer,
    max_len: usize,
    deadline: Option<Instant>,
    abandoned: &dyn Fn() -> bool,
) -> io::Result<()> {
    validate_limit(max_len)?;
    if secret.capacity() <= max_len {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let tty = OpenOptions::new().read(true).write(true).open("/dev/tty")?;
    let mut mode = RawTerminal::enter(terminal_state(), tty.as_fd(), true)?;
    let result = (|| {
        (&tty).write_all(prompt.as_bytes())?;
        (&tty).flush()?;
        read_line(&mut Timed(&tty, deadline, Some(abandoned)), secret, max_len)
    })();
    let restored = mode.restore();
    let newline = (&tty).write_all(b"\n");
    restored?;
    newline?;
    result
}

/// Prompt on `/dev/tty` and read one line, echoed as typed, for an answer
/// that is not secret. The terminal settings are left alone. Fails with
/// `TimedOut` once `deadline` passes.
pub fn read_answer(prompt: &str, deadline: Instant) -> io::Result<String> {
    let tty = OpenOptions::new().read(true).write(true).open("/dev/tty")?;
    answer_from(&tty, prompt, deadline)
}

#[expect(
    clippy::unbuffered_bytes,
    reason = "a buffer would take input typed after the line"
)]
fn answer_from(tty: &std::fs::File, prompt: &str, deadline: Instant) -> io::Result<String> {
    (&*tty).write_all(prompt.as_bytes())?;
    let mut line = Vec::new();
    for byte in Timed(tty, Some(deadline), None).bytes() {
        match byte? {
            b'\n' => return Ok(String::from_utf8_lossy(&line).into_owned()),
            byte => line.push(byte),
        }
    }
    Err(io::ErrorKind::UnexpectedEof.into())
}

/// Read fd 0 into guarded `secret` until it is full or input ends. Unlike
/// `io::stdin()`, whose heap `BufReader` can stage the bytes, nothing is
/// copied on the way.
pub fn read_stdin_into(secret: &mut SecretBuffer) -> io::Result<()> {
    // SAFETY: fd 0 stays open for the life of the process as far as std is
    // concerned, and `ManuallyDrop` ensures this `File` never closes it.
    let stdin = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(0) });
    while secret.len() < secret.capacity() {
        match (&*stdin).read(secret.spare_mut()) {
            Ok(0) => break,
            Ok(count) => secret.commit(count).expect("spare capacity"),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Waits until `fd` is readable or hung up; `TimedOut` at `deadline`.
pub(crate) fn wait_readable(fd: RawFd, deadline: Instant) -> io::Result<()> {
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let mut pollfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = libc::c_int::try_from(left.as_millis())
            .unwrap_or(libc::c_int::MAX)
            .max(1);
        // SAFETY: pollfd is a valid array of one entry for the call's duration.
        match unsafe { libc::poll(&mut pollfd, 1, ms) } {
            0 => {}
            n if n > 0 => return Ok(()),
            _ => {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
        }
    }
}

/// Reads without buffering, waiting for input only until the deadline.
struct Timed<'a>(
    &'a std::fs::File,
    Option<Instant>,
    Option<&'a dyn Fn() -> bool>,
);

impl Read for Timed<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(abandoned) = self.2 {
            loop {
                if abandoned() {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                let slice = Instant::now() + std::time::Duration::from_millis(100);
                let slice = self.1.map_or(slice, |deadline| deadline.min(slice));
                match wait_readable(self.0.as_raw_fd(), slice) {
                    Ok(()) => break,
                    Err(error) if error.kind() == io::ErrorKind::TimedOut => {
                        if self.1.is_some_and(|deadline| Instant::now() >= deadline) {
                            return Err(error);
                        }
                    }
                    Err(error) => return Err(error),
                }
            }
        } else if let Some(deadline) = self.1 {
            wait_readable(self.0.as_raw_fd(), deadline)?;
        }
        self.0.read(buf)
    }
}

fn validate_limit(max_len: usize) -> io::Result<()> {
    if max_len == 0 || max_len > MAX_INPUT_BYTES {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "secret input limit must be 1..=4096 bytes",
        ))
    } else {
        Ok(())
    }
}

fn read_line(reader: &mut impl Read, secret: &mut SecretBuffer, max_len: usize) -> io::Result<()> {
    loop {
        let used = secret.len();
        // The extra byte lets us detect overflow without reading into an
        // ordinary buffer, even when the permitted region is full.
        match secret.write_in_place(1, |spare| match reader.read(spare) {
            Ok(1) => Ok(()),
            Ok(0) => Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(_) => unreachable!("one-byte read"),
            Err(error) => Err(error),
        }) {
            Ok(()) => (),
            Err(ProtectedWriteError::Writer(error))
                if error.kind() == io::ErrorKind::Interrupted =>
            {
                continue;
            }
            Err(ProtectedWriteError::Writer(error)) => return Err(error),
            Err(ProtectedWriteError::Capacity) => return Err(io::ErrorKind::InvalidInput.into()),
        }
        let byte = secret.expose()[used];
        match byte {
            b'\n' | b'\r' => {
                secret
                    .retain_range(0..used)
                    .expect("discard entered newline");
                return Ok(());
            }
            0x7f | 0x08 => {
                let mut keep = used.saturating_sub(1);
                while keep > 0 && secret.expose()[keep] & 0xc0 == 0x80 {
                    keep -= 1;
                }
                secret.retain_range(0..keep).expect("discard backspace");
            }
            0x03 | 0x04 => {
                secret.retain_range(0..used).expect("discard cancellation");
                return Err(io::ErrorKind::Interrupted.into());
            }
            0x00..=0x1f => {
                secret.retain_range(0..used).expect("discard control byte");
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid control byte",
                ));
            }
            _ if used == max_len => {
                secret.retain_range(0..used).expect("discard overflow byte");
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "secret input too long",
                ));
            }
            _ => (),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::FromRawFd;

    fn read_bytes(mut input: &[u8], max_len: usize) -> io::Result<SecretBuffer> {
        let mut secret = SecretBuffer::new(&pivry::Arena::new()?, max_len + 1)?;
        read_line(&mut input, &mut secret, max_len)?;
        Ok(secret)
    }

    #[test]
    fn edits_input_and_keeps_a_byte_limit() {
        {
            assert!(validate_limit(0).is_err());
            assert!(validate_limit(MAX_INPUT_BYTES + 1).is_err());
        }
        let mut secret = read_bytes(b"abc\x7f\xc3\xa9\x7f!\n", 4).unwrap();
        assert_eq!(secret.expose(), b"ab!");
        assert_eq!(secret.spare_mut()[0], 0);
        assert_eq!(
            read_bytes(b"12345\n", 4).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            read_bytes(b"ab\x03", 4).unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
    }

    #[test]
    fn failed_read_wipes_uncommitted_byte() {
        struct DirtyError;
        impl Read for DirtyError {
            fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
                bytes[0] = b'x';
                Err(io::ErrorKind::Other.into())
            }
        }
        let mut secret = SecretBuffer::new(&pivry::Arena::new().unwrap(), 4).unwrap();
        secret.replace(b"ok").unwrap();
        assert_eq!(
            read_line(&mut DirtyError, &mut secret, 3)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Other
        );
        assert_eq!(secret.expose(), b"ok");
        assert_eq!(secret.spare_mut()[0], 0);
    }

    #[test]
    fn deadline_bounds_a_silent_terminal() {
        let (_master, slave) = pty();
        let mut secret = SecretBuffer::new(&pivry::Arena::new().unwrap(), 9).unwrap();
        let deadline = Instant::now() + std::time::Duration::from_millis(50);
        let error =
            read_line(&mut Timed(&slave, Some(deadline), None), &mut secret, 8).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(Instant::now() >= deadline);
    }

    fn pty() -> (std::fs::File, std::fs::File) {
        let mut master = -1;
        let mut slave = -1;
        // SAFETY: openpty fills two owned descriptors; optional arguments are unused.
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            },
            0
        );
        // SAFETY: openpty returned these valid, uniquely owned descriptors.
        unsafe {
            (
                std::fs::File::from_raw_fd(master),
                std::fs::File::from_raw_fd(slave),
            )
        }
    }

    #[test]
    fn raw_mode_disables_echo_and_restores_terminal() {
        let (_master, slave) = pty();
        let flags = || {
            let mut state = std::mem::MaybeUninit::<libc::termios>::uninit();
            // SAFETY: slave is a live pty and state has room for termios.
            assert_eq!(
                unsafe { libc::tcgetattr(slave.as_raw_fd(), state.as_mut_ptr()) },
                0
            );
            // SAFETY: tcgetattr initialized state on success.
            unsafe { state.assume_init().c_lflag }
        };
        let original = flags();
        let state = Mutex::default();
        let mut raw = RawTerminal::enter(&state, slave.as_fd(), false).unwrap();
        assert_eq!(flags() & (libc::ECHO | libc::ICANON), 0);
        raw.restore().unwrap();
        assert_eq!(flags(), original);
    }

    #[test]
    fn answers_are_read_as_typed_until_a_deadline() {
        let (mut master, slave) = pty();
        master.write_all(b"YES\n").unwrap();
        let deadline = || Instant::now() + std::time::Duration::from_secs(5);
        assert_eq!(answer_from(&slave, "Type: ", deadline()).unwrap(), "YES");
        let mut state = std::mem::MaybeUninit::<libc::termios>::uninit();
        // SAFETY: slave is a live pty and state has room for termios.
        assert_eq!(
            unsafe { libc::tcgetattr(slave.as_raw_fd(), state.as_mut_ptr()) },
            0
        );
        // SAFETY: tcgetattr initialized state on success.
        assert_ne!(unsafe { state.assume_init() }.c_lflag & libc::ECHO, 0);
        let soon = Instant::now() + std::time::Duration::from_millis(50);
        let error = answer_from(&slave, "", soon).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn refuses_a_terminal_without_foreground_ownership() {
        let (_master, slave) = pty();
        let terminal = Mutex::default();
        assert!(RawTerminal::enter(&terminal, slave.as_fd(), true).is_err());
        let mut state = std::mem::MaybeUninit::<libc::termios>::uninit();
        // SAFETY: slave is a live pty and state has room for termios.
        assert_eq!(
            unsafe { libc::tcgetattr(slave.as_raw_fd(), state.as_mut_ptr()) },
            0
        );
        // SAFETY: tcgetattr initialized state on success.
        let state = unsafe { state.assume_init() };
        assert_ne!(state.c_lflag & libc::ECHO, 0);
    }

    #[test]
    fn shutdown_restores_an_active_terminal() {
        let (_master, slave) = pty();
        let lflag = || {
            let mut termios = std::mem::MaybeUninit::<libc::termios>::uninit();
            // SAFETY: slave is a live pty and termios has room for one.
            assert_eq!(
                unsafe { libc::tcgetattr(slave.as_raw_fd(), termios.as_mut_ptr()) },
                0
            );
            // SAFETY: tcgetattr initialized termios on success.
            unsafe { termios.assume_init().c_lflag }
        };
        let original = lflag();
        let state = Mutex::default();
        let _raw = RawTerminal::enter(&state, slave.as_fd(), false).unwrap();
        assert_ne!(lflag(), original);
        stop(&state);
        assert_eq!(lflag(), original);
        assert!(matches!(
            RawTerminal::enter(&state, slave.as_fd(), false),
            Err(error) if error.kind() == io::ErrorKind::Interrupted
        ));
    }

    #[test]
    fn failed_restore_keeps_the_slot_until_drop() {
        let (master, slave) = pty();
        let state = Mutex::default();
        let mut raw = RawTerminal::enter(&state, slave.as_fd(), false).unwrap();
        // A pty slave rejects tcsetattr with EIO once its master is gone.
        drop(master);
        #[cfg(target_os = "linux")]
        {
            // Wait for the hangup; the kernel can report it after close returns.
            wait_readable(
                slave.as_raw_fd(),
                Instant::now() + std::time::Duration::from_secs(1),
            )
            .unwrap();
        }
        let restored = raw.restore();
        // Still listed, so a shutdown or the guard's drop can retry.
        #[cfg(target_os = "linux")]
        {
            assert_eq!(restored.unwrap_err().raw_os_error(), Some(libc::EIO));
            assert!(state.lock().unwrap().active.is_some());
        }
        #[cfg(not(target_os = "linux"))]
        let _ = restored;
        // The retry in drop fails as well, but the slot must not outlive
        // the guard's borrow of the fd.
        drop(raw);
        assert!(state.lock().unwrap().active.is_none());
    }

    const CHILD_FD: &str = "PIVRY_TEST_RAW_CHILD_FD";

    /// Run by [`sigterm_restores_a_raw_terminal`] in a child process: hold
    /// the inherited pty in raw mode until a signal ends the process.
    #[test]
    #[ignore = "child half of sigterm_restores_a_raw_terminal"]
    fn raw_terminal_child() {
        let Some(fd) = std::env::var(CHILD_FD).ok() else {
            return;
        };
        // SAFETY: the parent passed this fd open and keeps its own copy.
        let fd = unsafe { BorrowedFd::borrow_raw(fd.parse().unwrap()) };
        let _raw = RawTerminal::enter(terminal_state(), fd, false).unwrap();
        std::thread::sleep(std::time::Duration::from_secs(30));
        panic!("raw_terminal_child: no signal within 30s");
    }

    #[test]
    fn sigterm_restores_a_raw_terminal() {
        use std::os::unix::process::ExitStatusExt;
        use std::time::Duration;
        let (_master, slave) = pty();
        let fd = slave.as_raw_fd();
        // SAFETY: fd is open; clearing FD_CLOEXEC lets the child inherit it.
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_SETFD, 0) }, 0);
        let echo = || {
            let mut termios = std::mem::MaybeUninit::<libc::termios>::uninit();
            // SAFETY: fd is a live pty and termios has room for one.
            assert_eq!(unsafe { libc::tcgetattr(fd, termios.as_mut_ptr()) }, 0);
            // SAFETY: tcgetattr initialized termios on success.
            unsafe { termios.assume_init().c_lflag & libc::ECHO != 0 }
        };
        assert!(echo());
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "secure_input::tests::raw_terminal_child"])
            .args(["--ignored", "--test-threads=1"])
            .env(CHILD_FD, fd.to_string())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let wait = |what: &str, done: &mut dyn FnMut() -> bool| {
            let deadline = Instant::now() + Duration::from_secs(10);
            while !done() {
                assert!(Instant::now() < deadline, "timed out waiting for {what}");
                std::thread::sleep(Duration::from_millis(5));
            }
        };
        wait("the child to enter raw mode", &mut || !echo());
        // Raw mode is entered after the listener is registered.
        // SAFETY: kill has no memory preconditions.
        assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGTERM) }, 0);
        let mut status = None;
        wait("the child to exit", &mut || {
            status = child.try_wait().unwrap();
            status.is_some()
        });
        assert_eq!(status.unwrap().signal(), Some(libc::SIGTERM));
        assert!(echo(), "terminal left raw");
    }

    const STDIN_CHILD: &str = "PIVRY_TEST_STDIN_CHILD";

    /// Run by [`stdin_fills_a_secret_buffer`] with piped stdin.
    #[test]
    #[ignore = "child half of stdin_fills_a_secret_buffer"]
    fn stdin_child() {
        if std::env::var_os(STDIN_CHILD).is_none() {
            return;
        }
        let mut secret = SecretBuffer::new(&pivry::Arena::new().unwrap(), 300).unwrap();
        read_stdin_into(&mut secret).unwrap();
        let expected: Vec<u8> = (0..300).map(|i| i as u8).collect();
        assert_eq!(secret.expose(), &expected[..]);
    }

    #[test]
    fn stdin_fills_a_secret_buffer() {
        use std::time::Duration;
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "secure_input::tests::stdin_child"])
            .args(["--ignored", "--test-threads=1"])
            .env(STDIN_CHILD, "1")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let input: Vec<u8> = (0..400).map(|i| i as u8).collect();
        let mut stdin = child.stdin.take().unwrap();
        // Two writes, so the child must read more than once.
        stdin.write_all(&input[..100]).unwrap();
        stdin.flush().unwrap();
        std::thread::sleep(Duration::from_millis(20));
        let _ = stdin.write_all(&input[100..]);
        drop(stdin);
        let deadline = Instant::now() + Duration::from_secs(10);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for the stdin child"
            );
            std::thread::sleep(Duration::from_millis(5));
        };
        assert!(status.success(), "{status}");
    }
}
