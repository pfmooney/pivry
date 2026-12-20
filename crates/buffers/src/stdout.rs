// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Unbuffered stdout for secret-bearing output.

use std::fs::File;
use std::io::{self, StdoutLock, Write};
use std::mem::ManuallyDrop;
use std::os::fd::{AsFd, AsRawFd, FromRawFd};

/// Writes straight to fd 1 while holding the std stdout lock, bypassing std's
/// heap-allocated `LineWriter` so secret bytes leave no unwiped copy there.
///
/// Construction flushes whatever std had buffered first, and the held lock
/// keeps other threads from buffering more until this value drops, so output
/// order is preserved. The same thread can still reach `print!` (the lock is
/// reentrant); anything printed that way lands after earlier direct writes.
///
/// Each `write` is one syscall. Encode a line fully (e.g. into a
/// [`SecretBuffer`](crate::SecretBuffer)) and `write_all` it rather than
/// using `write!`, which issues a write per formatted piece.
///
/// Unlike [`io::Stdout`], a closed fd 1 reports `EBADF` instead of silently
/// discarding the output.
pub struct SecureStdout<'a> {
    // Declared before `_lock` so the borrowed fd never outlives the lock.
    file: ManuallyDrop<File>,
    _lock: StdoutLock<'a>,
}

impl SecureStdout<'static> {
    /// Locks stdout and drains std's buffer. Fails if that flush fails, since
    /// writing past still-buffered output would reorder it.
    pub fn new() -> io::Result<Self> {
        let mut lock = io::stdout().lock();
        lock.flush()?;
        // SAFETY: fd 1 stays open for the life of the process as far as std is
        // concerned, and `ManuallyDrop` ensures this `File` never closes it.
        let file = unsafe { File::from_raw_fd(lock.as_fd().as_raw_fd()) };
        Ok(Self {
            file: ManuallyDrop::new(file),
            _lock: lock,
        })
    }
}

impl Write for SecureStdout<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (&*self.file).write(buf)
    }

    /// Nothing is buffered here.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl std::fmt::Debug for SecureStdout<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecureStdout").finish_non_exhaustive()
    }
}
