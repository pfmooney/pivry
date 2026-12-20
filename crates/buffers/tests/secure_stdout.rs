// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `SecureStdout` ordering against std's buffered stdout.

use buffers::SecureStdout;
use std::io::{self, Read, Seek, Write};
use std::os::fd::AsRawFd;

/// Runs `f` with fd 1 redirected to a temporary file and returns what was
/// written there.
///
/// The stdout lock is held throughout. It is reentrant, so `f` can still
/// write through `io::stdout()` and `SecureStdout`, while the harness's own
/// threads block on it instead of writing into the file.
fn capture_fd1(f: impl FnOnce()) -> String {
    let mut file = tempfile::tempfile().unwrap();
    let mut lock = io::stdout().lock();
    lock.flush().unwrap();
    // SAFETY: plain fd syscalls on fds this function owns or restores.
    let saved = unsafe { libc::dup(1) };
    assert!(saved >= 0, "dup: {}", io::Error::last_os_error());
    assert_eq!(unsafe { libc::dup2(file.as_raw_fd(), 1) }, 1);
    f();
    lock.flush().unwrap();
    assert_eq!(unsafe { libc::dup2(saved, 1) }, 1);
    assert_eq!(unsafe { libc::close(saved) }, 0);
    drop(lock);
    let mut out = String::new();
    file.rewind().unwrap();
    file.read_to_string(&mut out).unwrap();
    out
}

// Writes go through `io::stdout()` rather than `print!`: libtest's output
// capture hooks only the print macros, while both paths share std's
// `LineWriter`, which is what `SecureStdout::new` must drain.
#[test]
fn direct_writes_follow_buffered_output() {
    let out = capture_fd1(|| {
        write!(io::stdout(), "<buffered>").unwrap();
        let mut out = SecureStdout::new().unwrap();
        out.write_all(b"<direct>").unwrap();
        drop(out);
        writeln!(io::stdout(), "<after>").unwrap();
    });
    assert_eq!(out, "<buffered><direct><after>\n");
}
