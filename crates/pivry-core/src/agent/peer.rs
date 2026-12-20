// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The `control` policy governs access to the agent's control extensions.
//! On Linux, `control = "pivry"` checks the peer executable at accept.
//! This excludes a local `ssh` forwarding the connection even without
//! session binding. Code running as the same user can still invoke pivry.

use super::config::Control;
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

/// Why a control request is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// Forwarded, or the peer's executable is not provably the agent's: no
    /// PID, an unreadable `exe`, a process gone before the check finished,
    /// or a different file.
    Refused,
    /// A different executable while the agent's own was deleted: upgraded.
    /// The peer is told [`REPLACED`].
    #[cfg(any(target_os = "linux", test))]
    Replaced,
}

/// The peer's executable is the agent's, as read at accept.
pub(crate) type PeerExe = Result<(), Refusal>;

#[cfg(any(target_os = "linux", test))]
pub(super) const REPLACED: &str = "agent binary replaced; restart the agent";

/// Forwarded covers a session bound as forwarded and one denied after
/// binding; an unbound connection counts as local.
pub(super) fn permits(control: Control, forwarded: bool, exe: PeerExe) -> PeerExe {
    match control {
        Control::Any => Ok(()),
        _ if forwarded => Err(Refusal::Refused),
        Control::Local => Ok(()),
        Control::Pivry => exe,
    }
}

/// Compare file identities (device, inode); `own_deleted` marks the agent's
/// executable as replaced on disk.
#[cfg(any(target_os = "linux", test))]
fn compare(own: Option<(u64, u64)>, own_deleted: bool, peer: Option<(u64, u64)>) -> PeerExe {
    match (own, peer) {
        (Some(own), Some(peer)) if own == peer => Ok(()),
        (Some(_), Some(_)) if own_deleted => Err(Refusal::Replaced),
        _ => Err(Refusal::Refused),
    }
}

#[cfg(target_os = "linux")]
fn file_id(path: &str) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
}

/// The peer's pidfd: `SO_PEERPIDFD` (Linux 6.5+), else `pidfd_open` on
/// the `SO_PEERCRED` PID, which leaves a small PID-reuse window.
#[cfg(target_os = "linux")]
fn peer_pidfd(fd: BorrowedFd<'_>, pid: u32) -> Option<OwnedFd> {
    let mut pidfd: libc::c_int = -1;
    let mut size = std::mem::size_of_val(&pidfd) as libc::socklen_t;
    // SAFETY: `pidfd` is writable for `size` bytes; `fd` is a Unix socket.
    let status = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERPIDFD,
            (&mut pidfd as *mut libc::c_int).cast(),
            &mut size,
        )
    };
    if status != 0 || pidfd < 0 {
        // SAFETY: pidfd_open takes a PID and flags and returns a new fd.
        pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) } as _;
    }
    // SAFETY: a non-negative `pidfd` is a new descriptor owned by nobody else.
    (pidfd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(pidfd) })
}

/// Whether the process behind `pidfd` still runs, so its PID is not reused.
#[cfg(target_os = "linux")]
fn alive(pidfd: &OwnedFd) -> bool {
    // SAFETY: signal 0 only checks existence; the null info pointer is allowed.
    let sent = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            0,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    sent == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// Stat `/proc/<pid>/exe`, confirm the pidfd is still live, and compare
/// with `/proc/self/exe`. Fails closed.
#[cfg(target_os = "linux")]
pub(crate) fn check(fd: BorrowedFd<'_>, pid: Option<u32>) -> PeerExe {
    let Some(pid) = pid else {
        return Err(Refusal::Refused);
    };
    let Some(pidfd) = peer_pidfd(fd, pid) else {
        return Err(Refusal::Refused);
    };
    let peer = file_id(&format!("/proc/{pid}/exe"));
    if !alive(&pidfd) {
        return Err(Refusal::Refused);
    }
    let deleted = std::fs::read_link("/proc/self/exe")
        .is_ok_and(|exe| exe.to_string_lossy().ends_with(" (deleted)"));
    compare(file_id("/proc/self/exe"), deleted, peer)
}

/// Other platforms reject `control = "pivry"` at startup because they
/// lack an implementation of the executable check.
#[cfg(all(unix, not(target_os = "linux")))]
pub(crate) fn check(_: std::os::fd::BorrowedFd<'_>, _: Option<u32>) -> PeerExe {
    Err(Refusal::Refused)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_policy_and_executable_comparison() {
        use Control::*;
        let (no, upgraded) = (Err(Refusal::Refused), Err(Refusal::Replaced));
        for (control, forwarded, exe, expected) in [
            (Any, true, no, Ok(())),
            (Local, false, no, Ok(())),
            (Local, true, Ok(()), no),
            (Pivry, false, Ok(()), Ok(())),
            (Pivry, true, Ok(()), no),
            (Pivry, false, no, no),
            (Pivry, false, upgraded, upgraded),
            (Pivry, true, upgraded, no),
        ] {
            let permit = permits(control, forwarded, exe);
            assert_eq!(permit, expected, "{control:?} {exe:?}");
        }
        let (a, b) = (Some((1, 2)), Some((1, 3)));
        assert_eq!(compare(a, false, a), Ok(()));
        assert_eq!(compare(a, true, a), Ok(()));
        assert_eq!(compare(a, false, b), no);
        assert_eq!(compare(a, true, b), upgraded);
        assert_eq!(compare(a, false, None), no);
        assert_eq!(compare(None, true, a), no);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_peer_running_this_executable_matches() {
        use std::os::{fd::AsFd, unix::net::UnixStream};
        let (ours, theirs) = UnixStream::pair().unwrap();
        assert_eq!(check(ours.as_fd(), Some(std::process::id())), Ok(()));
        assert_eq!(check(theirs.as_fd(), None), Err(Refusal::Refused));
        // A process that already exited cannot pass, whatever its PID shows.
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let pid = child.id();
        child.wait().unwrap();
        assert_eq!(check(ours.as_fd(), Some(pid)), Err(Refusal::Refused));
    }
}
