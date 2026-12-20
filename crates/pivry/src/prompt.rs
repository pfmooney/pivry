// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Agent prompts through `SSH_CONFIRM` / `SSH_ASKPASS` helpers or `/dev/tty`.
//!
//! [`TtyPrompts`] answers inline on the calling thread, which suits tools.
//! The agent wraps it in a [`PromptThread`] so its event loop never blocks.

use crate::secure_input::{read_secret_into_cancel, wait_readable};
use pivry::Hex;
use pivry::SecretBuffer;
use pivry::TerminalText;
use pivry::prompt::{
    ConfirmRequest, Operation, PromptError, PromptProvider, Reply, SecretKind, SecretReply,
    SecretRequest,
};
use std::{
    ffi::{OsStr, OsString},
    fmt::Write as _,
    io::{self, Read},
    os::{fd::AsRawFd, unix::process::CommandExt},
    path::{Path, PathBuf},
    process::{Child, ChildStdout, Command, ExitStatus, Stdio},
    sync::mpsc::{self, Sender},
    thread,
    time::{Duration, Instant},
};

/// Longest a helper program or terminal prompt may run. A helper that has
/// not exited by then is killed; the request fails with `Timeout`.
pub const PROMPT_TIMEOUT: Duration = Duration::from_secs(30);

const PIN_MAX: usize = *pivry::PIN_LEN.end();
const CONFIRM_OUTPUT_MAX: usize = 64;
/// How often a running confirmation helper checks for an abandoned request.
const ABANDON_POLL: Duration = Duration::from_millis(100);

enum Job {
    Secret(SecretRequest, SecretReply),
    Confirm(ConfirmRequest, Reply<Result<(), PromptError>>),
}

/// Runs an inline provider's prompts one at a time, in request order, on a
/// dedicated thread, so two helper windows or terminal reads never overlap.
/// Requests abandoned while queued are skipped.
#[derive(Debug)]
pub struct PromptThread {
    jobs: Sender<Job>,
}

impl PromptThread {
    pub fn spawn<P: PromptProvider + 'static>(provider: P) -> io::Result<Self> {
        let (jobs, queue) = mpsc::channel();
        thread::Builder::new()
            .name("pivry-prompt".into())
            .spawn(move || {
                for job in queue {
                    match job {
                        Job::Secret(req, reply) if !reply.is_abandoned() => {
                            provider.secret(req, reply)
                        }
                        Job::Confirm(req, reply) if !reply.is_abandoned() => {
                            provider.confirm(req, reply)
                        }
                        _ => tracing::debug!("abandoned prompt skipped"),
                    }
                }
            })?;
        Ok(Self { jobs })
    }
}

impl PromptProvider for PromptThread {
    fn secret(&self, req: SecretRequest, reply: SecretReply) {
        // A send error returns the job; dropping it cancels the reply.
        let _ = self.jobs.send(Job::Secret(req, reply));
    }

    fn confirm(&self, req: ConfirmRequest, reply: Reply<Result<(), PromptError>>) {
        let _ = self.jobs.send(Job::Confirm(req, reply));
    }
}

/// Prompts with `SSH_CONFIRM`, then `SSH_ASKPASS` for consent, and
/// `SSH_ASKPASS`, then `/dev/tty` for secrets.
#[derive(Debug)]
pub struct TtyPrompts {
    confirm: Option<OsString>,
    askpass: Option<OsString>,
    timeout: Duration,
}

impl TtyPrompts {
    /// Helpers named by the environment now.
    pub fn from_env() -> Self {
        Self::new(
            std::env::var_os("SSH_CONFIRM"),
            std::env::var_os("SSH_ASKPASS"),
            PROMPT_TIMEOUT,
        )
    }

    /// Secrets from `/dev/tty` only, for interactive commands.
    pub fn terminal() -> Self {
        Self::new(None, None, PROMPT_TIMEOUT)
    }

    fn new(confirm: Option<OsString>, askpass: Option<OsString>, timeout: Duration) -> Self {
        Self {
            confirm,
            askpass,
            timeout,
        }
    }
}

impl PromptProvider for TtyPrompts {
    fn touch(&self, slot: pivry::Slot) {
        eprintln!("Touch your YubiKey when it flashes for slot {slot}");
    }
    /// New values are entered twice; a mismatch fails with `Mismatch`.
    fn secret(&self, req: SecretRequest, mut reply: SecretReply) {
        let (label, again) = match req.kind {
            SecretKind::Pin => ("PIV PIN", None),
            SecretKind::Puk => ("PIV PUK", None),
            SecretKind::NewPin => ("New PIV PIN", Some("Confirm new PIV PIN")),
            SecretKind::NewPuk => ("New PIV PUK", Some("Confirm new PIV PUK")),
            _ => ("PIV secret", None),
        };
        // "PIN for work (YubiKey 12345678)" when the agent knows the card.
        let named = req
            .card
            .as_ref()
            .filter(|_| req.kind == SecretKind::Pin)
            .map(|card| {
                let serial = card
                    .serial
                    .map(|s| format!(" (YubiKey {s})"))
                    .unwrap_or_default();
                format!("PIN for {}{serial}", TerminalText(&card.label))
            });
        let label = named.as_deref().unwrap_or(label);
        let result = reply
            .with_buffer_and_abandonment(|buffer, abandoned| self.read(label, buffer, abandoned))
            .and_then(|()| {
                let input = reply.buffer_mut().expose();
                let line = input.strip_suffix(b"\n").unwrap_or(input);
                let line = line.strip_suffix(b"\r").unwrap_or(line);
                if !pivry::valid_pin(line) {
                    return Err(PromptError::Invalid);
                }
                let Some(again) = again else { return Ok(()) };
                let arena = reply.buffer_mut().arena();
                let mut second =
                    SecretBuffer::new(arena, SecretReply::CAPACITY).map_err(PromptError::Io)?;
                self.read(again, &mut second, &|| reply.is_abandoned())?;
                if second.ct_eq(reply.buffer_mut()) {
                    Ok(())
                } else {
                    Err(PromptError::Mismatch)
                }
            });
        match result {
            Ok(()) => reply.finish(),
            Err(error) => reply.fail(error),
        }
    }

    fn confirm(&self, req: ConfirmRequest, reply: Reply<Result<(), PromptError>>) {
        let slot = req.slot.id();
        let Some(program) = self.confirm.as_ref().or(self.askpass.as_ref()) else {
            tracing::warn!(slot, "confirmation helper unavailable");
            return reply.send(Err(PromptError::Unavailable));
        };
        let deadline = Instant::now() + self.timeout;
        let abandoned = || reply.is_abandoned();
        let result = run_confirm(program, self.confirm.is_some(), &req, deadline, &abandoned);
        tracing::info!(slot, approved = result.is_ok(), "confirmation decision");
        reply.send(result);
    }
}

impl TtyPrompts {
    fn read(
        &self,
        label: &str,
        buffer: &mut SecretBuffer,
        abandoned: &dyn Fn() -> bool,
    ) -> Result<(), PromptError> {
        let deadline = Instant::now() + self.timeout;
        match &self.askpass {
            Some(helper) => askpass(helper, &format!("{label}:"), buffer, deadline, abandoned),
            None => tty_secret(&format!("{label}: "), buffer, deadline, abandoned),
        }
    }
}

fn tty_secret(
    prompt: &str,
    buffer: &mut SecretBuffer,
    deadline: Instant,
    abandoned: &dyn Fn() -> bool,
) -> Result<(), PromptError> {
    read_secret_into_cancel(prompt, buffer, PIN_MAX, Some(deadline), abandoned).map_err(|error| {
        match error.kind() {
            io::ErrorKind::NotFound => PromptError::Unavailable,
            _ if matches!(error.raw_os_error(), Some(libc::ENXIO | libc::ENOTTY)) => {
                PromptError::Unavailable
            }
            io::ErrorKind::TimedOut => PromptError::Timeout,
            io::ErrorKind::Interrupted | io::ErrorKind::UnexpectedEof => PromptError::Cancelled,
            io::ErrorKind::InvalidData => PromptError::Invalid,
            _ => PromptError::Io(error),
        }
    })
}

/// Runs an askpass helper and reads its stdout straight into `buffer`. As in
/// OpenSSH, the answer ends at the first line break; `finish` validates it.
fn askpass(
    helper: &OsStr,
    prompt: &str,
    buffer: &mut SecretBuffer,
    deadline: Instant,
    abandoned: &dyn Fn() -> bool,
) -> Result<(), PromptError> {
    let mut command = Command::new(helper);
    command.arg(prompt);
    let status = run_helper(command, deadline, abandoned, |stdout| {
        let spare = buffer.spare_mut();
        if spare.is_empty() {
            return Err(PromptError::Invalid);
        }
        let count = stdout.read(spare).map_err(PromptError::Io)?;
        buffer.commit(count).expect("read fits in spare");
        Ok(count)
    })?;
    if !status.success() {
        return Err(PromptError::Cancelled);
    }
    if let Some(end) = buffer
        .expose()
        .iter()
        .position(|&b| b == b'\n' || b == b'\r')
    {
        buffer
            .retain_range(0..end)
            .expect("prefix of committed input");
    }
    Ok(())
}

fn run_confirm(
    program: &OsStr,
    is_confirm: bool,
    req: &ConfirmRequest,
    deadline: Instant,
    abandoned: &dyn Fn() -> bool,
) -> Result<(), PromptError> {
    let action = match req.operation {
        Operation::Sign | Operation::PrehashSign => "signing",
        Operation::Ecdh => "key agreement",
        _ => "use",
    };
    let origin = if req.forwarded {
        " for a forwarded connection"
    } else {
        ""
    };
    let card = match (&req.card, req.guid) {
        (Some(card), _) => format!(" card {}", TerminalText(&card.label)),
        (None, Some(guid)) => format!(" card {}", Hex(&guid.0[..4]).to_string().to_uppercase()),
        (None, None) => String::new(),
    };
    let mut client = String::new();
    if let Some(pid) = req.pid {
        let _ = write!(client, " by pid {pid}");
        if let Some(exe) = exe_path(pid) {
            let _ = write!(client, " ({})", TerminalText(&exe.to_string_lossy()));
        }
    }
    let prompt = format!(
        "Allow PIV{card} slot {} {action}{origin}{client}?",
        req.slot
    );
    let mut command = Command::new(program);
    let name = Path::new(program).file_name().and_then(|s| s.to_str());
    if is_confirm && name == Some("zenity") {
        command.args([
            "--question",
            "--no-markup",
            "--ok-label=Allow",
            "--cancel-label=Block",
            "--width=300",
            "--title=pivry-agent",
        ]);
        command.arg(format!("--text={prompt}"));
    } else if is_confirm && name == Some("notify-send") {
        command.args([
            "--app-name=pivry-agent",
            "--urgency=critical",
            "--expire-time=0",
            "--wait",
            "--action=allow=Allow",
            "--action=deny=Deny",
            "pivry-agent confirmation",
        ]);
        // The body may be rendered as markup, with no option to turn it off.
        command.arg(markup_escape(&prompt));
    } else {
        command.arg(&prompt);
        if !is_confirm {
            command.env("SSH_ASKPASS_PROMPT", "confirm");
        }
    }
    let mut output = Vec::new();
    let status = run_helper(command, deadline, abandoned, |stdout| {
        let mut chunk = [0; CONFIRM_OUTPUT_MAX];
        let count = stdout.read(&mut chunk).map_err(PromptError::Io)?;
        output.extend_from_slice(&chunk[..count]);
        if output.len() > CONFIRM_OUTPUT_MAX {
            return Err(PromptError::Invalid);
        }
        Ok(count)
    })?;
    if status.success() && (name != Some("notify-send") || output == b"allow\n") {
        Ok(())
    } else {
        Err(PromptError::Denied)
    }
}

/// The executable of process `pid`, read when the prompt is shown. Only
/// advisory: the PID may have been reused or the process may have exec'd
/// since it connected.
#[cfg(target_os = "linux")]
fn exe_path(pid: u32) -> Option<PathBuf> {
    std::fs::read_link(format!("/proc/{pid}/exe")).ok()
}

#[cfg(target_os = "macos")]
fn exe_path(pid: u32) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let mut buf = [0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    let pid = libc::c_int::try_from(pid).ok()?;
    // SAFETY: the buffer is valid for writes of the length passed.
    let len = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    let len = usize::try_from(len).ok().filter(|&len| len > 0)?;
    Some(OsStr::from_bytes(&buf[..len]).into())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn exe_path(_: u32) -> Option<PathBuf> {
    None
}

/// Escapes the characters notification servers treat as markup.
fn markup_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Spawns `command`, hands its stdout to `read` until EOF (`read` returns 0)
/// and reaps it, all by `deadline`. Once `abandoned`, fails with `Cancelled`.
/// On any failure the child's process group is killed and the child reaped.
fn run_helper(
    command: Command,
    deadline: Instant,
    abandoned: &dyn Fn() -> bool,
    mut read: impl FnMut(&mut ChildStdout) -> Result<usize, PromptError>,
) -> Result<ExitStatus, PromptError> {
    run_helper_observed(command, deadline, abandoned, &mut read, |_| {})
}

fn run_helper_observed(
    mut command: Command,
    deadline: Instant,
    abandoned: &dyn Fn() -> bool,
    mut read: impl FnMut(&mut ChildStdout) -> Result<usize, PromptError>,
    after_reap: impl FnOnce(&mut Child),
) -> Result<ExitStatus, PromptError> {
    if abandoned() {
        return Err(PromptError::Cancelled);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0);
    let mut child = loop {
        if abandoned() {
            return Err(PromptError::Cancelled);
        }
        match command.spawn() {
            Ok(child) => break child,
            // A just-created or concurrently updated helper can be briefly
            // busy to exec. Keep the original deadline and retry.
            Err(error) if error.raw_os_error() == Some(libc::ETXTBSY) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(PromptError::Timeout);
                }
                thread::sleep(left.min(Duration::from_millis(10)));
            }
            Err(error) => return Err(PromptError::Io(error)),
        }
    };
    let result = drain(&mut child, deadline, abandoned, &mut read)
        .and_then(|()| reap(&mut child, deadline, abandoned));
    if result.is_err() {
        // Kill the group so a shell wrapper's dialog dies too. The leader is
        // still unreaped, so its PID (the group ID) cannot have been reused.
        let pgid = libc::pid_t::try_from(child.id()).expect("PID fits pid_t");
        // SAFETY: kill takes plain integers.
        unsafe { libc::kill(-pgid, libc::SIGKILL) };
        let _ = child.wait();
    }
    after_reap(&mut child);
    result
}

fn drain(
    child: &mut Child,
    deadline: Instant,
    abandoned: &dyn Fn() -> bool,
    read: &mut impl FnMut(&mut ChildStdout) -> Result<usize, PromptError>,
) -> Result<(), PromptError> {
    let mut stdout = child.stdout.take().expect("stdout is piped");
    loop {
        if abandoned() {
            return Err(PromptError::Cancelled);
        }
        let slice = deadline.min(Instant::now() + ABANDON_POLL);
        match wait_readable(stdout.as_raw_fd(), slice) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::TimedOut && Instant::now() < deadline => {
                if abandoned() {
                    return Err(PromptError::Cancelled);
                }
                continue;
            }
            Err(e) => return Err(timeout(e)),
        }
        match read(&mut stdout) {
            Ok(0) => return Ok(()),
            Ok(_) => {}
            Err(PromptError::Io(e)) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

fn reap(
    child: &mut Child,
    deadline: Instant,
    abandoned: &dyn Fn() -> bool,
) -> Result<ExitStatus, PromptError> {
    loop {
        if let Some(status) = child.try_wait().map_err(PromptError::Io)? {
            return Ok(status);
        }
        if abandoned() {
            return Err(PromptError::Cancelled);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(PromptError::Timeout);
        }
        std::thread::sleep(left.min(Duration::from_millis(10)));
    }
}

fn timeout(error: io::Error) -> PromptError {
    match error.kind() {
        io::ErrorKind::TimedOut => PromptError::Timeout,
        _ => PromptError::Io(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pivry::prompt::{ask_secret, block_on};
    use std::{fs, os::unix::fs::PermissionsExt};

    fn helper(dir: &Path, name: &str, script: &str) -> OsString {
        let path = dir.join(name);
        fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path.into_os_string()
    }

    fn confirm(prompts: &TtyPrompts, slot: u8) -> Result<(), PromptError> {
        let req = ConfirmRequest {
            slot: pivry::Slot::try_from(slot).unwrap(),
            operation: Operation::Sign,
            forwarded: false,
            pid: Some(std::process::id()),
            guid: Some(pivry::Guid([0xab; 16])),
            card: None,
        };
        block_on(|reply| prompts.confirm(req, reply))
    }

    fn pin(prompts: &TtyPrompts) -> Result<pivry::PinCode, PromptError> {
        ask_secret(
            &pivry::Arena::new().unwrap(),
            prompts,
            SecretRequest {
                kind: SecretKind::Pin,
                card: None,
            },
        )
    }

    #[test]
    fn confirmation_helper_uses_exit_status_and_passes_prompt() {
        let dir = tempfile::tempdir().unwrap();
        // The card's short ID and the requester's PID and executable reach
        // the prompt text.
        let script = "case \"$1\" in *\"card ABABABAB slot 9A signing by pid $PPID (/\"*\")?\") \
            exit 0;; *) exit 1;; esac";
        let prompts = TtyPrompts::new(
            Some(helper(dir.path(), "confirm", script)),
            None,
            PROMPT_TIMEOUT,
        );
        assert!(confirm(&prompts, 0x9a).is_ok());
        assert!(matches!(confirm(&prompts, 0x9c), Err(PromptError::Denied)));
        let missing = TtyPrompts::new(
            Some(dir.path().join("missing").into()),
            None,
            PROMPT_TIMEOUT,
        );
        assert!(matches!(confirm(&missing, 0x9a), Err(PromptError::Io(_))));
        let none = TtyPrompts::new(None, None, PROMPT_TIMEOUT);
        assert!(matches!(
            confirm(&none, 0x9a),
            Err(PromptError::Unavailable)
        ));
    }

    #[test]
    fn askpass_pin_reads_guarded_and_rejects_oversize() {
        let dir = tempfile::tempdir().unwrap();
        let askpass = |script| {
            TtyPrompts::new(
                None,
                Some(helper(dir.path(), "pin", script)),
                PROMPT_TIMEOUT,
            )
        };
        assert_eq!(pin(&askpass("printf '1234\\nextra'")).unwrap().len(), 4);
        let too_long = pin(&askpass("printf '123456789\\n'"));
        assert!(
            matches!(too_long, Err(PromptError::Invalid)),
            "{too_long:?}"
        );
        assert!(matches!(
            pin(&askpass("printf '%064dX' 0")),
            Err(PromptError::Invalid)
        ));
        assert!(matches!(
            pin(&askpass("echo 1234; exit 1")),
            Err(PromptError::Cancelled)
        ));
    }

    #[test]
    fn new_values_are_entered_twice_and_must_match() {
        let dir = tempfile::tempdir().unwrap();
        let new_pin = |script: &str| {
            let prompts = TtyPrompts::new(
                None,
                Some(helper(dir.path(), "pin", script)),
                PROMPT_TIMEOUT,
            );
            ask_secret(
                &pivry::Arena::new().unwrap(),
                &prompts,
                SecretRequest {
                    kind: SecretKind::NewPin,
                    card: None,
                },
            )
        };
        let log = dir.path().join("asked");
        let script = format!("echo \"$1\" >> '{}'; echo 567890", log.display());
        assert_eq!(new_pin(&script).unwrap().len(), 6);
        let asked = fs::read_to_string(&log).unwrap();
        assert_eq!(asked, "New PIV PIN:\nConfirm new PIV PIN:\n");
        assert!(matches!(
            new_pin("case \"$1\" in New*) echo 5678;; *) echo 5679;; esac"),
            Err(PromptError::Mismatch)
        ));
        fs::write(&log, "").unwrap();
        let script = format!("echo \"$1\" >> '{}'; echo invalid!", log.display());
        assert!(matches!(new_pin(&script), Err(PromptError::Invalid)));
        assert_eq!(fs::read_to_string(&log).unwrap(), "New PIV PIN:\n");
        fs::write(&log, "").unwrap();
        let script = format!("echo \"$1\" >> '{}'; echo 123", log.display());
        assert!(matches!(new_pin(&script), Err(PromptError::Invalid)));
        assert_eq!(fs::read_to_string(&log).unwrap(), "New PIV PIN:\n");
        // An agent prompt names the card.
        fs::write(&log, "").unwrap();
        let script = format!("echo \"$1\" >> '{}'; echo 123456", log.display());
        let prompts = TtyPrompts::new(
            None,
            Some(helper(dir.path(), "named", &script)),
            PROMPT_TIMEOUT,
        );
        let card = Some(pivry::prompt::CardName {
            label: "work".into(),
            serial: Some(12345678),
        });
        let request = SecretRequest {
            kind: SecretKind::Pin,
            card,
        };
        assert!(ask_secret(&pivry::Arena::new().unwrap(), &prompts, request).is_ok());
        assert_eq!(
            fs::read_to_string(&log).unwrap(),
            "PIN for work (YubiKey 12345678):\n"
        );
    }

    #[test]
    fn helper_past_deadline_is_killed_and_reaped() {
        let dir = tempfile::tempdir().unwrap();
        let sleeper = helper(dir.path(), "sleeper", "echo ready\nexec sleep 5");
        let timeout = Duration::from_millis(200);
        for prompts in [
            TtyPrompts::new(None, Some(sleeper.clone()), timeout),
            TtyPrompts::new(Some(sleeper.clone()), None, timeout),
        ] {
            let started = Instant::now();
            let result = if prompts.askpass.is_some() {
                pin(&prompts).map(drop)
            } else {
                confirm(&prompts, 0x9a)
            };
            assert!(matches!(result, Err(PromptError::Timeout)), "{result:?}");
            assert!(started.elapsed() < Duration::from_secs(4));
        }

        // Inspect the same Child handle the runner killed and waited on.
        let observed = std::cell::Cell::new(false);
        let result = run_helper_observed(
            Command::new(&sleeper),
            Instant::now() + Duration::from_millis(100),
            &|| false,
            |stdout| {
                let mut bytes = [0; 8];
                stdout.read(&mut bytes).map_err(PromptError::Io)
            },
            |child| {
                assert!(child.try_wait().unwrap().is_some());
                observed.set(true);
            },
        );
        assert!(matches!(result, Err(PromptError::Timeout)), "{result:?}");
        assert!(observed.get());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn helper_retries_while_its_executable_is_busy() {
        let dir = tempfile::tempdir().unwrap();
        let program = helper(dir.path(), "busy", "echo ready");
        let writer = fs::OpenOptions::new()
            .write(true)
            .open(Path::new(&program))
            .unwrap();
        let error = Command::new(&program).spawn().unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ETXTBSY));
        let release = thread::spawn(move || {
            thread::sleep(Duration::from_millis(30));
            drop(writer);
        });
        let status = run_helper(
            Command::new(&program),
            Instant::now() + Duration::from_secs(1),
            &|| false,
            |stdout| stdout.read(&mut [0; 8]).map_err(PromptError::Io),
        );
        release.join().unwrap();
        assert!(status.unwrap().success());
    }

    /// Whether `pid` has exited. On Linux a zombie counts: reaping the
    /// orphaned grandchild is up to init or a subreaper, not the group kill.
    #[cfg(target_os = "linux")]
    fn exited(pid: libc::pid_t) -> bool {
        match fs::read_to_string(format!("/proc/{pid}/stat")) {
            // The state field follows the parenthesized command name.
            Ok(stat) => stat
                .rsplit_once(')')
                .is_some_and(|(_, rest)| rest.trim_start().starts_with('Z')),
            Err(error) => {
                error.kind() == std::io::ErrorKind::NotFound
                    || error.raw_os_error() == Some(libc::ESRCH)
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn exited(pid: libc::pid_t) -> bool {
        // SAFETY: kill takes plain integers; signal 0 only probes.
        unsafe { libc::kill(pid, 0) != 0 }
    }

    #[test]
    fn cancelled_helper_takes_its_process_group_with_it() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("pid");
        let script = format!(
            "sleep 30 & echo $! > '{0}.tmp'; mv '{0}.tmp' '{0}'; wait",
            pid_file.display()
        );
        let wrapper = helper(dir.path(), "wrapper", &script);
        let started = Instant::now();
        let result = run_helper(
            Command::new(&wrapper),
            Instant::now() + Duration::from_secs(5),
            &|| pid_file.exists() || started.elapsed() > Duration::from_secs(5),
            |stdout| stdout.read(&mut [0; 8]).map_err(PromptError::Io),
        );
        assert!(matches!(result, Err(PromptError::Cancelled)), "{result:?}");
        let pid: libc::pid_t = fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        while !exited(pid) {
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "grandchild survived"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }
}
