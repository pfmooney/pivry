// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `pivry agent status|unlock|lock|reload`: control requests to the agent on
//! `SSH_AUTH_SOCK`.

use crate::{cli::ControlCommand, error::Failure, prompt::TtyPrompts};
use pivry::{
    Arena, SecretBuffer, TerminalText,
    agent::{CardState, CardStatus, Status},
    agent_proto::control::{
        ControlReply, ControlRequest, decode_control_reply, encode_control_request_into,
    },
    known_cards::{self, KnownCards, guid_hex},
    prompt::{CardName, SecretKind, SecretRequest, ask_secret},
};
use std::{
    error::Error,
    fmt::Write as _,
    io::{Read, Write},
    os::unix::net::UnixStream,
    time::Duration,
};

const REFUSED: &str = "the agent refused: the connection is forwarded, `control` in \
                       agent.toml does not allow this client, or it is not a pivry agent";

/// Beyond the agent's own 120-second card and prompt deadline.
const REPLY_TIMEOUT: Duration = Duration::from_secs(130);

/// Why a control request did not succeed.
pub(crate) enum CallError {
    /// Not permitted from here, or not a pivry agent.
    Refused,
    /// Permitted, but failed; the agent says why.
    Failed(String),
    Broken(Failure),
}

impl From<CallError> for Failure {
    fn from(error: CallError) -> Self {
        match error {
            CallError::Refused => REFUSED.into(),
            CallError::Failed(text) => TerminalText(&text).to_string().into(),
            CallError::Broken(failure) => failure,
        }
    }
}

struct Client {
    stream: UnixStream,
    arena: Arena,
}

impl Client {
    fn connect(arena: &Arena) -> Result<Self, Failure> {
        let socket = std::env::var_os("SSH_AUTH_SOCK").ok_or("SSH_AUTH_SOCK is not set")?;
        let unreachable = |error| format!("cannot reach the agent: {error}");
        let stream = UnixStream::connect(socket).map_err(unreachable)?;
        stream
            .set_read_timeout(Some(REPLY_TIMEOUT))
            .map_err(unreachable)?;
        Ok(Self {
            stream,
            arena: arena.clone(),
        })
    }

    fn call(&mut self, request: &ControlRequest<'_>) -> Result<Vec<u8>, CallError> {
        let broken = |error| CallError::Broken(format!("agent request: {error}").into());
        let body = self.exchange(request).map_err(broken)?;
        match decode_control_reply(&body).map_err(|e| broken(e.into()))? {
            ControlReply::Done(text) => Ok(text.to_vec()),
            ControlReply::Failed(text) => {
                Err(CallError::Failed(String::from_utf8_lossy(text).into()))
            }
            ControlReply::Refused => Err(CallError::Refused),
        }
    }

    /// The request frame is guarded, since unlock carries a PIN.
    fn exchange(&mut self, request: &ControlRequest<'_>) -> Result<Vec<u8>, Box<dyn Error>> {
        let mut frame = SecretBuffer::new(&self.arena, 512)?;
        encode_control_request_into(request, &mut frame)?;
        self.stream.write_all(frame.expose())?;
        let mut header = [0; 4];
        self.stream.read_exact(&mut header)?;
        let mut body = vec![0; pivry::agent_proto::frame_len(&header)?.expect("four bytes read")];
        self.stream.read_exact(&mut body)?;
        Ok(body)
    }

    fn status(&mut self) -> Result<Status, Failure> {
        let text = String::from_utf8(self.call(&ControlRequest::Status)?);
        let status = text.ok().and_then(|text| basic_toml::from_str(&text).ok());
        status.ok_or_else(|| "malformed agent status".into())
    }
}

/// On Linux, making this process non-dumpable can prevent the agent from
/// reading `/proc/<pid>/exe` at accept. For unlock, wait for the status
/// reply on the same connection before calling `harden`, then read the PIN.
pub fn run(
    arena: &Arena,
    command: &ControlCommand,
    harden: impl FnOnce() -> Result<(), Failure>,
) -> Result<(), Failure> {
    let mut client = Client::connect(arena)?;
    match command {
        ControlCommand::Status { json } => {
            let status = client.status()?;
            print!(
                "{}",
                if *json {
                    status_json(&status)
                } else {
                    status_text(&status)
                }
            );
        }
        ControlCommand::Reload => {
            let text = client.call(&ControlRequest::Reload)?;
            println!("Reloaded");
            print_text(&text);
        }
        ControlCommand::Lock(cards) => {
            let all = [String::new()];
            for card in if cards.is_empty() { &all[..] } else { cards } {
                client.call(&ControlRequest::Lock {
                    card: card.as_bytes(),
                })?;
            }
        }
        ControlCommand::Unlock(cards) => {
            let status = client.status()?;
            harden()?;
            unlock(arena, &mut client, &status, cards)?;
        }
    }
    Ok(())
}

fn print_text(text: &[u8]) {
    if !text.is_empty() {
        println!("{}", TerminalText(&String::from_utf8_lossy(text)));
    }
}

/// One prompt per card, naming it; without `cards`, every present served
/// card that is locked.
fn unlock(
    arena: &Arena,
    client: &mut Client,
    status: &Status,
    cards: &[String],
) -> Result<(), Failure> {
    // (name sent to the agent, label prompted, serial)
    let targets: Vec<(String, String, Option<u32>)> = if cards.is_empty() {
        let locked = (status.cards.iter()).filter(|c| c.state == CardState::Locked);
        let target = |c: &CardStatus| (c.label.clone(), c.label.clone(), c.serial);
        locked.map(target).collect()
    } else {
        // An unreadable known_cards leaves each name to the agent.
        let paths = crate::paths(None);
        let trust = paths.and_then(|paths| Ok(known_cards::load(&paths.known_cards)?));
        let target = |name: &String| {
            let card = trust.as_ref().map(|trust| known(trust, status, name));
            let (label, serial) = match card.unwrap_or(Ok(None))? {
                Some(card) => (card.label.clone(), card.serial),
                None => (name.clone(), None),
            };
            Ok::<_, Failure>((name.clone(), label, serial))
        };
        cards.iter().map(target).collect::<Result<_, _>>()?
    };
    if targets.is_empty() {
        let mut message = "no present card is locked".to_owned();
        if !status.note.is_empty() {
            let _ = write!(message, ": {}", TerminalText(&status.note));
        }
        return Err(message.into());
    }
    for (name, label, serial) in targets {
        let request = SecretRequest {
            kind: SecretKind::Pin,
            card: Some(CardName {
                label: label.clone(),
                serial,
            }),
        };
        let pin = ask_secret(arena, &TtyPrompts::terminal(), request)
            .map_err(|error| format!("PIN prompt: {error}"))?;
        let pin = pin.protected();
        let request = ControlRequest::Unlock {
            card: name.as_bytes(),
            pin: pivry::ProtectedSlice::full(&pin),
        };
        client.call(&request)?;
        println!("Unlocked {}", TerminalText(&label));
    }
    Ok(())
}

/// The served card `name` names, for the prompt, found as the agent finds
/// it, so a name it would refuse fails before a PIN is read.
fn known<'a>(
    cards: &KnownCards,
    status: &'a Status,
    name: &str,
) -> Result<Option<&'a CardStatus>, Failure> {
    let guid = guid_hex(&cards.resolve(name)?.guid);
    let served = |c: &&CardStatus| !matches!(c.state, CardState::Unserved(_));
    Ok(status.cards.iter().filter(served).find(|c| c.guid == guid))
}

fn status_text(status: &Status) -> String {
    let mut out = String::new();
    for card in &status.cards {
        let guid = TerminalText(card.guid.get(..8).unwrap_or(&card.guid)).to_string();
        let state = match &card.state {
            CardState::Absent => "absent",
            CardState::Locked => "present, locked",
            CardState::Unlocked => "present, unlocked",
            CardState::Unserved(why) => why,
        };
        let serial = card
            .serial
            .as_ref()
            .map(|s| format!(" (YubiKey {s})"))
            .unwrap_or_default();
        let label = TerminalText(&card.label).to_string();
        let state = TerminalText(state);
        let _ = writeln!(out, "{label:<12} {guid:<8}  {state}{serial}");
    }
    if !status.note.is_empty() {
        let _ = writeln!(out, "{}", TerminalText(&status.note));
    }
    out
}

fn status_json(status: &Status) -> String {
    use crate::render::json_escape;
    let cards = (status.cards.iter()).map(|card| {
        let text = |s: Option<String>| s.map_or("null".into(), |s| format!("\"{}\"", json_escape(&s)));
        let (served, present, unlocked, state) = match &card.state {
            CardState::Absent => (true, false, false, None),
            CardState::Locked => (true, true, false, None),
            CardState::Unlocked => (true, true, true, None),
            CardState::Unserved(why) => (false, true, false, Some(why.clone())),
        };
        let (serial, state) = (text(card.serial.map(|s| s.to_string())), text(state));
        format!(
            "{{\"label\":\"{}\",\"guid\":\"{}\",\"serial\":{serial},\"served\":{served},\"present\":{present},\"unlocked\":{unlocked},\"state\":{state}}}",
            json_escape(&card.label),
            json_escape(&card.guid),
        )
    });
    let cards: Vec<_> = cards.collect();
    let note = json_escape(&status.note);
    format!("{{\"note\":\"{note}\",\"cards\":[{}]}}\n", cards.join(","))
}

/// For `forget` and `revoke`: ask a running agent to reload. `None` when
/// there is no agent to ask, or it refused; `Some(Err)` when the trust
/// change applied but the config did not reload.
pub(crate) fn reload_running(arena: &Arena) -> Option<Result<(), String>> {
    match Client::connect(arena).ok()?.call(&ControlRequest::Reload) {
        Ok(_) => Some(Ok(())),
        Err(CallError::Failed(error)) => Some(Err(error)),
        Err(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unlock_finds_a_card_as_the_agent_does() {
        let guid = |start: &str| format!("{start:0<32}");
        let cards = KnownCards::parse(&format!(
            "{} work none\n{} backup none\n{} 01 none\n{} spare none\n@revoked {} old none\n",
            guid("01AB"),
            guid("01CD"),
            guid("FF"),
            guid("01CE"),
            guid("77"),
        ))
        .unwrap();
        let card = |label: &str, start: &str| CardStatus {
            label: label.into(),
            guid: guid(start),
            serial: None,
            state: CardState::Absent,
        };
        let status = Status {
            note: String::new(),
            cards: vec![
                card("work", "01AB"),
                card("backup", "01CD"),
                card("01", "FF"),
            ],
        };
        let label = |name| known(&cards, &status, name).map(|c| c.map(|c| c.label.clone()));
        assert_eq!(label("work").ok(), Some(Some("work".into())));
        assert_eq!(label("01").ok(), Some(Some("01".into())), "a label wins");
        assert_eq!(label("01cD").ok(), Some(Some("backup".into())));
        assert_eq!(label("01a").ok(), Some(Some("work".into())), "odd length");
        assert_eq!(label("01ce").ok(), Some(None), "not served");
        // Unserved and revoked entries count, as they do in the agent.
        for (name, reason) in [
            ("01c", "several"),
            ("77", "revoked"),
            ("nosuch", "no enrolled"),
        ] {
            let error = label(name).unwrap_err().message;
            assert!(error.contains(reason), "{name}: {error}");
        }
    }

    #[test]
    fn status_renders_as_text_and_json() {
        let status = Status {
            note: String::new(),
            cards: vec![
                CardStatus {
                    label: "work".into(),
                    guid: "0123456789ABCDEF".into(),
                    serial: Some(12345678),
                    state: CardState::Unlocked,
                },
                CardStatus {
                    label: "b\"\x1b".into(),
                    guid: "FE".repeat(16),
                    serial: None,
                    state: CardState::Absent,
                },
                CardStatus {
                    label: String::new(),
                    guid: "ABCDEF01".into(),
                    serial: None,
                    state: CardState::Unserved("unknown, not served".into()),
                },
            ],
        };
        let text = status_text(&status);
        assert!(text.starts_with("work         01234567  present, unlocked (YubiKey 12345678)\n"));
        assert!(text.contains("FEFEFEFE  absent\n") && !text.contains('\x1b'));
        assert!(
            text.contains("             ABCDEF01  unknown, not served\n"),
            "{text}"
        );
        let json = status_json(&status);
        assert!(json.contains("{\"label\":\"work\",\"guid\":\"0123456789ABCDEF\",\"serial\":\"12345678\",\"served\":true,\"present\":true,\"unlocked\":true,\"state\":null}"));
        assert!(json.contains("\"label\":\"b\\\"\\u001b\"") && json.contains("\"serial\":null"));
        assert!(json.contains("\"state\":\"unknown, not served\""));
    }
}
