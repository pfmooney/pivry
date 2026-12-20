# Agent PIN caching

Two agents share this policy. `pivry agent run` serves cards enrolled in
[`known_cards`](known-cards.md) under `agent.toml` (below). `pivy-agent`
(pivry reached through a link of that name) takes pivy's flags, serves the
one card `-g` names, and reads neither file. It rejects `-c`, `-k`, `-E`,
`-i`, `-Z`, `-z` and a command to run; `-P` is refused, as in pivy. Where
the two agents differ, this page says so.

pivy retains a verified PIN for later agent operations. pivry can run
without retaining it; this is an intentional behavior difference.

The agent caches verified PINs by default. `--no-pin-cache` (on `pivry agent
run` and `pivy-agent`) disables caching for that run; `pin_cache =
"disabled"` does so per card.
In this mode, each private operation requests a fresh PIN from `SSH_ASKPASS`
or `/dev/tty`; the PIN stays in guarded memory only for that operation. A
nonempty SSH `unlock` verifies its PIN but does not retain it, and an empty
`unlock` reports no cached PIN. Operations requiring a PIN fail when no PIN is
available. Confirmation approvals are a separate cache and are unaffected.

## Card authentication

Differs from pivy: no trust on first use. pivy pins the card-authentication
(9E) key it first sees. `pivry agent run` pins the key `pivry agent enroll`
recorded in `known_cards` (an entry with `none` behaves as without `-K`);
`pivy-agent` pins one only when given `-K <ssh public key>`.

- With `-K`, every session on a newly found or unexpectedly reconnected card
  first has the 9E key sign a random
  challenge, before any PIN is sent. A reset by another program (another
  agent, `pivry tool`, scdaemon) is such a reconnect. A missing, different
  or failing 9E key counts as card loss: the cached PIN is cleared and the
  operation fails. A cached PIN survives a reconnect, including one after
  another program's reset, when the card passes. The
  agent's own transaction-end reset is acknowledged without another 9E
  challenge when the reader's insertion/removal counter is unchanged. The CLI
  also requires a new challenge before PIN use once the previous successful
  challenge is 10 minutes old; idle checks never challenge 9E.
- Without `-K`, the cached PIN is dropped whenever the card is lost, found
  again or reconnected, including after a reset by another program, and
  never sent to it. The operation that finds the reconnect fails if it needed
  the cached PIN; later ones prompt for the PIN again, or unlock again.

While it holds a card handle, the CLI checks PC/SC reader status every 30
seconds with a cached PIN and every 120 seconds otherwise. It checks again
before using a cached PIN. These checks send no card command. Removal, a
changed insertion/removal counter, or an uncertain status clears the cached
PIN immediately. A later request may reselect the card, but must obtain a new
PIN after such a change.

## Lock and unlock

- Differs from pivy: `lock`, `unlock` and remove-all fail on connections that
  `session-bind@openssh.com` marked as forwarded (or refused). A client that
  never binds looks local; OpenSSH before 8.9 forwards without binding.
- Differs from pivy: `unlock` reads the PIN status first and refuses, without
  sending the PIN, when at most one attempt remains or the PIN is blocked.
  Unlock the card with PIV tooling outside the agent. `pivry agent unlock`
  keeps the same floor.
- `pivry agent unlock [CARD...]` prompts on its own terminal, once per card
  ("PIN for work (YubiKey 12345678)"), and sends the PIN to the agent; `lock
  [CARD...]` drops cached PINs, `status [-j]` lists the served cards and
  `reload` re-reads both files. They use extensions on `SSH_AUTH_SOCK`
  (`unlock@pivry.org`, `lock@pivry.org`, `status@pivry.org`,
  `reload@pivry.org`), allowed per `control`:
  - `"pivry"` (the default on Linux): only a client running the agent's own
    executable, on a connection not marked forwarded. A forwarded connection
    reaches the agent through the local `ssh`, so it fails this check even
    without `session-bind`. After an upgrade the agent's executable differs
    from the new CLI's; requests then fail with "agent binary replaced;
    restart the agent". The check exists only on Linux and is forwarding
    protection, not a boundary against code running as your user, which can
    pass it (for example by exec'ing pivry on a connected socket).
  - `"local"` (the default elsewhere; `"pivry"` is refused there): any client
    on a connection not marked forwarded. An unbound connection counts as
    local.
  - `"any"`: forwarded connections too; the agent warns at startup.

  Plain `ssh-add -x/-X` and remove-all keep the rules above under every
  setting.
- `pivry agent run` serves every served card present at once, each with
  its own worker and PIN cache. Plain `ssh-add -X` unlocks a card only when
  it is the only card present (locked or not) or exactly one present card
  is locked (an empty PIN checks the one present card holding a PIN);
  otherwise it fails without sending the PIN, so no card loses a retry to
  another card's PIN. Name the card with `pivry agent
  unlock CARD` instead. `ssh-add -x` and remove-all lock every card;
  `pivry agent lock CARD` locks that card only.

## Several cards (`pivry agent run`)

- A reader monitor (PC/SC `SCardGetStatusChange`) notices insertion and
  removal. Removing a card, or moving it to another reader, drops its
  cached PIN at once. A card two readers both claim (same GUID) is used in
  neither.
- Keys are listed in config order with comments `label/slot`, e.g.
  `work/9a`; a request goes to the card that listed the key. A key present
  on two cards at once is left out of the listing and refused, with a
  warning naming both cards.
- A card should be used by only one agent at a time, and little enforces
  that: a second agent on the same socket path fails to start, but agents on
  different sockets each serve any card they are given. PC/SC transactions
  keep their operations from interleaving, so nothing breaks, but usability
  suffers. An agent resets the card after each operation that sends the PIN,
  and each reset makes the other agents reconnect and re-check the card (see
  "Card authentication"): with a 9E key they repeat the challenge and keep
  their cached PIN; without one they drop it and prompt again. `pivry tool …`
  and `enroll` have the same effect when they send a PIN or management key;
  commands that only read the card leave it, and the agent's PIN, alone.
- An unknown card is never served. Each insertion is logged once, without
  any identifier ("unknown card; run `pivry agent enroll LABEL`"), and
  `status` lists it as "unknown, not served" with a short GUID.
- `pivy-agent` is unchanged: one card, from `-g`, no monitor.

## Confirmation

Confirmation is off by default. To enable it, set `SSH_CONFIRM` to a
trusted confirmation program before starting the agent. If it is unset,
the agent uses `SSH_ASKPASS` with `SSH_ASKPASS_PROMPT=confirm`. A missing
helper, an error or a timeout denies the operation. The agent can read
a PIN from the terminal, but it requires a helper for confirmation.

`-C` (`confirm = "cached"`) prompts for private operations on local and
forwarded connections alike. Under `pivry agent run` an approval covers only
the card and slot its prompt named; `pivy-agent` keys by peer alone, as pivy.
An approval is cached per socket, and across sockets only for the same
OS-reported UID, PID and binding class. A socket's approval renews with each
request it covers, so it lasts while that socket keeps making requests less
than 15 seconds apart. A new socket from the same peer reuses it only within
15 seconds of the peer entry's last renewal: the approval, or a hit made
through the peer entry. Hits on a socket's own approval do not renew the peer
entry, so a reconnect later than that prompts again even if the old socket
stayed busy.
`-CC` (`confirm = "always"`) prompts for every private operation without that cache. An
authentication session binding does not exempt a request: its host key is
supplied by the client, so even a valid signature does not establish local
origin. An unverifiable forwarding binding still restricts lock, unlock and
remove-all on that connection.

## Clients

- Peer UIDs other than root and the agent's effective UID are refused, as in
  pivy; `-u USER` (repeatable) allows more, `-U` allows any. Peers whose
  credentials the OS cannot report are refused unless `-U`.
- Without `-u`/`-U` the socket is owner-only; with either it follows the
  umask, as in pivy. The default socket's directory stays private, so other
  users need a reachable path given with `-a`.
- Not in pivy: a client idle for 5 minutes, taking over 10 seconds to send
  a started request or take its reply, or waiting over 120 seconds for one
  card job or prompt is disconnected. At most 32 distinct prompts may be active;
  further operations needing a new prompt receive agent failure. Clients may
  still wait on a shared prompt or run operations needing no prompt. All clients
  share 1 MiB of request storage beyond 4 KiB each; a client that would exceed
  it is disconnected. At most 128 clients may be connected at once.
  When full, the agent closes new connections until a slot becomes available.

The agent shows prompts one at a time, and each card runs one job at a time.
A request's 120-second wait starts when it suspends, so it can time out while
queued, before its prompt appears or its card job starts. Expired queued
prompts are skipped. A running PC/SC call can outlast the deadline and
delay later requests for that card, including a multi-card listing that
needs its reply. See [timeouts and failure](architecture.md#timeouts-and-failure).

## Config and files

`pivry agent run` reads `agent.toml` from `$PIVRY_CONFIG_DIR`, falling
back to `$XDG_CONFIG_HOME/pivry` (`~/.config/pivry`). The optional
`--config PATH` selects a different file for that run only.

`known_cards` lives in `$PIVRY_STATE_DIR`, then `state_dir` from the
selected config, then `$XDG_STATE_HOME/pivry` (`~/.local/state/pivry`),
in order of precedence. A relative `PIVRY_*_DIR` is relative to the
current directory. A relative `state_dir` is relative to the directory
holding the config, and `~` and `~/…` are under `$HOME` (`~user` is
unsupported). A relative `XDG_*` is ignored.

Tools, enrollment, revocation and the name check before `unlock` use
the default config path. If a custom config changes `state_dir`, set
the same absolute `PIVRY_STATE_DIR` for all commands, including the
agent, to keep them on the same trust store.

This example assumes a card already enrolled as `work`. Omit `control`
to keep the platform default, `"pivry"` on Linux and `"local"` on macOS.

```toml
# control = "pivry"       # Linux only. Other choices are "local" and "any".
# cards = ["work"]        # the exact served set
# state_dir = "/path"     # fixed while the agent runs
[defaults]
slots = "9a"              # -S syntax, starting from no slots
confirm = "never"         # "cached" | "always"
pin_cache = "enabled"     # "disabled"
[card.work]               # label or GUID prefix from known_cards
# confirm = "always"      # requires a confirmation helper
# slots = "9a,9d"         # expose the key management slot as well
# allow_9d = true         # allow signing with an exposed 9D key
```

A card name (`--card`, `cards`, `[card.NAME]`, the operands of `unlock`,
`lock`, `forget` and `revoke`, and `-g` of `enroll` and `pivry tool`) is an
enrolled label or a GUID prefix. See [card names](known-cards.md#card-names).

The served cards are the first given of `--card`, `cards`, the `[card.*]`
sections, or every enrolled card. Policy comes from `run` flags, then the
card's section, then `[defaults]`; by default only 9A is exposed. A name that
is not enrolled, or is revoked, fails startup. `reload` applies a config only
if it is valid (otherwise the old policy stays and the error is returned);
changes to `known_cards` always apply. See
[trust rechecks](known-cards.md#the-agent) for revocation, replacement
and invalid file handling.
