# Architecture

The CLI and the SSH agent use the same PIV protocol implementation.
Start with the layer that makes the decision you want to change.

| Crate | Responsibility |
| --- | --- |
| [pivry-buffers](../crates/buffers/src) | Guarded allocation, borrowed views, bounded encoding and secure output |
| [pivry-pcsc](../crates/pcsc/src) | PC/SC bindings, reader monitoring, card transactions and recovery |
| [pivry-piv](../crates/piv/src) | PIV commands, response parsing, status words, credential types, YubiKey extensions and a test simulator |
| [pivry-agent-proto](../crates/agent-proto/src) | SSH agent frames, request and response codecs, including control extensions |
| [pivry-core](../crates/pivry-core/src) | Card selection, trust, tool operations, agent policy and runtime, SSH and X.509 conversion |
| [pivry](../crates/pivry/src) | Command-line tool: argument parsing, paths, prompts, output, logging and process lifecycle |

## Card access

Tool operations validate their inputs before opening a card where
possible. A `CardSource` supplies sessions to the tool or agent backend.
The production source uses PC/SC. The simulator implements the same
`piv::Transport` as a PC/SC transaction, so tests can exercise the actual
command encoding and response parsing without hardware.

Keep status-word handling in the protocol and library layers. A CLI
should be able to act on a typed error such as `WrongPin` or `Blocked`.
An authentication command arms the transport for a reset at transaction
end unless the card definitively rejected authentication. This includes
the case where the reply was lost and the caller cannot tell whether the
card accepted the credential.

## Agent execution

The [socket loop](../crates/pivry-core/src/agent/socket.rs) owns connections,
policy, the card table, job queues and PIN caches. Each card has a
[worker](../crates/pivry-core/src/agent/worker.rs) with its own backend and a
thread started on first use. Each PC/SC card has a private context.
Waiting for a touch or another program's transaction must leave the loop
free to accept clients, handle locks and dispatch work to other cards.

A reader monitor reports insertions and removals to the loop.
`pivry agent run` assigns a worker to an enrolled, selected GUID seen in
exactly one readable reader. The single-card `pivy-agent` interface
uses one fixed worker and no monitor. Reader reports, prompt replies
and worker results all enter the loop through the
[completion queue](../crates/pivry-core/src/agent/completions.rs).

### Following a signing request

1. The socket reads a frame into guarded storage. A client can have one
   request outstanding. When work must wait, the loop records a ticket
   and a stage. It decodes the original frame again on resume, so the
   continuation need only identify the result it expects. See
   [sensitive data](sensitive-data.md) for exceptions when constructing
   worker jobs.
2. [Dispatch](../crates/pivry-core/src/agent/dispatch.rs) routes the requested
   public key using the latest listings. A client may already know the
   key, so routing can trigger a listing. A listing asks present cards
   concurrently and waits for all replies. Two cards exposing the same
   key make it ambiguous and the agent refuses it.
3. The worker resolves the slot. The loop checks slot policy and arranges
   confirmation and PIN prompts as needed. A confirmation error denies
   the operation. Several requests for one card can share a PIN prompt.
4. The loop rechecks trust before handing off a job. The worker checks
   that the slot still holds the requested key. A listing or a card
   change during a prompt could otherwise cause a different key to sign.
5. The loop applies the reply's effects, including PIN revocation and
   listing changes, **before** handing off the next job for that card.
   The requesting client may already have disconnected.

### Which state is still valid?

Three values in the [card table](../crates/pivry-core/src/agent/mod.rs)
answer different questions.

| Value | What it guards |
| --- | --- |
| `CardId` | One worker's lifetime. A reinserted card can have the same GUID and a different worker. |
| `Generation` | The card and policy under which a prompt or key operation was authorized. A changed generation invalidates pending approvals and queued key operations. |
| `Epoch` | PIN revocations. A lock advances the epoch even when the cache is empty, preventing a late success from restoring a PIN already submitted for verification. |

A job that needs the cached PIN receives it only when its worker is
ready and the PIN is still cached. The worker checks presence
and compares the count of unauthenticated sessions against the count
stored with the PIN. A failed presence probe revokes the PIN. The loop
schedules periodic probes only for idle workers so an overdue probe
cannot cause a busy loop.

Lock prevents further grants from the old cache. Work already handed to
the worker can finish with the PIN it holds. When a card is removed,
moved or loses trust, the loop retires it, clears its cache and fails
queued jobs. A running job on a retired card cannot return success or
populate a replacement worker's cache.

### Timeouts and failure

The 120-second client deadline applies to each wait, including queue
time. Once a prompt starts, the CLI gives the helper or terminal read
30 seconds. Disconnecting a client removes its queued work. A running PC/SC
call can remain blocked indefinitely, delaying later jobs on that worker
and listings that need it. The loop still processes the PIN effects of a
completed job even if it discards the client reply. Shutdown detaches
workers. A worker panic aborts the process to avoid leaving a dead worker
in service.

### Local control

The CLI sends control requests over the SSH agent socket. On Linux the
default policy checks the peer executable at accept time. Making the CLI
non-dumpable too early can prevent the agent from reading
`/proc/<pid>/exe`. For this reason `unlock` first gets a status reply,
then hardens the process before reading a PIN from the terminal and
sending it over that same connection.
See [control policy](pin-caching.md#lock-and-unlock) for the limits of
this forwarding protection.
