# Development and verification

## First checkout

Use Rust 1.88 or newer and a native linker. On macOS, install the Xcode
Command Line Tools and use the system PC/SC framework. On Linux, install
the pcsc-lite development library (`libpcsclite-dev` on Debian and Ubuntu).
Hardware access also requires a running PC/SC service such as `pcscd`.

Neither a pivy source tree nor an OpenSSH build is required. With
rustup, install the verification tools and fetch the locked dependencies
once while online.

```sh
rustup component add clippy rustfmt
cargo fetch --locked
```

## Workspace checks

Run the workspace checks from the repository root after each change.

```sh
cargo test --workspace --locked --offline -q
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo fmt --all --check
```

To browse the library APIs and internal design comments, run
`cargo doc --workspace --no-deps --document-private-items --locked --offline`
and open `target/doc/pivry/index.html`. The CLI modules are under
`target/doc/pivry_cli/`.

Tests use scripted transports, a simulated card and synthetic reader
events. No physical token is needed. The full suite needs permission to
create local Unix sockets, open pseudo-terminals and start child processes.
For changes involving real readers or firmware, see the
[hardware checklist](hardware.md).

## Review guidelines

- Keep the [agent's ordering and trust checks](architecture.md) intact.
  Test both a successful operation and a change of state while it waits.
  The [agent tests](../crates/pivry-core/src/agent/tests.rs) exercise workers
  and prompts. The [control tests](../crates/pivry-core/src/agent/control/tests.rs)
  cover multiple cards, reader events and trust changes.
- Check [sensitive data handling](sensitive-data.md) when adding a new
  input, temporary allocation, output or log event. Use disposable test
  credentials and synthetic labels and hostnames in fixtures. Document
  how captured or generated fixtures were made.
- Keep user-visible behavior in sync with the
  [compatibility guide](compatibility.md). When adding wire formats,
  compare against independent captures in addition to round-trip tests.

## Diagnostics

The CLI installs the tracing subscriber. By default it logs warnings and
errors from all crates to stderr. On commands that accept them, `-d`, `-dd`
and `-ddd` select info, debug and trace. `RUST_LOG` overrides these flags
and the default filter.

Log the event and the minimum fields needed to explain it. Keep secrets,
SSH frames, certificate contents, GUIDs, serials, reader names, paths,
client-supplied extension names and prompt helper output out of logs.
Review error and debug formatting before logging a type. Card labels may
appear in logs, so remove them before sharing a report. For APDU tracing,
use [the PIV tracer](../crates/piv/src/tracing_apdu.rs), which permits only
recognized shapes at trace level and otherwise redacts the bytes.

## Seeded wire property tests

These tests need no card, socket, network, or extra dependencies. Run each
group independently:

```sh
cargo test -p pivry-piv --lib fuzz_tests --offline
cargo test -p pivry-agent-proto --test fuzz_parsing --offline
cargo test -p pivry-core --lib fuzz_framing --offline
```

Set `PIVRY_FUZZ_SEED` to a decimal `u64` to replay a different input sequence,
for example `PIVRY_FUZZ_SEED=123 cargo test -p pivry-piv --lib fuzz_tests --offline`.
The protocol tests have their own `fuzz_parsing` test binary. The PIV APDU
and socket framing tests run by name in their crate's library test binary
because they exercise private primitives and state.

The PIV tests check TLV bounds and length round trips, randomized APDU replies,
61xx continuation behavior, and payload chunk assembly. The protocol test
checks that decoded request slices remain within guarded input, that each
decoded request re-encodes to its original frame, and that frames complete at
the declared boundary. The socket test varies read splits and
checks framing agreement plus shared-budget restoration after reset and drop.
These are seeded property tests, not coverage-guided fuzzing; a failing seed is
reproducible with the commands above.
