# Handling sensitive data

The design goal is to keep PINs, private keys, shared secrets and inputs
to private operations in protected storage throughout their lifetime in
pivry. See [known exceptions](#known-exceptions) for the current limits. A
whole command or message may go into protected storage even when only some of
its fields are sensitive. Keeping the whole unit together is often simpler and
avoids accidental copies at the boundary between fields.

## Design constraints

- Receive incoming data into guarded storage from the first byte, including
  any header used to decide how the rest is buffered. Construct sensitive data
  **in place** in `SecretBuffer` or a guarded destination built on it. A type
  that merely *describes* sensitive bytes is not safe if its constructor first
  materializes them in an ordinary stack object, `String`, or `Vec` and only
  later copies them to protected storage.
- Prefer builders that hold borrowed inputs and write directly into a guarded
  destination. Parse from borrowed slices of protected storage. Do not create
  unprotected intermediate commands or responses containing sensitive bytes.
- Sensitive decoders borrow from `ProtectedView` or a checked
  `ProtectedSlice`; sensitive encoders use `ProtectedEncode` with a
  `ProtectedWriter` from `buffers`. The protected storage traits exclude
  ordinary slices and heap buffers. Use `write_in_place` for direct
  construction.
- Bound untrusted sizes before allocation and encoding. Check available
  capacity before each write, and retain only the committed length.
- Start with a small guarded buffer (roughly one or two pages). Use a large
  ordinary buffer only after positively identifying the content as
  non-sensitive; keep unknown or uncertain content guarded.
- `ReceiveBuffer::ensure_spare` may reject a size request. Guarded storage is
  fixed capacity for ordinary writes; use `SecretBuffer::grow_to` when a bounded
  protocol frame actually needs more room. It moves committed bytes to a new
  arena region and wipes the old one before returning.
- The application creates one `buffers::Arena` and passes it to every library
  that allocates guarded storage; there is no global arena. Every release of
  arena memory (drop, growth, clear, truncation, unmapping) zeroes it first.
- Keep protected storage through I/O and downstream calls. Clear it on reuse;
  dropping it wipes its entire accessible region, including unused capacity.
  Avoid logging or formatting sensitive bytes.
- Review any API that takes or returns owned bytes: it may create a copy
  outside protected storage. The caller and callee must agree where sensitive
  bytes are first written and when they are cleared.

## API guardrails

Give sensitive values opaque, non-`Clone` types with private fields backed by
guarded storage. Make their parsers borrow from a guarded owner and their
encoders write to a guarded destination; avoid general `Vec` conversions or
generic buffer traits that also admit heap storage. These types prevent many
accidental copies, but cannot prove that caller-supplied source bytes were
protected before reaching the API.

These rules minimize avoidable copies made by this application. They cannot
remove bytes already present in process arguments or caller-owned strings and
buffers, kernel buffers, CPU registers, or third-party cipher key schedules.
`SecretBuffer` memory comes from the arena's locked chunks, without guard
pages.

## Agent files and control

- `known_cards` holds GUIDs, labels and 9E public keys; `agent.toml` holds
  policy and card names. Neither holds a secret, and both are read into
  ordinary heap memory. `known_cards` decides which card a cached PIN is
  used with, so pivry refuses it when others could write it
  (see [permissions](known-cards.md#permissions)). `agent.toml` has no permission
  check.
- On Linux, `pivry agent unlock` attempts to make itself non-dumpable
  [after the status reply](architecture.md#local-control). It reads each PIN from its
  terminal into guarded memory, and encodes the `unlock@pivry.org` request into
  a guarded buffer. The agent receives the frame into guarded memory like
  any request. agent-proto hands the PIN on as a `ProtectedSlice` of that
  frame, and the agent copies it into a guarded `PinCode`. Like an
  `ssh-add -X` PIN, it passes through kernel socket buffers.

## Known exceptions

- The agent receives SSH requests in guarded storage, but copies messages
  to sign and precomputed digests into ordinary `Vec<u8>` values for card
  jobs. `pivry tool sign` also reads its input into an ordinary vector.
  These copies have no arena locking or wiping guarantees, even with
  `--strict-memory`.
- `pivry tool import` parses the OpenSSH private key with the `ssh-key`
  crate, which decodes it, and decrypts an encrypted one, into ordinary heap
  memory; for RSA the `rsa` crate then builds its key there too. pivry
  copies the private components into guarded storage straight away. The
  input and passphrase stay guarded, and the heap key types zeroize on drop,
  but they are not locked while they live.
- A PIN or PUK given with `-P`, or a hex management key given to `-K` or
  `set-admin`, stays in the process arguments, visible to other processes
  (`ps`), and the CLI copies it into heap strings while parsing. The tool
  copies each value into guarded storage before use. A PIN prompt, or
  `@file` for a management key, avoids both copies.

## Arena protection

- Each chunk is `mlock`ed. On Linux it is also `MADV_DONTDUMP` and
  `MADV_WIPEONFORK` (falling back to `MADV_DONTFORK` before Linux 4.14), so
  children see zeros or nothing. On macOS, `minherit(VM_INHERIT_NONE)` removes
  the mapping from children; there is no per-region dump exclusion, so the CLI
  sets `RLIMIT_CORE` to 0 at startup.
- `Arena::new()` is lenient: a chunk whose protection fails is still used,
  `tracing` warns once per arena, and `Arena::protection().is_degraded()`
  reports it. `Arena::strict()` unmaps such a chunk and fails the allocation.
- The CLI is lenient by default. Its default log filter (`warn`) shows
  that warning on stderr unless `RUST_LOG` overrides it.
  `--strict-memory` (any personality) selects the strict arena;
  a protection failure is then an error exit, at startup for the first chunk.
- Page runs are best fit and never span chunks. A size-class page with no live
  slots returns to those runs. A chunk with no live allocation is wiped,
  unlocked and unmapped, except that up to `max(1, ⌊log2 peak⌋)` free chunks
  are kept as spares, where `peak` is the most chunks ever mapped at once.
- `Arena::with_budget` and `strict_with_budget` cap mapped bytes and release
  spare chunks when needed. The default constructors have no byte budget;
  callers choose one when they need a process-specific limit.
- A `mem::forget`-ed `SecretBuffer` is never wiped: its arena handle keeps the
  arena mapped until exit. Otherwise the last handle wipes every chunk before
  unmapping it.
