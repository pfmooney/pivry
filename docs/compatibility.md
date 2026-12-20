# Compatibility with pivy

pivry implements part of [pivy](https://github.com/arekinath/pivy).
The single binary selects an interface by the name used to invoke it.
After a release build, you can create optional links alongside the binary
by running these commands from the repository root.

```sh
ln -s pivry target/release/pivy-tool
ln -s pivry target/release/pivy-agent
```

## SSH agent

| | `pivry agent run` or `pivry-agent run` | `pivy-agent` |
| --- | --- | --- |
| Card selection | Enrolled cards, optionally limited by config or `--card` | One card selected by `-g` with a whole-byte hex GUID prefix |
| Card authentication | 9E key recorded at enrollment, if present | Only with `-K` and the 9E SSH public key |
| Slots | 9A by default | Starts with all supported slots. Use `-S '!all,9a'` for 9A only. |
| Signing with 9D | Requires an exposed 9D slot and `allow_9d = true` | Requires an exposed 9D slot and `-m` |
| Control | Native `status`, `lock`, `unlock`, `reload` over `SSH_AUTH_SOCK` | No pivry control extensions or config files |

Both agents stay in the foreground. For a fixed socket in a private
directory, use `pivry agent run --foreground -a PATH` or
`pivy-agent -D -a PATH -g GUID`, then set `SSH_AUTH_SOCK` in the client.
Command execution, `-c`, `-k`, `-E`, `-i`, `-Z` and `-z` are unsupported.
The compatibility agent also refuses `-P`.

Neither interface pins a key on first use. Both offer `--no-pin-cache`,
refuse to spend the last PIN attempt on unlock, and restrict lock, unlock
and remove-all on connections marked as forwarded. An unbound connection
looks local. See [SSH agent policy](pin-caching.md) for confirmation scope,
session binding, reconnects and resource limits.

The agent handles session binding, ECDH, prehashed signing, certificate
retrieval and YubiKey attestation extensions. ECDH reboxing is unavailable.

## Tool operations

`pivry tool` and `pivry-tool` check flags for each operation. The
`pivy-tool` link accepts a wider set of pivy-tool flags and may ignore
irrelevant ones. Use the native command's `--help` to check an operation's
options, for example `pivry tool generate --help`.

| Area | Implemented operations |
| --- | --- |
| Inspection | `list`, `pinfo`, `pubkey`, `cert`, `attest`, `version` |
| Provisioning | `init`, `setup`, `set-admin`, `factory-reset` |
| Credentials | `change-pin`, `change-puk`, `reset-pin` |
| Keys and certificates | `generate`, `import`, `write-cert`, `req-cert`, `delete-cert`, `update-keyhist` |
| Private operations | `sign`, `ecdh`, `auth` |

The tool operations `box`, `unbox`, `box-info`, `bench` and `sgdebug`
and the top-level `box`, `ca`, `zfs` and `luks` commands still parse for
compatibility but cannot run. They are hidden from command listings.
Their own help pages flag them as unimplemented.

### Differences that affect scripts and cards

- Both tool interfaces accept [enrolled labels](known-cards.md#card-names)
  with `-g`. Only the native tool allows odd-length hex prefixes.
  `list -j` and `list -p` provide a subset of pivy's fields. Hex case
  and some exit codes also differ.
- Prompts, new PINs and PUKs, and agent unlock accept 4–8 ASCII letters
  or digits. Setting a nonnumeric value requires a YubiKey. YubiKey
  `setup` requires 6–8 characters. Its first `-P` sets the new PIN and
  its second sets the new PUK. An existing credential supplied to a tool
  with `-P` can be 1–8 bytes. Prefer prompts to keep secrets out of
  [process arguments](sensitive-data.md#known-exceptions).
- `init` never uses a management key stored in Printed Information. Other
  administrative operations can fall back to it after the card rejects
  the factory key, only when no explicit key was given. `-K default`
  selects the factory key exclusively.
- `import` reads OpenSSH private keys and infers the algorithm.
  `generate` and `import` support `-D lifetime=…` but lack UPN,
  Kerberos principal and custom template options. `req-cert` uses the
  existing certificate's key and accepts `-n` for the name.
- On YubiKey firmware 5.7+, `delete-cert` first attempts to delete the
  slot's private key. If key deletion fails, the tool warns and still
  tries to clear the certificate. A successful exit does not guarantee
  that the key was deleted.
- Retired-slot history uses `on_card` as an upper bound. Writing a
  certificate above the bound raises it to that index. Deleting a lower
  certificate leaves the bound intact, so a higher slot remains visible.
- An incomplete response chain (`61xx` followed by a failed continuation)
  is a malformed response.

## Trust and hardware limits

Reading a signed CHUID does not establish its issuer or authenticate the
card. Likewise, `attest` exports certificates without validating a chain
to a trusted manufacturer root. The agent refuses cards that prefer
on-card biometric comparison. Some YubiKey features are selected by
firmware version. In particular, `import` sends the requested PIN and touch
policies, but physical device behavior still needs
[verification](hardware.md).
