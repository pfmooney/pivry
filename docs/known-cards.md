# Known cards

`known_cards` is the trust store of `pivry agent run`: the cards it may serve,
their labels, and the 9E key that authenticates each. It lives in the state
dir (see [config and files](pin-caching.md#config-and-files)). `pivry tool -g` and
`pivy-tool -g` read it for labels. `pivy-agent` never reads it.

## Format

```
# guid                            label   9e-key
0123456789ABCDEF0123456789ABCDEF  work    ecdsa-sha2-nistp256 AAAA…  # enrolled 2026-11-17
FEDCBA9876543210FEDCBA9876543210  backup  ssh-ed25519 AAAA…          # enrolled 2026-11-17
@revoked 11223344556677881122334455667788 work ecdsa-sha2-nistp256 AAAA…  # revoked 2026-12-02: lost
AABBCCDDEEFF00112233445566778899  legacy  none                       # enrolled 2026-11-18
```

- One card per line, `known_hosts` style: `[@revoked] GUID LABEL KEY`.
  Fields are split on whitespace. `#` starts a comment, whole-line or
  trailing.
- GUID is 32 hex digits. KEY is the 9E public key in OpenSSH form, or
  `none` for a card without one.
- A label has no whitespace, control characters or `#`, and does not start
  with `@`.
- Among active (not revoked) entries, GUIDs and labels are unique. A revoked
  entry keeps its label for display but does not hold it: a replacement card
  can be enrolled as `work`.
- Any malformed line fails the whole file: an unknown `@` marker, a missing
  field, or any field after the key.
- Writers keep unchanged lines as they are. A line they write ends in
  `# enrolled DATE` or `# revoked DATE[: REASON]`, in UTC.

## Identity

- The 9E key identifies the card. The GUID is only an index, and any card can
  claim any GUID. The agent challenges the 9E key before it sends a PIN; a
  missing, different or failing key counts as card loss, never as a new card
  (see [card authentication](pin-caching.md#card-authentication)).
- With `none`, the agent behaves as `pivy-agent` without `-K`: a cached PIN
  is dropped on any reconnect.
- A card without a GUID (no CHUID) cannot be enrolled.
- A revoked entry covers a card by its 9E key, or by GUID for a `none`
  entry. So the same card set up again with a new 9E key is a different
  card.

## Card names

Commands name a card by label or GUID prefix. A name is matched in stages;
the first stage with a match decides:

1. an active entry's label, exactly (labels are case-sensitive);
2. a unique GUID prefix among active entries;
3. a unique GUID prefix among revoked entries.

A GUID prefix is 1 to 32 hex digits in any case, matched digit by digit, so
`C` and `cafe0` are both prefixes of `CAFE01…`. A label wins over a prefix:
a label `cafe` hides GUID prefix CAFE; type more digits. A stage with several
matches fails ("type more GUID digits") instead of falling through.

- `--card`, `cards`, `[card.NAME]`, `unlock` and `lock` need an active entry;
  a name that reaches a revoked one fails. So does `revoke`.
- `forget` deletes whatever entry the name reaches. `forget --revoked`
  matches only revoked entries, by label or GUID prefix, which reaches one
  whose GUID an active entry shares.
- `-g` of `enroll`, `pivry tool` and `pivy-tool` takes an active label, else
  a GUID prefix matched against the present cards. Under `pivy-tool` the
  prefix must be whole bytes, as in pivy. `pivy-agent -g` takes whole bytes
  and no label.

## Writing

Only these commands write the file:

- `pivry agent enroll LABEL [-g CARD] [--force]` reads the card directly, not
  through the agent. Without `-g`, exactly one card must be present and every
  reader readable; otherwise it fails and lists the present cards. It shows
  the GUID, reader and 9E fingerprint, and asks before writing.
  - It refuses a 9E key that needs a PIN or touch, since every agent session
    would block on it, and warns when the card cannot report the policy. It
    refuses a 9E slot holding a key but no certificate.
  - An active entry for the same GUID is replaced; enroll says so, and says
    whether the 9E key differs. A label held by another card is refused.
  - A revoked card needs `--force`, which deletes the `@revoked` entries
    covering it.
- `pivry tool setup --enroll LABEL` enrolls the card it just set up, without
  asking, since it made the 9E key. It checks the label first, before
  changing the card.
- `pivry agent forget CARD [--revoked]` deletes the entry. The card is unknown
  again, and an unknown card is never served. Use it for a card given away or
  reset.
- `pivry agent revoke CARD [--reason TEXT]` marks the entry revoked. Use it
  for a card lost or compromised. The agent refuses the card (`status`:
  "revoked, refused").

`forget` and `revoke` then send `reload` to a running agent (subject to
`control`) and report whether it applied. If none did, the agent applies the
change before its next use of the card.

Nothing else writes the file: not `setup` without `--enroll`, `init` or
`generate 9e`, and never the agent. When one of those leaves an enrolled
card's entry stale (a new 9E key or GUID), it warns and names the label to
re-enroll.

A write takes an exclusive `flock` on `known_cards.lock` beside the file,
re-reads the file, writes a temporary file in the same directory, syncs it
and renames it over the old one. A missing directory is created with mode
0700.

## Permissions

The file and its directory are refused if group- or world-writable, or owned
by anyone but the user or root, as ssh's StrictModes does. A missing file or
directory is an empty store.

## The agent

- The agent stats the file (device, inode, mtime, ctime, size) on every
  connection and request, before each card job, on each reader change and on
  `reload`, and re-reads it when it changed. A change to directory
  permissions alone leaves the file stamp unchanged. Use `reload` to
  force a fresh check. Trust changes apply even when `agent.toml` does
  not reload.
- A card revoked, forgotten or re-enrolled with a different 9E key is
  retired: its PIN is dropped and its queued jobs fail. A re-enrolled card
  then starts afresh. A job already running cannot be cancelled; its request
  fails and an entered PIN is not cached.
- A malformed, unreadable or insecure file locks every card and serves none
  until a valid one loads. Check `status` for the reason. The default
  [log filter](development.md#diagnostics) includes agent warnings.
