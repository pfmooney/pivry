# Hardware validation

Use designated test tokens. Setup, credential changes, key import and
reset can permanently change a card. Keep private credentials and any
recovery output out of test reports. See [security reporting](../SECURITY.md).

## Recorded results

On 2026-11-11 a YubiKey with firmware 4.3.7 was tested on macOS.
This run predates the multi-card agent, the reader monitor and the
per-reader selection path.

| Exercise | Observed behavior |
| --- | --- |
| Setup | Completed with a touch for 9D, new PIN and PUK, and a saved management key. `list` found all four standard certificates. `pinfo` reported the stored key. |
| Attestation | 9C and 9D returned two-certificate chains. The leaf signatures verified against the included F9 certificate. Trust in a Yubico root was outside the test. |
| SSH | The single-card agent with `-K` unlocked and signed before and after removing and reinserting the same token. |

Three details from this run matter when changing the protocol or recovery
code. The card rejected VERIFY with P1=`FF` with status `6A80`, returned
a bare `7E` Discovery object, and the stale PC/SC handle reported
`0x80100011` after removal. A different token in the same reader still
needs testing.

## Repeatable checks

Record the date, commit, OS version, reader model, card model and firmware
with each run. Report which checks passed, failed or were skipped. Add a
simulator or scripted transport regression test for each discrepancy where
possible. The [workspace tests](development.md) exercise simulated cards
and reader events separately from these checks.

### macOS agent

Run with both a YubiKey 4.3.7 and a 5.x device where available.

- [ ] Enroll a test card and start `pivry agent run`. Confirm that SSH
  authenticates with the expected key, then check `status`, `lock`,
  `unlock` and `ssh-add -x` / `ssh-add -X`.
- [ ] Try a card present at startup and one inserted later. Remove it,
  reinsert it, move it between readers and unplug the reader. Check the
  monitor notices each change, including the two-second reader-list poll.
- [ ] After a verified transaction ends with `SCardEndTransaction(RESET)`,
  check that `pin_status` in a fresh transaction returns `Unverified`.
- [ ] With a PIN cached, swap tokens. A signing request for the old key
  must fail. Check the old PIN was dropped and the replacement's keys
  appear only if it is enrolled and selected.
- [ ] With two cards present, check listing and signing with each key.
  Check [plain unlock selection](pin-caching.md#lock-and-unlock) when both
  are locked and when only one is locked.
- [ ] Check askpass, confirmation for each private operation, and a denied
  prompt. Repeat signing via `pivy-agent` with `-g`, `-K` and `-C`.
- [ ] Hold one card busy from another PC/SC client. Check the agent can
  lock and use a known key on another card while the first call waits.

### Provisioning and interoperability

- [ ] Repeat setup and attestation, including management-key rotation,
  touch policy, PIN and PUK changes, and recovery output.
- [ ] Check PIN and touch policies on imported keys against the requested
  values on supporting firmware.
- [ ] Exercise a real extension client and a forwarded SSH connection.
  Verify that session binding restricts lock and unlock as documented.

### Linux

Repeat the agent checks with pcsc-lite, including plug-and-play reader
notifications. Exercise low memory-lock limits with and without
`--strict-memory`, the default peer-executable check for control requests
and peer credentials across PID namespaces. Linux support remains
experimental.
