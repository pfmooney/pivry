# Security reporting

If you suspect a vulnerability, please contact the maintainer privately
before opening a public issue or pull request. Use the repository host's
private vulnerability reporting option if available. If you cannot find a
private channel, ask for one in a public issue without describing the flaw.

Include the affected commit, operating system, reader and token models,
firmware version, relevant settings, expected behavior and what happened.
Where possible, give steps that use a simulator or a spare card with
disposable credentials.

## Sharing diagnostic output

Review reports and attachments before sharing them, even privately.

- Omit PINs, PUKs, management and recovery keys, private keys, shared
  secrets and input to signing operations. Check command lines, shell
  history, screenshots, stdout and stderr. Setup can print a key even
  when it fails.
- Remove identifying details such as labels, serial numbers, GUIDs, reader
  names, certificate subjects, public keys, fingerprints and local paths.
  Labels can appear in logs. The output of `list`, `status` and enrollment
  prompts can contain further identifiers.
- Share a minimal sanitized excerpt. Keep raw SSH frames, card traffic,
  memory dumps and the contents of `known_cards` private.

See [handling sensitive data](docs/sensitive-data.md) for the protections
and their limits, and [SSH agent policy](docs/pin-caching.md) for card
authentication, forwarding and PIN caching.
