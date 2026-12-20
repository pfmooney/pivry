# Protocol certificate fixtures

`attestation-policy.der` is a locally generated, self-signed test certificate
with Yubico PIV policy extension `1.3.6.1.4.1.41482.3.8` containing the raw
bytes `02 03` (PIN once, touch cached). It is only a DER parsing fixture; it
does not establish device provenance or trust. The disposable signing key was
removed after generation.

`no-policy.der` is a copy of the workspace's OpenSSL-generated P-256 test
certificate without that extension. Neither fixture is generated during
builds.
