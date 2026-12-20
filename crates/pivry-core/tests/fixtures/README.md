# Certificate and signature fixtures

These self-signed certificates and signatures were generated once with OpenSSL
3.5.9 from temporary keys. The private keys are not part of the repository.
`message.bin` is the signed message. The fixtures are inputs to tests and are
not generated at build time. They have no dependency on `pivy/` or OpenSSH.

Algorithms: P-256 with SHA-256, P-384 with SHA-384, Ed25519 over the original
message, and RSA-2048 with SHA-256 and SHA-512. Certificate subjects are
`CN=pivry-<algorithm>`.

`p384-encrypted.key` is a throwaway OpenSSH P-384 private key for import
tests. It was generated with OpenSSH 10.6 using
`ssh-keygen -t ecdsa -b 384 -a 1 -N pivry -C pivry-p384`. It uses the
passphrase `pivry` and one KDF round so tests decrypt it quickly.
