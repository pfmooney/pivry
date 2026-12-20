# Simulator key

`rsa2048.pem` is an unencrypted RSA private key in PKCS#1 format. Treat
it as public test data. Never use it for a real credential or put a real
key here.

`SimKey::rsa2048` uses the same key for every simulated RSA slot. The
`pivry-core` key import tests also read this file. Keeping a fixed key avoids
generating one during each test. The simulator is behind the
`test-support` feature.
