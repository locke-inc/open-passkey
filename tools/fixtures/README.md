# Public cryptographic test keys

The RSA private keys in this directory are deliberately public fixture material.
They exist only to reproduce the independently generated RS256 WebAuthn vectors
in `spec/vectors/`. They must never be used for accounts, production credentials,
certificates, encrypted data or any other real security purpose.

`node tools/generate-es384-slhdsa-vectors.mjs --check` reproduces the fixture
signatures using Node.js native cryptography and verifies the checked-in bytes.
The 2048-bit key checks retained legacy compatibility; the 3072-bit key checks a
larger modulus. Software-authenticator RSA key generation uses 4096 bits.
