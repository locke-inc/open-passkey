# Experimental ML-DSA-87-ES384 profile v1

Default registration offers are `[-65538, -50, -35, -257, -7]`: hybrid first, pure ML-DSA-87 second, then classical compatibility. Unsupported providers select an offered supported algorithm; failed hybrid verification never falls back. No hybrid runtime flag is required. Existing credentials retain their original algorithm and keys. New hybrid credentials require two freshly generated component keys, never reused standalone.

This is a private WebAuthn profile using the [RFC10073](https://www.rfc-editor.org/rfc/rfc10073.html) composite construction and [JOSE/COSE draft-07](https://datatracker.ietf.org/doc/html/draft-ietf-jose-pq-composite-sigs-07) serialization. As verified 2026-12-05, the COSE draft requests -57 but that assignment remains pending. **-65538 is private-use, not an IANA assignment, FIDO approval or universal passkey support.** Never reinterpret historical -52 as this profile or relabel credentials when a future assignment appears.

## Public wire contract

Canonical CTAP2 CBOR COSE_Key `{1:7, 3:-65538, -1:pub}` uses AKP (RFC9964). `pub` is `MLDSA87_public[2592] || 0x04 || P384_x[48] || P384_y[48]` (2689 bytes). Private parameters are forbidden; the P-384 point must be valid. New enrollment permits only the required fields.

For WebAuthn message `M = authenticatorData || SHA256(clientDataJSON)`:

```
Label = ASCII("COMPSIG-MLDSA87-ECDSA-P384-SHA512")
Mprime = ASCII("CompositeAlgorithmSignatures2025") || Label || 0x00 || SHA512(M)
signature = MLDSA87.Sign(Mprime, context=Label)[4627] || ECDSA_P384_SHA384.Sign(Mprime)_DER
```

The outer application context is empty (the 0x00 length byte). The underlying pure FIPS204 ML-DSA context is **Label**, not empty. ECDSA hashes Mprime with SHA384; do not sign SHA512(M) directly. Signatures use minimally encoded positive DER ECDSA integers, no P1363 suffix, no ASN.1 outer wrapper and no legacy four-byte prefix. Both components must verify. Missing, altered, substituted or swapped components reject the entire assertion. Packed self-attestation uses the same signature path and must match the enrolled algorithm.

## Private storage and cross-device transfer

`authenticator-ts` stores `algorithm=-65538`, `compositeKeyVersion=1`, `privateKeySeed` (ML-DSA seed32), and P-384 `privateKeyPkcs8`/`publicKeySpki`, with `publicKeyCose` authoritative. Its signer derives both public keys from the private material and checks exact canonical COSE before signing. Expanded ML-DSA secret buffers are wiped after use.

Encrypted Account payload format `open-passkey-mldsa87-es384-v1` is exactly 96 bytes:

```
MLDSA87_seed[32] || 30 3e 02 01 01 04 30 || P384_d[48] || a0 07 06 05 2b 81 04 00 22
```

This is RFC10073 `seed || ECPrivateKey`, with the draft's fixed RFC5915 encoding: named-curve parameters present, publicKey field absent. Persist the format/version with the encrypted payload. Keep both components encrypted together; never emit private material in a WebAuthn response. `exportCompositePrivateKey(credential)` and `importCompositePrivateKey(bytes, publicKeyCose)` enforce this layout. Import derives both public keys and checks their binding to the stored COSE. Software signing requires one already verified ceremony approval for both signatures.

New synced software credentials retain a zero counter. Existing nonzero software counters increment, preserving verifiers that previously stored a nonzero value.

## Tests and backends

All eight cores consume `spec/vectors/composite87_registration.json` and `composite87_authentication.json`. Noble/WebCrypto produces the fixtures; Go/CIRCL, Python/liboqs, Java/.NET Bouncy Castle, Rust/fips204, and PHP/Ruby liboqs verify the same assertions. Python/PHP/Ruby require a liboqs ML-DSA backend exposing context-string verification. Missing backend functionality fails explicitly; no primitive/context substitution is allowed.

`spec/vectors/composite87_private_interop.json` contains **public test private material**, strictly for cross-device wire tests. Never use it as a production credential. Run `node scripts/generate-composite87-vectors.mjs` to regenerate fresh fixtures, then run every language suite. Producer tests include version/seed/key substitution, strict import, mixed-key refusal, both component corruption, fallback negotiation and legacy counters. Local test harness availability is separate from algorithm support.
