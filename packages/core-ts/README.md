# @open-passkey/core

Core WebAuthn/FIDO2 protocol verification library with post-quantum cryptography support.

This is the **Core Protocol** layer -- no HTTP handling, no framework bindings, no session management. It verifies registration and authentication ceremonies given raw WebAuthn structures. Use this if you're building your own server integration. For ready-made framework bindings, see [@open-passkey/express](https://www.npmjs.com/package/@open-passkey/express), [@open-passkey/nextjs](https://www.npmjs.com/package/@open-passkey/nextjs), etc.

## Install

```bash
npm install @open-passkey/core
```

## Supported Algorithms

| Algorithm | COSE alg | Notes |
|-----------|----------|-------|
| ES256 (ECDSA P-256) | -7 | Classical compatibility |
| ES384 (ECDSA P-384) | -35 | Classical compatibility, SHA-384 |
| RS256 | -257 | Classical RSA PKCS#1 v1.5/SHA-256; modulus 2048–8192 bits |
| Experimental SLH-DSA-SHA2-128s | private -65537 | FIPS 205; disabled unless explicitly enabled |
| ML-DSA-87 | -50 | Post-quantum, FIPS 204 |
| ML-DSA-65 (Dilithium3) | -49 | Post-quantum, FIPS 204 |
| ML-DSA-65-ES256 (composite) | -52 | Legacy private format; explicit stored provenance required |

## Usage

### Verify Registration

```typescript
import { verifyRegistration } from "@open-passkey/core";

const result = await verifyRegistration({
  rpId: "example.com",
  expectedChallenge: "abc123...",           // base64url
  expectedOrigin: "https://example.com",
  clientDataJSON: "eyJ0eXBlIjoi...",        // base64url
  attestationObject: "o2NmbXRk...",         // base64url
  requireUserVerification: true,            // optional, default false
});

// result: { credentialId, publicKeyCose, signCount, backupEligible, backupState, attestationFormat, ... }
```

### Verify Authentication

```typescript
import { verifyAuthentication } from "@open-passkey/core";

const result = await verifyAuthentication({
  rpId: "example.com",
  expectedChallenge: "xyz789...",           // base64url
  expectedOrigin: "https://example.com",
  storedPublicKeyCose: credentialPublicKey,  // Uint8Array (COSE key from registration)
  storedSignCount: 0,
  clientDataJSON: "eyJ0eXBlIjoi...",        // base64url
  authenticatorData: "SZYN5Y...",           // base64url
  signature: "MEUCIQD...",                  // base64url
  requireUserVerification: true,            // optional, default false
});

// result: { signCount, backupEligible, backupState }
```

### Error Handling

All verification errors extend `WebAuthnError` with specific error classes:

```typescript
import {
  WebAuthnError,
  ChallengeMismatchError,
  OriginMismatchError,
  RPIDMismatchError,
  SignatureInvalidError,
  UnsupportedAlgorithmError,
} from "@open-passkey/core";

try {
  await verifyRegistration(input);
} catch (err) {
  if (err instanceof SignatureInvalidError) {
    // handle invalid signature
  }
}
```

## API

### `verifyRegistration(input: RegistrationInput): Promise<RegistrationResult>`

Verifies a WebAuthn registration (attestation) ceremony. Supports `none` and `packed` (self-attestation + full x5c) attestation formats.

### `verifyAuthentication(input: AuthenticationInput): Promise<AuthenticationResult>`

Verifies a WebAuthn authentication (assertion) ceremony. Automatically dispatches to the correct signature verifier based on the COSE `alg` field in the stored key.

## Attestation Formats

- **none** -- no attestation statement
- **packed** -- self-attestation and full x5c certificate chain

## Related Packages

| Package | Description |
|---------|-------------|
| [@open-passkey/server](https://www.npmjs.com/package/@open-passkey/server) | Framework-agnostic server handler logic |
| [@open-passkey/express](https://www.npmjs.com/package/@open-passkey/express) | Express.js middleware |
| [@open-passkey/nextjs](https://www.npmjs.com/package/@open-passkey/nextjs) | Next.js App Router handlers |
| [@open-passkey/fastify](https://www.npmjs.com/package/@open-passkey/fastify) | Fastify plugin |
| [@open-passkey/hono](https://www.npmjs.com/package/@open-passkey/hono) | Hono middleware |
| [@open-passkey/sdk](https://www.npmjs.com/package/@open-passkey/sdk) | Browser SDK |

## License

MIT

## Algorithm migration

New registrations accept ES256, ML-DSA-65 or ML-DSA-87 with RFC 9964 AKP `kty=7` (alg `-49`/`-50`, public bytes at `-1`). ML-DSA-87 requires a 2592-byte public key and pure 4627-byte signature with empty context. Historical `kty=8` ML-DSA and `kty=9`/`-52` composite keys require explicit per-credential provenance for authentication. IANA `-52` means classical ESP512. Do not relabel stored bytes or infer provenance from algorithm identifiers. See [migration and inventory](../../docs/ALGORITHM_MIGRATION.md).

## Experimental hash-based signature profile

`experimentalSlhDsa: true` on **both** `RegistrationInput` and
`AuthenticationInput` enables the private experimental profile
`COSE_ALG_EXPERIMENTAL_SLH_DSA_SHA2_128S` (`-65537`). The default rejects it.
Only trusted deployment configuration may supply this switch. The identifier is
not assigned by IANA; do not substitute the draft placeholders `-51` or `-52`,
which identify classical ESP384/ESP512 in the COSE registry.

The profile uses a canonical public AKP key `{1:7,3:-65537,-1:publicKey}` with
32 public bytes, and pure FIPS 205 SLH-DSA-SHA2-128s with empty context over
`authenticatorData || SHA256(clientDataJSON)`. Signatures contain 7856 raw bytes;
internal SPHINCS+ and HashSLH-DSA signatures are not interchangeable with it.
No legacy provenance annotation can enable this private profile.

ES384 requires EC2 `crv=2` and exactly 48 bytes per coordinate; DER signatures
are checked for minimal positive integers. RSA requires public-only COSE `kty=3`
with minimally encoded unsigned modulus/exponent, an odd 2048–8192-bit modulus,
and an odd exponent in 3..2^31-1. Signature length must match the modulus.
The generic packed self-attestation path requires the attestation algorithm to
match the credential algorithm and applies the same experimental policy.
