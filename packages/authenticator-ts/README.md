# @open-passkey/authenticator

Software WebAuthn authenticator for testing and CI. Produces `attestationObject`, `clientDataJSON`, `authenticatorData`, and `signature` outputs -- the same structures a hardware authenticator would generate.

This is a **testing tool**, not a production library. Use it to write integration tests for your passkey server without needing a real browser or hardware authenticator.

## Install

```bash
npm install @open-passkey/authenticator --save-dev
```

## Usage

### Create a credential (registration)

```typescript
import { createCredential } from "@open-passkey/authenticator";

const result = await createCredential({
  rpId: "example.com",
  rpName: "My App",
  userId: new TextEncoder().encode("user-123"),
  userName: "alice@example.com",
  challenge: challengeBytes, // Uint8Array
  origin: "https://example.com",
  algorithms: [-65538, -50, -35, -257, -7], // Hybrid, ML-DSA-87, ES384, RSA, ES256
  extensions: { credProps: true },
  ceremony: {
    userPresent: true,
    userVerified: true, // only after genuine verification
    backupEligible: true,
    backupState: true,
  },
});

// result: {
//   credentialId, credential, publicKeyCose,
//   response: { clientDataJSON, attestationObject, authenticatorData },
//   clientExtensionResults: { credProps: { rk: true } }
// }
```

### Get an assertion (authentication)

```typescript
import { getAssertion } from "@open-passkey/authenticator";

const result = await getAssertion({
  rpId: "example.com",
  challenge: challengeBytes,
  origin: "https://example.com",
  credential: storedCredential, // from createCredential
  ceremony: {
    userPresent: true,
    userVerified: false,
    backupEligible: true,
    backupState: true,
  },
});

// result: {
//   response: { clientDataJSON, authenticatorData, signature, userHandle },
//   updatedCredential
// }
```

## API

| Function | Description |
|----------|-------------|
| `createCredential(input)` | Simulates `navigator.credentials.create()` |
| `getAssertion(input)` | Simulates `navigator.credentials.get()` |
| `exportCompositePrivateKey(credential)` | Encodes the hybrid private material for encrypted transfer |
| `importCompositePrivateKey(bytes, publicKeyCose)` | Restores hybrid private material and checks its binding to the credential public key |

Creation and assertion require explicit `ceremony` facts. The authenticator never
infers user verification or backup flags from a WebAuthn preference. A
`userVerification: "required"` request fails unless `userVerified` is true.
New synced credentials use `signCount: 0`. Assertions from historical credentials
with nonzero counters increment their counters. Cross-origin callers must provide `crossOrigin: true` and a distinct, trustworthy `topOrigin`.
RP IDs are checked against bundled ICANN and private Public Suffix List rules
without a ceremony-time network request. `credProps` is negotiated as a
client-only extension and therefore does not set the authenticator-data ED bit.

## Related Packages

| Package | Description |
|---------|-------------|
| [@open-passkey/core](https://www.npmjs.com/package/@open-passkey/core) | Core protocol verification (verify what this generates) |
| [@open-passkey/server](https://www.npmjs.com/package/@open-passkey/server) | Server handler logic |

## License

MIT

## ML-DSA credentials

The producer supports pure FIPS 204 ML-DSA-87 (`alg=-50`) and ML-DSA-65
(`alg=-49`), with RFC 9964 AKP `kty=7` public keys. It selects the first
supported algorithm in the relying party's list and signs
`authenticatorData || SHA256(clientDataJSON)` with empty ML-DSA context.
The algorithms are implemented in `@noble/post-quantum`; this package is not a
FIPS 140-3 validated cryptographic module and does not claim NSA product approval.

Persist the complete credential, including `algorithm` and the secret 32-byte
`privateKeySeed`, using the same protections as any private key. ML-DSA records
leave the legacy ES256 `privateKeyPkcs8` and `publicKeySpki` fields empty; do not
serialize the seed into those fields. Expanded ML-DSA secret keys are wiped after
use, but JavaScript cannot guarantee deletion of all engine/library copies.
Historical ES256 records without an `algorithm` remain supported. An ML-DSA
record without its discriminator/seed, or with a mismatched seed/public key,
fails closed. The returned creation `response.authenticatorData` contains the
exact bytes carried in its attestation object.

Algorithm support does not provide browser-native UI, user verification, PRF,
key storage, recovery, or transport guarantees. The embedding provider remains
responsible for those boundaries and for supplying truthful ceremony facts.

## Classical compatibility and experimental SLH-DSA

ES384 (`-35`) uses P-384 and SHA-384. RS256 (`-257`) uses RSA PKCS#1 v1.5 with
SHA-256; creation generates a 4096-bit modulus and exponent 65537. RSA signing
rejects keys outside 2048–8192 bits. Classical credentials retain PKCS#8/SPKI
serialization and have no `privateKeySeed`. These algorithms remain vulnerable
to a sufficiently capable quantum computer; their presence is compatibility,
not a PQ-only policy.

The producer also implements **SLH-DSA-SHA2-128s** from FIPS 205 using the
explicitly private experimental COSE identifier **`-65537`**. This identifier is
not an IANA assignment and is not a standard passkey interoperability claim.
Both `createCredential` and `getAssertion` require trusted
`experimentalSlhDsa: true` to use it. The relying party must request `-65537`
and independently enable the same profile in its verifier; untrusted webpage
input must never set that policy. Draft placeholder IDs `-51`/`-52` are not used.

The SLH credential stores `algorithm: -65537` and a **48-byte** `privateKeySeed`;
its public COSE key is AKP `kty=7` with a 32-byte public key at `-1`. Pure FIPS 205
signatures use empty context and are 7856 bytes. The PKCS#8/SPKI fields are empty.
Consumers assuming every PQ seed is 32 bytes must update their storage format
before enabling this profile. `SLH-DSA-SHA2-128s` is NIST category 1, whereas
ML-DSA-87 is category 5; it provides mathematical diversity, not equal strength.
