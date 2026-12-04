# core-go

Core WebAuthn/FIDO2 protocol verification library for Go. No HTTP, no sessions, no framework dependencies -- pure verification logic.

Supports classical (ES256), post-quantum (ML-DSA-65), and hybrid (ML-DSA-65-ES256 composite) signature algorithms. Verifies both registration and authentication ceremonies against the WebAuthn spec.

## Install

```bash
go get github.com/open-passkey/core-go
```

## Quick Start

### Verify a registration

```go
import "github.com/open-passkey/core-go/webauthn"

result, err := webauthn.VerifyRegistration(webauthn.RegistrationInput{
    RPID:              "example.com",
    ExpectedChallenge: challengeB64URL,
    ExpectedOrigin:    "https://example.com",
    ClientDataJSON:    credentialResponse.ClientDataJSON,
    AttestationObject: credentialResponse.AttestationObject,
})
if err != nil {
    log.Fatal(err)
}
// result.CredentialID, result.PublicKeyCOSE -- store these
```

### Verify an authentication

```go
result, err := webauthn.VerifyAuthentication(webauthn.AuthenticationInput{
    RPID:                "example.com",
    ExpectedChallenge:   challengeB64URL,
    ExpectedOrigin:      "https://example.com",
    StoredPublicKeyCOSE: storedCred.PublicKeyCOSE,
    StoredSignCount:     storedCred.SignCount,
    ClientDataJSON:      assertionResponse.ClientDataJSON,
    AuthenticatorData:   assertionResponse.AuthenticatorData,
    Signature:           assertionResponse.Signature,
})
if err != nil {
    log.Fatal(err)
}
// Update storedCred.SignCount = result.SignCount
```

## API

| Function | Returns | Description |
|----------|---------|-------------|
| `VerifyRegistration(input)` | `(*RegistrationResult, error)` | Verify a `navigator.credentials.create()` response |
| `VerifyAuthentication(input)` | `(*AuthenticationResult, error)` | Verify a `navigator.credentials.get()` response |

### Types

| Type | Key Fields |
|------|------------|
| `RegistrationInput` | RPID, ExpectedChallenge, ExpectedOrigin, ClientDataJSON, AttestationObject, RequireUserVerification |
| `RegistrationResult` | CredentialID, PublicKeyCOSE, SignCount, BackupEligible, BackupState, AttestationFormat, AttestationX5C |
| `AuthenticationInput` | RPID, ExpectedChallenge, ExpectedOrigin, StoredPublicKeyCOSE, StoredSignCount, ClientDataJSON, AuthenticatorData, Signature, RequireUserVerification |
| `AuthenticationResult` | SignCount, Flags, BackupEligible, BackupState |

### Errors

| Error | Meaning |
|-------|---------|
| `ErrTypeMismatch` | clientDataJSON type is not `webauthn.create` / `webauthn.get` |
| `ErrChallengeMismatch` | Challenge does not match expected value |
| `ErrOriginMismatch` | Origin does not match expected value |
| `ErrRPIDMismatch` | RP ID hash does not match |
| `ErrSignatureInvalid` | Cryptographic signature verification failed |
| `ErrUnsupportedAlg` | COSE algorithm not supported |

### Algorithm Constants

| Constant | COSE alg | Algorithm |
|----------|----------|-----------|
| `AlgES256` | -7 | ECDSA P-256 (classical) |
| `AlgES384` | -35 | ECDSA P-384 with SHA-384 (classical) |
| `AlgRS256` | -257 | RSA PKCS#1 v1.5 with SHA-256; 2048–8192-bit public keys |
| `AlgMLDSA87` | -50 | ML-DSA-87 / FIPS 204 (post-quantum) |
| `AlgMLDSA65` | -49 | ML-DSA-65 / FIPS 204 (post-quantum) |
| `AlgExperimentalSLHDSASHA2128s` | private-use -65537 | SLH-DSA-SHA2-128s / FIPS 205; explicit experimental opt-in only |
| `AlgCompositeMLDSA65ES256` | -52 | Legacy private composite only; -52 is IANA ESP512 |

Private-use SLH is rejected unless trusted configuration sets `ExperimentalSLHDSA`
on both registration and authentication inputs. It is not an IANA assignment or a
claim of browser/provider interoperability. Never populate this policy from a
ceremony request. Pure SLH uses an empty context, a 32-byte public key and a raw
7856-byte signature. RSA-2048 is retained for compatibility; producers should use
4096-bit keys for new software credentials. RSA and both ECDSA profiles remain classical.

### Attestation

Supported formats: `none`, `packed` (self-attestation and full x5c chain).

## Test

```bash
go test ./webauthn/ -v
```

Tests run against shared JSON vectors in `spec/vectors/`.

## Dependencies

- [cloudflare/circl](https://github.com/cloudflare/circl) -- ML-DSA-65/87 and FIPS 205 SLH-DSA signature verification
- [fxamacker/cbor/v2](https://github.com/fxamacker/cbor) -- CBOR decoding for COSE keys and attestation objects

## Related Packages

| Package | Description |
|---------|-------------|
| [server-go](../server-go) | HTTP handlers for passkey registration and authentication |
| [@open-passkey/sdk](https://www.npmjs.com/package/@open-passkey/sdk) | Browser SDK for passkey ceremonies |

## License

MIT

## Algorithm migration

New registrations accept ES256 or ML-DSA-65 with RFC 9964 AKP `kty=7` (alg `-49`, public bytes at `-1`). Historical `kty=8` ML-DSA and `kty=9`/`-52` composite keys require explicit per-credential provenance for authentication. IANA `-52` means classical ESP512. Do not relabel stored bytes or infer provenance from algorithm identifiers. See [migration and inventory](../../docs/ALGORITHM_MIGRATION.md).
