# OpenPasskey.Core

Core WebAuthn/FIDO2 protocol verification library for .NET. Handles attestation parsing, signature verification, and client data validation with post-quantum algorithm support.

## Install

```bash
dotnet add package OpenPasskey.Core
```

## Usage

### Registration

```csharp
using OpenPasskey.Core;

var input = new RegistrationInput
{
    AttestationObject = attestationObjectBase64url,
    ClientDataJson = clientDataJsonBase64url,
    ExpectedChallenge = challengeBase64url,
    ExpectedOrigin = "https://example.com",
    RpId = "example.com",
    RequireUserVerification = true
};

RegistrationResult result = WebAuthn.VerifyRegistration(input);
// result.CredentialId, result.PublicKeyCose, result.SignCount
```

### Authentication

```csharp
var input = new AuthenticationInput
{
    AuthenticatorData = authDataBase64url,
    ClientDataJson = clientDataJsonBase64url,
    Signature = signatureBase64url,
    ExpectedChallenge = challengeBase64url,
    ExpectedOrigin = "https://example.com",
    RpId = "example.com",
    StoredPublicKeyCose = storedPublicKeyBase64url,
    StoredSignCount = 0,
    RequireUserVerification = true
};

AuthenticationResult result = WebAuthn.VerifyAuthentication(input);
// result.SignCount, result.BackupEligible, result.BackupState
```

### Error Handling

All verification failures throw `WebAuthnException` with a machine-readable error code:

```csharp
try
{
    WebAuthn.VerifyRegistration(input);
}
catch (WebAuthnException ex)
{
    Console.WriteLine(ex.Code); // e.g. "signature_invalid", "rp_id_mismatch"
}
```

## Algorithms

| Algorithm | COSE alg | Notes |
|-----------|----------|-------|
| ES256 (ECDSA P-256) | -7 | Classical, all browsers |
| ML-DSA-87 | -50 | Post-quantum, FIPS 204 (not a validation claim) |
| ML-DSA-65 | -49 | Post-quantum, FIPS 204 |
| ML-DSA-65-ES256 | -52 | Legacy private format; explicit stored provenance required |

## Attestation Formats

- `none` -- no attestation
- `packed` -- self-attestation and full x5c chain

## Dependencies

- PeterO.Cbor (CBOR decoding)
- BouncyCastle.Cryptography (ML-DSA-65, ECDSA)

## Test

```bash
dotnet test
```

Tests run against the shared test vectors in `spec/vectors/`.

## Related Packages

- [server-aspnet](../server-aspnet) -- ASP.NET Core integration using this library

## License

MIT

## Algorithm migration

New registration supports RFC 9964 ML-DSA-87 (`alg=-50`, 2592-byte public key) and ML-DSA-65 (`alg=-49`, 1952-byte public key), both AKP `kty=7` with the raw public key at `-1`, plus ES256. ML-DSA-87 uses pure ML-DSA with empty context and raw 4627-byte signatures. This is algorithm support, not FIPS 140-3 validation or NSA product approval. Historical Open Passkey `kty=8` ML-DSA and `kty=9`/`-52` composite encodings are nonstandard and require explicit trusted per-credential provenance for authentication. IANA `-52` is classical ESP512. Do not relabel original key bytes. See [the migration guide](../../docs/ALGORITHM_MIGRATION.md) for inventory and re-enrollment.

## Extended algorithm policy

ES384 (P-384), RS256 (RSA-2048 compatibility through RSA-8192), and experimental SLH-DSA-SHA2-128s verification are supported alongside ML-DSA-87/65 and ES256. SLH uses private `-65537` and requires trusted opt-in for registration and authentication; no standard COSE assignment exists yet. See [algorithm policy](../../docs/ALGORITHM_POLICY.md).
