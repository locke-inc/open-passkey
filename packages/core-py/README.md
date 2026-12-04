# open-passkey

Core WebAuthn/FIDO2 protocol verification for Python. No HTTP, no sessions, no framework dependencies -- pure cryptographic verification of registration and authentication ceremonies.

## Install

```bash
pip install open-passkey
```

For post-quantum algorithm support (ML-DSA-87, ML-DSA-65, legacy ML-DSA-65-ES256 composite):

```bash
pip install open-passkey[pq]
```

This installs `liboqs-python`, which requires the `liboqs` C library on your system.

## Usage

```python
from open_passkey import verify_registration, verify_authentication

# Registration ceremony
result = verify_registration(
    rp_id="example.com",
    expected_challenge="<base64url>",
    expected_origin="https://example.com",
    client_data_json="<base64url>",
    attestation_object="<base64url>",
)
print(result.credential_id, result.public_key_cose)

# Authentication ceremony
result = verify_authentication(
    rp_id="example.com",
    expected_challenge="<base64url>",
    expected_origin="https://example.com",
    stored_public_key_cose="<base64url>",
    stored_sign_count=0,
    client_data_json="<base64url>",
    authenticator_data="<base64url>",
    signature="<base64url>",
)
print(result.sign_count)
```

All binary inputs and outputs are base64url-encoded strings (no padding).

## API

**Functions**

- `verify_registration(rp_id, expected_challenge, expected_origin, client_data_json, attestation_object, require_user_verification=False) -> RegistrationResult`
- `verify_authentication(rp_id, expected_challenge, expected_origin, stored_public_key_cose, stored_sign_count, client_data_json, authenticator_data, signature, require_user_verification=False) -> AuthenticationResult`

**Dataclasses**

- `RegistrationResult` -- `credential_id`, `public_key_cose`, `sign_count`, `rp_id_hash`, `flags`, `backup_eligible`, `backup_state`, `attestation_format`
- `AuthenticationResult` -- `sign_count`, `flags`, `backup_eligible`, `backup_state`

**Errors** (all subclass `WebAuthnError`)

`ChallengeMismatchError`, `OriginMismatchError`, `RPIDMismatchError`, `SignatureInvalidError`, `UnsupportedAlgorithmError`, `UnsupportedAttestationFormatError`, `InvalidAttestationStatementError`, `SignCountRollbackError`, `UserPresenceRequiredError`, `UserVerificationRequiredError`, `InvalidBackupStateError`

## Algorithms

| Algorithm | COSE alg | Notes |
|-----------|----------|-------|
| ES256 (ECDSA P-256) | -7 | Classical, all browsers |
| ML-DSA-87 | -50 | Post-quantum (FIPS 204), AKP `kty=7` |
| ML-DSA-65 | -49 | Post-quantum (FIPS 204), requires liboqs |
| ML-DSA-65-ES256 composite | -52 | Legacy private format; requires liboqs and explicit provenance |

## Attestation

Supports `none` and `packed` (self-attestation and full x5c chain).

## Dependencies

- `cryptography>=41.0`
- `cbor2>=5.4`
- Optional: `liboqs-python>=0.14` (for ML-DSA-65/87; requires `liboqs` C library)

## Testing

```bash
pytest tests/
```

## Related Packages

- `open-passkey-server` -- framework-agnostic server logic built on this library
- `open-passkey-flask`, `open-passkey-fastapi`, `open-passkey-django` -- framework bindings
- `@open-passkey/sdk` (npm) -- browser SDK

## License

MIT

## Algorithm migration

New registration uses RFC 9964 ML-DSA-65 (`alg=-49`, AKP `kty=7`, raw public key at `-1`) or ES256. Historical Open Passkey `kty=8` ML-DSA and `kty=9`/`-52` composite encodings are nonstandard and require explicit trusted per-credential provenance for authentication. IANA `-52` is classical ESP512. Do not relabel original key bytes. See [the migration guide](../../docs/ALGORITHM_MIGRATION.md) for inventory and re-enrollment.

## Extended algorithm policy

ES384 (P-384), RS256 (RSA-2048 compatibility through RSA-8192), and experimental SLH-DSA-SHA2-128s verification are supported alongside ML-DSA-87/65 and ES256. SLH uses private `-65537` and requires trusted opt-in for registration and authentication; no standard COSE assignment exists yet. See [algorithm policy](../../docs/ALGORITHM_POLICY.md).

Pure SLH verification requires liboqs 0.16.0 with `SLH_DSA_PURE_SHA2_128S`; older SPHINCS+ backends are not accepted. Python additionally requires liboqs-python >=0.16.0.2.
