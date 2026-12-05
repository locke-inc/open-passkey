# Algorithm and vault migration

This is a breaking security correction. Deploy the updated verifier, bindings, SDK and application policies together. Existing credentials need an inventory before rollout; upgrading without trusted legacy annotations will reject historical nonstandard credentials.

## Correct standard encoding

RFC 9964 defines ML-DSA-65 public COSE keys as `{1: 7, 3: -49, -1: publicKeyBytes}`. The public key is a 1952-byte CBOR byte string; the private parameter `-2` must be absent. ML-DSA signs `authenticatorData || SHA256(clientDataJSON)` directly using pure ML-DSA with empty context. The signature is 3309 raw bytes, with no prehash, DER wrapper or length prefix.

New WebAuthn credential keys contain only required parameters in canonical CBOR. Registration validates these keys even for `fmt=none`. ES256 uses `{1:2,3:-7,-1:1,-2:x,-3:y}`. Registration offers prefer private `-65538` (ML-DSA-87-ES384), then `-50` (ML-DSA-87), then `-35` (P-384), `-257` (RSA), and `-7` (ES256). Explicit experimental SLH opt-in inserts private `-65537` after `-50`. See [algorithm policy](ALGORITHM_POLICY.md). ML-DSA-87 uses AKP `kty=7`, a 2592-byte public key, and a 4627-byte pure signature with empty context. It has no historical legacy encoding or migration annotation. Existing 65/ES256 credentials retain their original algorithm; enrollment of 87 creates a new credential. See [ML-DSA-87 integration](MLDSA87.md).

Sources: [RFC 9964 §§3 and 5](https://www.rfc-editor.org/rfc/rfc9964.html), [IANA COSE registry](https://www.iana.org/assignments/cose/cose.xhtml), [WebAuthn credential public keys](https://www.w3.org/TR/webauthn-3/#sctn-attested-credential-data). These standards do not establish browser/platform availability of ML-DSA passkeys.

The independent fixture generator `tools/generate-mldsa65-vectors.mjs` uses Noble. Go/CIRCL verifies its WebAuthn assertions and reproduces its public key, canonical COSE bytes and deterministic signature byte for byte. The fixture seed is public test data, not a production key. `tools/generate-mldsa65-registration.py` derives the registration policy fixtures (including signed extensions); `--check` verifies reproducibility using the core-py `cbor2` dependency. Historical composite fixtures remain unchanged as migration evidence.

## Existing credential stores

1. Export credential IDs, original `publicKeyCose` bytes, enrollment/source revision evidence, configured verifier policy and any independently established format provenance. Retain original bytes and backups; never replace `kty=8` with `7` in stored records.
2. Classify complete keys. A numeric `-52` alone means neither PQ nor this library's legacy composite. Unexplained, malformed or conflicting encodings remain **unknown** and must not count toward PQ coverage.
3. Only independently established historical Open Passkey enrollment provenance permits a per-credential `legacyCredentialFormat`: `open-passkey-mldsa65-v0` for original `kty=8, alg=-49` bytes, or `open-passkey-composite-v0` for original `kty=9, alg=-52` bytes. These policies are exact matches; neither enables another format. Go exposes `LegacyCredentialFormat` with `LegacyMLDSA65V0`/`LegacyCompositeV0`; other bindings use idiomatic field names. Store metadata on the server, never accept it from a ceremony request.
4. Re-enroll through the normal registration ceremony while the user still has a working verified sign-in method. Confirm login with the replacement before deleting the historical credential. Preserve a recovery path for unknown entries; do not silently enable legacy verification for every `-52` record.
5. Remove the legacy annotation/verification path after migration. Do not claim standard interoperability for the retained private composite implementation.

The library cannot discover a deployment's installed credentials or establish their provenance. No production credentials were inventoried or migrated by this repository change.

## Credential CBOM evidence

Build TypeScript core, then run the read-only inventory tool against a trusted export:

```sh
npm run build --prefix packages/core-ts
node tools/inventory-credentials.mjs credentials.json > credential-inventory.json
node --test tools/inventory-credentials.test.mjs
```

Input is a JSON array with `credentialId`, base64url `publicKeyCose`, optional `legacyCredentialFormat`, `enrollmentProvenance` and `verifierPolicy`. The tool reports complete-key classification, original-byte SHA-256, alg/kty, provenance, unknowns and supplied verifier policy. Missing policies remain unknown. It never modifies credentials. A legacy format annotation without evidence remains unknown. This report covers only the supplied export; it does not prove deployed verifier settings, authenticator implementation, key protection, TLS or PQ security. Extend the deployment CBOM with actual verifier release/configuration, device/provider and transport evidence.

## Vault unlock migration

The SDK no longer restores usable keys from IndexedDB. `persistKey()` clears the legacy cache and rejects; `restore()` clears it and returns `null`. Replace remembered unlock with a fresh successful PRF ceremony followed by `client.vault()`. Call `client.lock()` on application vault lock; logout locks before networking. Previously issued vault references become unusable; in-flight reads cannot return plaintext after lock. Already-sent writes can still complete.

Deploy the new SDK to all clients. Cache cleanup cannot revoke old app bundles, copied profiles/backups, keys retained by application code, or another application's cache. Rotate/re-encrypt data if usable keys were exposed. Keep server session revocation and local vault lock as explicit application actions.

The acceptance test covered here seeds the historical IndexedDB CryptoKeys, retains a valid session, locks, then attempts restore/decryption: cached restore is unavailable and old vault references fail. This does not certify Armory or other applications with separate caches. See [PRF security assessment](PRF_SECURITY.md).
