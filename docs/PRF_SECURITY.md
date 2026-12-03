# PRF vault security assessment

Reviewed 2026-12-03. This is a source review and SDK regression test result, not an assessment of production devices, provider recovery, or negotiated TLS.

## Stored ciphertext

The SDK derives two independent keys from 32-byte PRF output using HKDF-SHA-256 with salt `open-passkey-vault`: AES-256-GCM (`aes-256-gcm` info) and HMAC-SHA-256 (`vault-key-hmac` info). It encrypts values with random 12-byte IVs and a 128-bit GCM tag, and blinds storage names with HMAC. The Gateway stores the opaque `IV || ciphertext || tag` value indexed by RP, user and blinded name. PRF output is not included in the SDK's finish payload. There is no asymmetric wrapping of the vault encryption key in this path.

Breaking a passkey's ES256 signature would therefore not by itself decrypt stolen vault database ciphertext. The symmetric primitives are appropriate building blocks for quantum-resistant stored-data protection if PRF material remains secret. This conclusion is narrower than claiming the entire Gateway or WebAuthn PRF path is post-quantum secure.

Implementation: [SDK derivation and vault](../packages/sdk-js/src/index.ts), adjacent [Gateway vault handlers](../../gateway/main.go), [Postgres vault storage](../../gateway/postgres/vault.go). The SDK does not use GCM additional authenticated data to bind values to storage names, so it does not prevent a malicious storage service replaying/swapping valid values under the same key. This existing integrity limitation is separate from algorithm encoding and remains unchanged.

## PRF transport and key exposure

For authenticators implementing PRF via CTAP `hmac-secret`, the client and authenticator protect their exchange using P-256 ECDH. A recording of the complete relevant key agreement and encrypted output could permit later PRF recovery if a quantum computer breaks that classical exchange. Changing the passkey's signature algorithm to ML-DSA does not change this channel. The WebAuthn signed authenticator data retains the encrypted extension output; the browser separately supplies decrypted PRF results to the application.

A recording of Gateway network traffic alone does not supply the local CTAP handshake. Platform authenticators, synced passkeys and recovery mechanisms need implementation-specific evidence; this review did not obtain it. Sources: [CTAP PIN/UV protocols](https://fidoalliance.org/specs/fido-v2.3-ps-20260226/fido-client-to-authenticator-protocol-v2.3-ps-20260226.html#pinProto), [hmac-secret](https://fidoalliance.org/specs/fido-v2.3-ps-20260226/fido-client-to-authenticator-protocol-v2.3-ps-20260226.html#sctn-hmac-secret-extension), [WebAuthn PRF](https://www.w3.org/TR/webauthn-3/#prf-extension).

Gateway authentication, Open Bind P-256 device keys and deployment TLS are additional boundaries. Source code alone does not establish whether deployed TLS negotiates hybrid/PQ key agreement. Quantum-broken authentication could allow ciphertext retrieval, modification or deletion even when ciphertext confidentiality holds.

## Remembered unlock correction

Previous SDK versions stored usable nonextractable CryptoKeys in IndexedDB. Nonextractable keys still authorize decryption; the old restore operation had no fresh PRF or independent device-bound release policy. A valid server session plus a usable copied cache defeated the intended fresh-unlock boundary.

The updated SDK clears historical caches and disables restoration/persistence, adds local lock that revokes issued Vault instances, clears old PRF on new ceremonies, and prevents concurrent operations or failed logout requests from restoring local access. Tests seed the real historical CryptoKey schema with IndexedDB emulation and real WebCrypto, retaining a valid session, and verify that restoration/decryption fails after lock. This tests SDK behavior; it does not prove a particular browser's profile portability or erase previously copied key material.

Applications must call `client.lock()` on vault lock and require a fresh successful PRF ceremony before obtaining another vault. Raw `prfOutput` returned to application code and caller-managed `Vault.fromCryptoKeys()` remain the application's responsibility. Old bundles, backups and separate Armory/UI cache implementations cannot be revoked by this SDK update. They need their own cache invalidation and, where keys escaped the intended release policy, key rotation/re-encryption.

No Gateway, Armory, OIDC signer or recovery implementation outside this repository was changed. The pre-standard Dilithium3 OIDC extra claim described in the original report still requires a separate token-profile/key migration and relying-party enforcement review.
