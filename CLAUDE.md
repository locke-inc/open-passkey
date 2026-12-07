# CLAUDE.md — open-passkey

## Production passkey status

Passkey support is **live in production**. Browser 1.40.2 enables the external WebAuthn provider without a production feature flag or a dependency on the Polis rollout endpoint. Connor confirmed the production rollout on December 7, 2026. The [1.40.2 release](https://github.com/locke-inc/browser/releases/tag/v1.40.2) records the shipped source and validation. Local provider opt-out and site restrictions, vault unlock, explicit approval, and verification requirements continue to apply. Remaining platform, shared-vault, and presentation work is follow-up work; it must not be described as waiting for the retired production rollout flag.

Development reference for Claude Code when working in this repository.

## Project Overview

open-passkey is an open-source, post-quantum-ready library for implementing passkey (WebAuthn/FIDO2) authentication. The architecture strictly separates the **Core Protocol** (raw WebAuthn cryptography and verification) from **Framework Bindings** (Go HTTP handlers, Angular components, React hooks, etc.).

## Monorepo Structure

```
open-passkey/
├── spec/vectors/              # 31 shared JSON test vectors (registration, authentication)
├── packages/
│   ├── core-go/               # Go: Core protocol (ES256, ML-DSA-65, ML-DSA-65-ES256)
│   ├── core-ts/               # TypeScript: Core protocol
│   ├── core-py/               # Python: Core protocol
│   ├── core-java/             # Java: Core protocol
│   ├── core-dotnet/           # .NET: Core protocol
│   ├── core-rust/             # Rust: Core protocol
│   ├── server-go/             # Go: HTTP handler bindings (stdlib http.HandlerFunc)
│   ├── server-ts/             # Shared TS server logic (Passkey class)
│   ├── server-{express,fastify,hono,nestjs,nextjs,nuxt,sveltekit,remix,astro}/
│   ├── server-py/             # Shared Python server logic (PasskeyHandler class)
│   ├── server-flask/          # Flask thin wrapper (src-layout: open_passkey_flask/)
│   ├── server-fastapi/        # FastAPI thin wrapper (src-layout: open_passkey_fastapi/)
│   ├── server-django/         # Django thin wrapper (src-layout: open_passkey_django/)
│   ├── server-{spring,aspnet,axum}/
│   ├── sdk-js/                # Canonical browser SDK — PasskeyClient class + IIFE bundle
│   ├── react/                 # React hooks wrapping PasskeyClient
│   ├── vue/                   # Vue composables wrapping PasskeyClient
│   ├── svelte/                # Svelte stores wrapping PasskeyClient
│   ├── solid/                 # SolidJS primitives wrapping PasskeyClient
│   ├── angular/               # Angular components + service wrapping PasskeyClient
│   └── authenticator-ts/      # Software WebAuthn authenticator for testing
├── examples/                  # Working example for every framework (23 total)
│   └── shared/                # IIFE bundle (passkey.js) + style.css for server-only examples
└── tools/vecgen/              # Go tool to generate spec/vectors/ JSON files
```

## Cryptographic Algorithms

### Supported

See [algorithm policy](docs/ALGORITHM_POLICY.md) for formats, backend requirements
and SLH standards research. All eight cores verify:

| Algorithm | COSE alg | COSE kty | Notes |
|-----------|----------|----------|-------|
| ML-DSA-87-ES384 | private -65538 | 7 (AKP) | Default first choice; [composite profile](docs/COMPOSITE87.md) |
| ML-DSA-87 | -50 | 7 (AKP) | Second choice, pure FIPS 204 |
| Experimental SLH-DSA-SHA2-128s | private -65537 | 7 (AKP) | Pure FIPS 205; trusted producer/verifier opt-in |
| ES384 | -35 | 2 (EC2), crv=2 | P-384, SHA-384, DER signatures |
| RS256 | -257 | 3 (RSA) | SHA-256 / PKCS1v1.5; verifier 2048–8192 bits, producer 4096 |
| ES256 | -7 | 2 (EC2), crv=1 | Final compatibility fallback |
| ML-DSA-65 | -49 | 7 (AKP) | Existing credentials and explicit producer requests |
| Historical composite | historical -52 | historical 9 | Explicit trusted legacy provenance only |

### Algorithm Negotiation

Default server registration offers are `[-65538,-50,-35,-257,-7]`; trusted experimental
SLH opt-in changes them to `[-65538,-50,-65537,-35,-257,-7]`. Client ceremony JSON cannot
enable this policy. Never use draft SLH placeholders -51/-52, assigned to
ESP384/ESP512. Keep standard ML-DSA-65 and historical credentials verifiable;
never relabel them. Packed self-attestation must match the credential algorithm.
RSA-2048 remains supported for backwards compatibility. A compatibility offer
list is not a PQ-only authentication policy. See [migration](docs/ALGORITHM_MIGRATION.md).

### ML-DSA-87 / ML-DSA-65 COSE Key Format
```
CBOR Map {
  1 (kty): 7        // AKP, RFC 9964
  3 (alg): -50      // AlgMLDSA87 (-49 for ML-DSA-65)
  -1 (pub): bytes   // Raw ML-DSA-87 public key (2592 bytes; ML-DSA-65: 1952)
}
```

### ML-DSA-65-ES256 Composite COSE Key Format
Historical private format only; not an IETF composite profile and never offered for new registration:
```
CBOR Map {
  1 (kty): 9        // KtyComposite
  3 (alg): -52      // AlgCompositeMLDSA65ES256
  -1 (pub): bytes   // ML-DSA-65 public key (1952 bytes) || ECDSA P-256 uncompressed point (65 bytes)
}
```

### ML-DSA-65-ES256 Composite Signature Format
The composite signature concatenates components with a length prefix:
- `4-byte big-endian ML-DSA sig length || ML-DSA-65 sig (3309 bytes) || ES256 DER sig`
- Both components sign over the same verification data: `authData || SHA256(clientDataJSON)`
- Both must verify independently for the composite to be valid

### ML-DSA-65 Signature Verification
Unlike ES256 (which hashes then signs), ML-DSA signs the message directly:
- Verification data: `authData || SHA256(clientDataJSON)` (same as ES256)
- ML-DSA-65 signs this data directly (no additional hashing)
- Go: `cloudflare/circl/sign/mldsa/mldsa65.Verify(pubKey, message, nil, signature)`
- TypeScript: `ml_dsa65.verify(signature, message, publicKey)` from `@noble/post-quantum/ml-dsa.js` (note: signature-first argument order)

## Session Support

Opt-in **HMAC-SHA256 stateless session cookies** — not JWTs, not server-side session stores. Disabled by default (no breaking changes).

### How It Works
- Token format: `userId:expiresAtUnixMs:base64urlHmacSha256Signature`
- Cookie: `HttpOnly; Secure; SameSite=Lax; Path=/`
- Two new endpoints: `GET /session` (validate), `POST /logout` (clear cookie)
- 10-second clock skew grace period on all expiry checks
- Secret minimum: 32 characters, enforced at startup
- Timing-safe signature comparison in every language (`timingSafeEqual`, `hmac.Equal`, `hmac.compare_digest`, `MessageDigest.isEqual`, `CryptographicOperations.FixedTimeEquals`, HMAC `verify_slice`)

### Configuration
Add `session` to server config (all languages):
```
session: {
  secret: "your-32+-char-hmac-secret",  // required
  duration: 86400000,                    // ms (TS/JS) or seconds (others), default 24h
  cookieName: "op_session",              // default
  secure: true,                          // default (false for localhost)
  sameSite: "Lax",                       // default
}
```

### Architecture
- **Core session logic**: `session.ts` / `session.go` / `session.py` / `Session.java` / `Session.cs` / `session.rs` — pure token create/validate + cookie helpers, no HTTP
- **Server integration**: `finishAuthentication()` creates token when session configured; token set as cookie by framework bindings (never returned in JSON body)
- **Type separation**: Internal `SessionTokenData { userId, expiresAt }` never leaks to HTTP; clients see `{ userId, authenticated: true }` (same `AuthenticationResult` shape)
- **Client SDK**: `PasskeyClient.getSession()` returns `AuthenticationResult | null`, `logout()` returns void
- **Frontend hooks**: React `usePasskeySession()`, Vue `usePasskeySession()`, Svelte `createSessionStore()`, Solid `createPasskeySession()`, Angular `PasskeyService.getSession()` / `.logout()`

### Not Applicable to Locke Gateway
The Locke Gateway (`gateway/`) has its own Redis-backed session system with instant revocation. The open-passkey session feature is for **self-hosted deployments** that don't have their own session infrastructure.

## PRF Extension & Vault

### PRF Flow
1. **Registration**: Server generates random 32-byte PRF salt, stores it with the credential. Client receives salt in `extensions.prf.eval.first`, authenticator evaluates `HMAC(credentialSecret, salt)`.
2. **Authentication (with userId)**: Server looks up credential, sends stored salt via `extensions.prf.evalByCredential`. Authenticator evaluates same `HMAC` → deterministic 32-byte output. SDK caches in `PasskeyClient.prfKey`.
3. **Authentication (discoverable, no userId)**: Server **cannot** include PRF salts — it doesn't know which credential will be selected. PRF output is `undefined`. Vault is unavailable.

### Why userId is required for PRF
PRF salts must be in the WebAuthn request options **before** `navigator.credentials.get()` is called. The salt is per-credential, so the server must look up the user's credentials to include the right salt. With discoverable auth (no userId), the server skips PRF entirely. The `userHandle` in the authenticator's response reveals the userId, but that's **after** the ceremony — too late.

**There is no workaround.** This is a fundamental WebAuthn constraint: PRF evaluation parameters are inputs to the ceremony, not outputs.

### Vault Encryption (Zero-Knowledge Keys + Values)
- PRF output (32 bytes) → two HKDF-SHA256 derived keys:
  - `info: "aes-256-gcm"` → AES-256-GCM encryption key (encrypts values)
  - `info: "vault-key-hmac"` → HMAC-SHA256 key (blinds storage key names)
- **Key blinding**: every storage key is HMAC'd before hitting the wire — `HMAC-SHA256(hmacKey, keyName)` → base64url. The server sees only opaque 43-character tokens, never plaintext key names. Same key name always produces the same hash (deterministic lookup), but different users produce different hashes (keyed MAC)
- Each `setItem`: random 12-byte IV + AES-GCM encrypt. Server stores `IV || ciphertext` as opaque bytes
- Key derivation happens once per `Vault` instance; both `CryptoKey` objects are reused for all operations
- No `keys()` enumeration — incompatible with zero-knowledge key blinding. Clients track their own key names

### Vault Persistence (IndexedDB)
- `vault.persistKey()` is deprecated: clears legacy caches and rejects.
- `Vault.restore(baseUrl)` clears legacy caches and always returns null; a fresh PRF operation is required.
- `client.lock()` revokes issued vault references and PRF state; logout locks before networking.
- `Vault.clear()` removes all keys (call on logout)
- `Vault.fromCryptoKeys(encryptionKey, hmacKey, baseUrl)` constructs an in-memory Vault from caller-managed keys; the caller owns their release policy.

### Key constraint for implementors
PRF output is credential-specific; hardware protection and provider sync/recovery guarantees depend on the authenticator. Two different credentials for the same user produce different PRF outputs (and thus different vault keys), even with the same salt. Vault items are per-credential, not per-user.

## Key Architectural Decisions

- **Shared test vectors**: `spec/vectors/*.json` contains protocol-level test cases that every language implementation loads and runs against. This is the cross-language contract.
- **Isolated framework tests**: Framework bindings (HTTP handlers, UI components) have their own idiomatic test suites.
- **Single browser SDK**: `packages/sdk-js` (`PasskeyClient`) is the single source of truth for all browser-side WebAuthn logic (base64url encoding, credential creation/assertion, PRF extension handling, HTTP calls). All frontend framework packages (React, Vue, Svelte, Solid, Angular) wrap `PasskeyClient` — they add only framework-specific state management, never reimplementing ceremony logic.
- **Provider shorthand**: `PasskeyClient` accepts `PasskeyClientConfig` with three modes: `{ baseUrl }` (self-hosted), `{ provider, rpId }` (hosted backend like Locke Gateway), or error if neither. The `PROVIDERS` const maps provider names to URLs (e.g., `"locke-gateway"` → `"https://gateway.locke.id/passkey"`). When `rpId` is set, the SDK includes it in every `begin` request body.
- **IIFE bundle**: `sdk-js` builds an IIFE bundle (`dist/open-passkey.iife.js`) exposing `window.OpenPasskey.PasskeyClient`. Server-only examples (Go, Python, Rust, .NET, Java, Node.js) serve this via `examples/shared/passkey.js` for `<script>` tag usage.
- **Python server architecture**: `server-py` (`open_passkey_server`) contains shared business logic (`PasskeyHandler`, stores, config, base64url helpers). Framework packages (`server-flask`, `server-fastapi`, `server-django`) are thin wrappers that delegate to `PasskeyHandler`. Each uses src-layout for editable installs.
- **core-py CI / liboqs**: Optional PQ verification uses liboqs-python >=0.16.0.2 with liboqs 0.16.0 pinned by exact release commit in CI. Pure FIPS 205 SLH support requires `SLH_DSA_PURE_SHA2_128S`; never alias old SPHINCS+. PHP/Ruby use the same pinned native backend. Upgrade library, wrapper and CI cache pins together.
- **core-go dependencies**: Go stdlib `crypto` + `fxamacker/cbor/v2` (CBOR) + `cloudflare/circl` (ML-DSA-65).
- **core-ts dependencies**: Node `crypto` + `cbor-x` (CBOR) + `@noble/post-quantum` (ML-DSA-65). Import with `.js` extension: `from "@noble/post-quantum/ml-dsa.js"`.
- **authenticator-ts role**: Software authenticator for testing/CI. Produces `attestationObject`, `clientDataJSON`, `authenticatorData`, and `signature` outputs. Not a core protocol library — it *generates* WebAuthn responses rather than *verifying* them.
- **TDD workflow**: Write/update vectors first, then implement until tests pass.

## Commands

### Generate test vectors
```bash
cd tools/vecgen
go run main.go -out ../../spec/vectors
```

### Run core-go tests (shared vector tests)
```bash
cd packages/core-go
go test ./webauthn/ -v
```

### Run server-go tests (HTTP handler tests)
```bash
cd packages/server-go
go test ./... -v
```

### Run core-ts tests (shared vector tests)
```bash
cd packages/core-ts
npm test
```

### Run authenticator-ts tests (round-trip tests)
```bash
cd packages/authenticator-ts
npm test
```

### Run server-ts tests (session + passkey integration tests)
```bash
cd packages/server-ts
npm test
```

### Run sdk-js tests (client session tests)
```bash
cd packages/sdk-js
npm test
```

### Run angular tests (isolated component/service tests)
```bash
cd packages/angular
npm test
```

### Build sdk-js (ESM + IIFE bundle)
```bash
cd packages/sdk-js
npm run build
# Produces dist/index.js (ESM) and dist/open-passkey.iife.js (IIFE)
```

### Run all tests
```bash
./scripts/test-all.sh
```

## Terminology

- **Registration ceremony** = `navigator.credentials.create()` — creating a new passkey
- **Authentication ceremony** = `navigator.credentials.get()` — signing in with a passkey
- **RP** = Relying Party (the website/app)
- **Attestation** = Proof of authenticator identity during registration
- **Assertion** = Proof of credential ownership during authentication
- **ML-DSA** = Module-Lattice Digital Signature Algorithm (FIPS 204, formerly Dilithium)
- **ML-DSA-65-ES256** = Composite hybrid algorithm combining ML-DSA-65 + ECDSA P-256 (historical private format; conflicting COSE alg -52)

## Test Vector Format

Vectors in `spec/vectors/` follow this structure:
- `name`: Machine-readable test case identifier (e.g., `valid_registration_none_attestation`)
- `description`: Human-readable explanation
- `input`: All fields needed to call the verifier (rpId, challenge, origin, credential response)
- `expected.success`: Whether verification should pass
- `expected.error`: Error code string for failure cases (e.g., `rp_id_mismatch`, `challenge_mismatch`, `signature_invalid`)

All binary data in vectors is base64url-encoded (no padding).

## Current Status / TODOs

### Completed
- [x] 31 shared test vectors (13 registration + 12 ES256 auth + 6 hybrid ML-DSA-65-ES256 auth)
- [x] Core protocol libraries: Go, TypeScript, Python, Java, .NET, Rust — all 31 vectors passing
- [x] ES256, ML-DSA-65, and ML-DSA-65-ES256 composite signature verification in all 6 languages
- [x] 18 server packages covering 20 frameworks (9 TS + server-ts, server-go for 5 Go frameworks, 3 Python + server-py, Spring, ASP.NET, Axum)
- [x] `server-go`: HTTP handlers, pluggable stores, config validation, discoverable credentials, userHandle verification
- [x] Python server packages: src-layout refactor (`open_passkey_flask/`, `open_passkey_fastapi/`, `open_passkey_django/`), editable installs working
- [x] `sdk-js`: `PasskeyClient` class — single source of truth for browser-side WebAuthn logic
- [x] `sdk-js`: IIFE bundle (`dist/open-passkey.iife.js`) for `<script>` tag usage
- [x] All frontend SDKs wrap `PasskeyClient`: React, Vue, Svelte, Solid, Angular
- [x] `angular`: Headless components (content projection, signal-based), thin service wrapping PasskeyClient, 22 Jest tests
- [x] `authenticator-ts`: Software authenticator for testing — 7 Vitest tests
- [x] 23 working examples — 4 frontend-only (React, Vue, Angular, Solid → use Locke Gateway), rest are full-stack self-hosted
- [x] Attestation: `none` and `packed` (self-attestation + full x5c)
- [x] Backup flags (BE/BS), PRF extension, userHandle cross-check, sign count rollback detection
- [x] **Session support**: HMAC-SHA256 stateless cookies across all 6 server languages + all framework bindings + all client SDKs
  - Core: `session.ts/go/py/java/cs/rs` — token create/validate, cookie helpers, config validation
  - Server integration: session cookie on `/login/finish`, `GET /session`, `POST /logout` in all 18 server packages
  - Client: `getSession()`, `logout()` in sdk-js + React/Vue/Svelte/Solid/Angular session hooks
  - Tests: 30 Vitest (server-ts), 18 Go, 18 pytest, 14 JUnit, 14 xUnit, 14 Rust inline, 7 Vitest (sdk-js), 3 Jest (angular)

### Backlog
- [ ] Ruby + PHP core libraries
- [ ] Rails + Laravel server bindings
- [ ] `spec/schema/` — JSON Schema for vector file validation
- [ ] Additional attestation formats (TPM, Android)
- [ ] Backup flags enforcement policies (RequireSingleDevice, RequireBackupEligible)

Go HTTP credential stores persist nullable `BackupEligible` enrollment state and the latest verified `BackupState`. Known BE changes are rejected before authentication succeeds; historical nil BE is preserved as unknown. See packages/server-go/README.md.

Hybrid enrollment uses fresh ML-DSA-87 + P-384 keys, RFC10073 combiner and draft-07 AKP serialization, private algorithm -65538. No runtime flag. `authenticator-ts` uses compositeKeyVersion=1 and seed32 plus P-384 PKCS8 internally; encrypted cross-device v1 wire is seed32||canonical SEC1DER64 (96 bytes). Existing nonzero software counters increment; newly created synced credentials retain zero. See docs/COMPOSITE87.md.
