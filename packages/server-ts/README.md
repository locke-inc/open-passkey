# @open-passkey/server

Framework-agnostic WebAuthn server handler logic with post-quantum cryptography support.

This package contains the shared `Passkey` class, credential/challenge stores, session management, and all ceremony orchestration. Framework-specific packages (Express, Fastify, Next.js, etc.) are thin wrappers around this. Use this directly if you need full control or are integrating with an unsupported framework.

## Install

```bash
npm install @open-passkey/server
```

## Usage

```typescript
import {
  Passkey,
  MemoryChallengeStore,
  MemoryCredentialStore,
} from "@open-passkey/server";

const passkey = new Passkey({
  rpId: "example.com",
  rpName: "My App",
  origin: "https://example.com",
  challengeStore: new MemoryChallengeStore(),
  credentialStore: new MemoryCredentialStore(),
});

// Registration ceremony
const regOptions = await passkey.beginRegistration({ userId, username });
const regResult = await passkey.finishRegistration({ userId, credential });

// Authentication ceremony
const authOptions = await passkey.beginAuthentication({ userId });
const authResult = await passkey.finishAuthentication({ userId, credential });
```

### With sessions

```typescript
const passkey = new Passkey({
  rpId: "example.com",
  rpName: "My App",
  origin: "https://example.com",
  challengeStore: new MemoryChallengeStore(),
  credentialStore: new MemoryCredentialStore(),
  session: {
    secret: "your-32+-character-hmac-secret-here",
    duration: 86400000, // 24h in ms
  },
});
```

Session tokens are HMAC-SHA256 signed, stateless cookies. The `finishAuthentication` result will include a `sessionToken` string when sessions are configured.

### Custom stores

Implement `ChallengeStore` and `CredentialStore` interfaces for production use (e.g., backed by a database):

```typescript
import type { ChallengeStore, CredentialStore } from "@open-passkey/server";
```

## Supported Algorithms

| Algorithm | COSE alg | Notes |
|-----------|----------|-------|
| ES256 (ECDSA P-256) | -7 | Classical, all browsers |
| ML-DSA-65 (Dilithium3) | -49 | Post-quantum, FIPS 204 |
| Historical composite (existing only) | historical -52 | Nonstandard; explicit stored provenance required |

## Related Packages

| Package | Description |
|---------|-------------|
| [@open-passkey/core](https://www.npmjs.com/package/@open-passkey/core) | Core protocol verification |
| [@open-passkey/express](https://www.npmjs.com/package/@open-passkey/express) | Express middleware |
| [@open-passkey/fastify](https://www.npmjs.com/package/@open-passkey/fastify) | Fastify plugin |
| [@open-passkey/hono](https://www.npmjs.com/package/@open-passkey/hono) | Hono middleware |
| [@open-passkey/nextjs](https://www.npmjs.com/package/@open-passkey/nextjs) | Next.js handlers |
| [@open-passkey/sdk](https://www.npmjs.com/package/@open-passkey/sdk) | Browser SDK |

## License

MIT

## Algorithm migration

New registrations accept ES256 or ML-DSA-65 with RFC 9964 AKP `kty=7` (alg `-49`, public bytes at `-1`). Historical `kty=8` ML-DSA and `kty=9`/`-52` composite keys require explicit per-credential provenance for authentication. IANA `-52` means classical ESP512. Do not relabel stored bytes or infer provenance from algorithm identifiers. See [migration and inventory](../../docs/ALGORITHM_MIGRATION.md).

## Algorithm policy

ML-DSA-87 is preferred, followed by ES384, RSA, and ES256 last. RSA-2048 credentials remain supported; the software authenticator generates RSA-4096. Private-use SLH-DSA-SHA2-128s is disabled by default and requires trusted producer/verifier opt-in. See [algorithm policy](../../docs/ALGORITHM_POLICY.md) for exact configuration names, formats and identifier status.
