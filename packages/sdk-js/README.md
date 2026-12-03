# @open-passkey/sdk

Framework-agnostic browser SDK for passkey (WebAuthn/FIDO2) authentication with post-quantum cryptography support.

This is the canonical browser-side client. It handles base64url encoding, `navigator.credentials` calls, PRF extension handling, and HTTP communication with your passkey server. All frontend framework packages (React, Vue, Svelte, Solid, Angular) wrap this SDK.

## Install

```bash
npm install @open-passkey/sdk
```

## Quick Start

You can add passkeys to your app **without running your own backend**. [Locke Gateway](https://gateway.locke.id) is a free hosted passkey server -- just point the SDK at it with your domain:

```typescript
import { PasskeyClient } from "@open-passkey/sdk";

const passkey = new PasskeyClient({
  provider: "locke-gateway",
  rpId: "example.com", // your domain
});
```

### Self-hosted

If you're running your own passkey server (e.g., with `@open-passkey/express` or `@open-passkey/nextjs`), point to it directly:

```typescript
import { PasskeyClient } from "@open-passkey/sdk";

const passkey = new PasskeyClient({ baseUrl: "/passkey" });
```

### Register a passkey

```typescript
const result = await passkey.register("user-id-123", "alice@example.com");
// { credentialId, registered, prfSupported }
```

### Authenticate

```typescript
// With a known user
const result = await passkey.authenticate("user-id-123");
// { userId, authenticated, prfSupported }

// Discoverable (usernameless)
const result = await passkey.authenticate();
```

### Sessions

```typescript
// Check current session (reads HttpOnly cookie)
const session = await passkey.getSession();
// { userId, authenticated } or null

// Logout (clears session cookie)
await passkey.logout();
```

### Script tag (IIFE bundle)

For server-rendered apps without a JS bundler:

```html
<script src="https://unpkg.com/@open-passkey/sdk/dist/open-passkey.iife.js"></script>
<script>
  const passkey = new OpenPasskey.PasskeyClient({ baseUrl: "/passkey" });
</script>
```

## API

| Method | Returns | Description |
|--------|---------|-------------|
| `register(userId, username)` | `Promise<RegistrationResult>` | Create a new passkey |
| `authenticate(userId?)` | `Promise<AuthenticationResult>` | Sign in with a passkey |
| `getSession()` | `Promise<AuthenticationResult \| null>` | Validate current session |
| `lock()` | `Promise<void>` | Revoke this client's vaults; require fresh PRF to unlock |
| `logout()` | `Promise<void>` | Lock locally and end the server session |
| `vault()` | `Vault` | Get E2E encrypted vault (requires PRF-capable authenticator) |

### Vault (E2E Encrypted Key-Value Store)

After authenticating with a PRF-capable authenticator, you can use the vault for client-side encrypted storage. The encryption key is derived from the WebAuthn PRF output — the server only ever sees ciphertext.

```typescript
const result = await passkey.authenticate("user-id-123");
const vault = passkey.vault();

await vault.setItem("api-key", "sk_live_abc123");
const val = await vault.getItem("api-key");       // "sk_live_abc123"
await vault.removeItem("api-key");
await passkey.lock(); // revokes vault; authenticate again before opening a new one
```

| Method | Returns | Description |
|--------|---------|-------------|
| `setItem(key, value)` | `Promise<void>` | Encrypt and store a value |
| `getItem(key)` | `Promise<string \| null>` | Retrieve and decrypt a value (null if not found) |
| `removeItem(key)` | `Promise<void>` | Delete a stored item |
| `lock()` | `void` | Revoke this vault instance |
| `persistKey()` | `Promise<void>` | Deprecated; erase legacy cache and reject (fresh PRF required) |
| `Vault.restore(baseUrl, sessionToken?)` | `Promise<Vault \| null>` | Deprecated; erase legacy cache and always return `null` |
| `Vault.clear()` | `Promise<void>` | Remove legacy cached keys; does not revoke live vaults |

Keys remain in memory. After lock or reload, call `authenticate()` with a PRF-capable credential and create a new vault. A valid server session does not release a decryption key. `Vault.fromCryptoKeys()` is an advanced interface for caller-managed keys; its caller owns their storage and release policy.

**Migration:** remove `persistKey()` calls and replace restore-on-load with fresh authentication. The SDK attempts to clear old IndexedDB keys during construction, ceremonies, lock, and deprecated persistence calls. Storage failures never enable restoration. Update every consuming application's SDK bundle; this does not erase keys in old apps, copied profiles/backups, other applications' caches, or application-retained `prfOutput`. Key rotation and re-encryption are required for previously exposed data.

#### Server contract

The Vault class uses three endpoints on your server, all requiring session authentication:

| Method | Path | Request Body | Success Response |
|--------|------|-------------|-----------------|
| PUT | `{baseUrl}/vault/{key}` | `{ "value": "<base64url>" }` | 204 No Content |
| GET | `{baseUrl}/vault/{key}` | -- | `{ "value": "<base64url>" }` or 404 |
| DELETE | `{baseUrl}/vault/{key}` | -- | 204 No Content |

The SDK blinds key names with HMAC-SHA-256, sending opaque base64url tokens. Values are opaque ciphertext; the server should store and return them without interpretation. The SDK does not enumerate plaintext names.

[Locke Gateway](https://gateway.locke.id) implements these endpoints. For self-hosted deployments, implement these routes with your own storage backend.

#### Security details

- **Encryption**: AES-256-GCM with a random 12-byte IV per `setItem` call. HKDF-SHA-256 derives separate encryption and HMAC keys from PRF output. Derived keys are non-extractable, but same-origin JavaScript can still use them; this does not protect against active code injection or establish device binding.
- **Post-quantum scope**: AES-256 and the symmetric derivation are appropriate building blocks against quantum attacks when the PRF remains secret ([NIST guidance](https://csrc.nist.gov/projects/post-quantum-cryptography/faqs)). This does not certify the authenticator, sync/recovery provider, sessions, TLS, or browser. [WebAuthn PRF](https://www.w3.org/TR/webauthn-3/#prf-extension) may use CTAP `hmac-secret`; [CTAP PIN/UV protocols](https://fidoalliance.org/specs/fido-v2.3-ps-20260226/fido-client-to-authenticator-protocol-v2.3-ps-20260226.html#pinProto) use P-256 ECDH. Capturing that exchange creates a harvest-now-decrypt-later risk for its PRF output. A post-quantum signature does not upgrade that key agreement.
- **IV limits**: Random 96-bit IVs must not repeat under a key. Applications must budget writes across devices and tabs sharing the key and rotate before their applicable AES-GCM usage limit; the SDK does not enforce a lifetime counter.
- **Lock/logout**: `PasskeyClient.lock()` revokes this client's vault instances, clears its PRF output, and erases legacy cached keys. Logout performs that local lock before contacting the server, including when the request fails. In-flight reads reject after lock. Applications must wire their lock action to `PasskeyClient.lock()` and avoid retaining independent key copies.

## Related Packages

| Package | Description |
|---------|-------------|
| [@open-passkey/react](https://www.npmjs.com/package/@open-passkey/react) | React hooks |
| [@open-passkey/vue](https://www.npmjs.com/package/@open-passkey/vue) | Vue 3 composables |
| [@open-passkey/svelte](https://www.npmjs.com/package/@open-passkey/svelte) | Svelte stores |
| [@open-passkey/solid](https://www.npmjs.com/package/@open-passkey/solid) | SolidJS primitives |
| [@open-passkey/angular](https://www.npmjs.com/package/@open-passkey/angular) | Angular components + service |
| [@open-passkey/express](https://www.npmjs.com/package/@open-passkey/express) | Express server |
| [@open-passkey/nextjs](https://www.npmjs.com/package/@open-passkey/nextjs) | Next.js server |

## License

MIT
