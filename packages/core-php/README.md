# @open-passkey/core-php

WebAuthn/FIDO2 core protocol verification library for PHP with post-quantum support.

## Requirements

- PHP >= 8.1
- `ext-openssl`
- `ext-json`
- `ext-ffi` + liboqs (optional, for ML-DSA-65 post-quantum signatures)

## Install

```bash
composer require open-passkey/core
```

## Usage

### Verify Registration

```php
use OpenPasskey\WebAuthn;

$result = WebAuthn::verifyRegistration(
    rpId: 'example.com',
    expectedChallenge: $challenge,
    expectedOrigin: 'https://example.com',
    clientDataJSON: $credential['response']['clientDataJSON'],
    attestationObject: $credential['response']['attestationObject'],
);

// $result->credentialId   — base64url credential ID (store this)
// $result->publicKeyCose  — base64url COSE public key (store this)
// $result->signCount      — initial sign count (store this)
```

### Verify Authentication

```php
use OpenPasskey\WebAuthn;
use OpenPasskey\Base64Url;

$result = WebAuthn::verifyAuthentication(
    rpId: 'example.com',
    expectedChallenge: $challenge,
    expectedOrigin: 'https://example.com',
    storedPublicKeyCose: Base64Url::decode($storedPublicKeyCose),
    storedSignCount: $storedSignCount,
    clientDataJSON: $credential['response']['clientDataJSON'],
    authenticatorData: $credential['response']['authenticatorData'],
    signature: $credential['response']['signature'],
);

// $result->signCount — update stored sign count to this value
```

## Supported Algorithms

| Algorithm | COSE alg | Notes |
|-----------|----------|-------|
| ES256 (ECDSA P-256) | -7 | Classical, all browsers |
| ML-DSA-87 | -50 | Post-quantum, FIPS 204 (not a validation claim) |
| ML-DSA-65 | -49 | Post-quantum (FIPS 204), requires liboqs |
| ML-DSA-65-ES256 | -52 | Legacy private format; requires liboqs and explicit provenance |

## Post-Quantum Setup (liboqs)

ML-DSA-65 and composite signature verification require [liboqs](https://github.com/open-quantum-safe/liboqs) as a shared library accessible via PHP FFI.

### macOS

```bash
# Build from source (Homebrew installs static-only)
git clone --depth 1 https://github.com/open-quantum-safe/liboqs.git /tmp/liboqs
cmake -S /tmp/liboqs -B /tmp/liboqs/build -DBUILD_SHARED_LIBS=ON -DCMAKE_INSTALL_PREFIX=$HOME/_oqs
cmake --build /tmp/liboqs/build -j$(sysctl -n hw.ncpu)
cmake --install /tmp/liboqs/build

# Run tests with liboqs
LIBOQS_PATH=$HOME/_oqs/lib/liboqs.dylib php vendor/bin/phpunit
```

### Linux

```bash
sudo apt-get install -y cmake ninja-build libssl-dev
git clone --depth 1 https://github.com/open-quantum-safe/liboqs.git /tmp/liboqs
cmake -S /tmp/liboqs -B /tmp/liboqs/build -G Ninja -DBUILD_SHARED_LIBS=ON -DCMAKE_INSTALL_PREFIX=$HOME/_oqs
ninja -C /tmp/liboqs/build && ninja -C /tmp/liboqs/build install

# Run tests with liboqs
LIBOQS_PATH=$HOME/_oqs/lib/liboqs.so php vendor/bin/phpunit
```

The library search order is:
1. `LIBOQS_PATH` env var (exact path)
2. `OQS_INSTALL_PATH` env var + `/lib/liboqs.{dylib,so}`
3. System paths (`/opt/homebrew/lib`, `/usr/local/lib`, `/usr/lib`)

ES256-only verification works without liboqs or FFI.

### PHP FFI Configuration

Ensure `ffi.enable=true` in your `php.ini` (it is `preload` by default, which only works in CLI). For production with post-quantum support:

```ini
extension=ffi
ffi.enable=true
```

## Development

```bash
composer install
php vendor/bin/phpunit                  # ES256 tests only
LIBOQS_PATH=... php vendor/bin/phpunit  # All tests including ML-DSA-65
```

## CI

The GitHub Actions workflow (`.github/workflows/ci.yml`) tests across PHP 8.1, 8.3, and 8.4. It builds liboqs from source (cached) for post-quantum test vectors.

## License

MIT

## Algorithm migration

New registration supports RFC 9964 ML-DSA-87 (`alg=-50`, 2592-byte public key) and ML-DSA-65 (`alg=-49`, 1952-byte public key), both AKP `kty=7` with the raw public key at `-1`, plus ES256. ML-DSA-87 uses pure ML-DSA with empty context and raw 4627-byte signatures. This is algorithm support, not FIPS 140-3 validation or NSA product approval. Historical Open Passkey `kty=8` ML-DSA and `kty=9`/`-52` composite encodings are nonstandard and require explicit trusted per-credential provenance for authentication. IANA `-52` is classical ESP512. Do not relabel original key bytes. See [the migration guide](../../docs/ALGORITHM_MIGRATION.md) for inventory and re-enrollment.

## Extended algorithm policy

ES384 (P-384), RS256 (RSA-2048 compatibility through RSA-8192), and experimental SLH-DSA-SHA2-128s verification are supported alongside ML-DSA-87/65 and ES256. SLH uses private `-65537` and requires trusted opt-in for registration and authentication; no standard COSE assignment exists yet. See [algorithm policy](../../docs/ALGORITHM_POLICY.md).

Pure SLH verification requires liboqs 0.16.0 with `SLH_DSA_PURE_SHA2_128S`; older SPHINCS+ backends are not accepted. Python additionally requires liboqs-python >=0.16.0.2.
