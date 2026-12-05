#!/usr/bin/env node
// Read a trusted credential-store export; never mutate credential bytes or infer legacy provenance.
// Build core-ts first: npm run build --prefix packages/core-ts
import { readFileSync, realpathSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { decode } from '../packages/core-ts/node_modules/cbor-x/index.js';
import { validateCredentialPublicKey, validateRegistrationPublicKey } from '../packages/core-ts/dist/cose.js';

export function inventoryCredential(record) {
  record = record && typeof record === 'object' ? record : {};
  const result = {
    credentialId: record.credentialId ?? null,
    rpId: record.rpId ?? null,
    enrolledAt: record.enrolledAt ?? null,
    classification: 'unknown',
    assurance: 'encoding-only',
    verifierPolicy: record.verifierPolicy ?? 'unknown',
    legacyCredentialFormat: record.legacyCredentialFormat ?? null,
    enrollmentProvenance: record.enrollmentProvenance ?? null,
  };
  try {
    if (typeof record.publicKeyCose !== 'string' || !/^[A-Za-z0-9_-]+$/.test(record.publicKeyCose)) throw Error('invalid publicKeyCose');
    const bytes = Buffer.from(record.publicKeyCose, 'base64url');
    if (bytes.toString('base64url') !== record.publicKeyCose) throw Error('noncanonical base64url');
    result.publicKeyCoseSha256 = createHash('sha256').update(bytes).digest('hex');
    const key = decode(bytes);
    result.alg = Number.isSafeInteger(key?.['3']) ? key['3'] : null;
    result.kty = Number.isSafeInteger(key?.['1']) ? key['1'] : null;
    validateCredentialPublicKey(bytes, record.legacyCredentialFormat ?? undefined, true);
    if (record.legacyCredentialFormat) {
      // This annotation must come from independently established deployment/enrollment records.
      if (!record.enrollmentProvenance) throw Error('legacy provenance evidence missing');
      result.classification = 'legacy-nonstandard';
      result.action = 're-enroll; retain original encoding';
    } else {
      // Duplicate/optional/noncanonical fields are not standard WebAuthn credential encodings.
      validateRegistrationPublicKey(bytes, true);
      const classifications = { '-65538': 'experimental-private-mldsa87-es384-encoding', '-50': 'standard-mldsa87-encoding', '-49': 'standard-mldsa65-encoding', '-7': 'classical-es256', '-35': 'classical-es384', '-257': 'classical-rs256', '-65537': 'experimental-private-slh-dsa-sha2-128s-encoding' };
      result.classification = classifications[result.alg] ?? 'unknown';
      if (result.alg === -257) {
        const modulus = key['-1'];
        result.rsaModulusBits = (modulus.length - 1) * 8 + 32 - Math.clz32(modulus[0]);
      }
      if (result.alg === -65538) result.action = 'private-use composite profile; retain bytes and re-enroll when a final identifier/profile is adopted';
      if (result.alg === -65537) result.action = 'private-use experimental profile; verify trusted opt-in and plan re-enrollment when assigned';
    }
  } catch {
    result.action = 'investigate provenance; do not count as post-quantum';
  }
  return result;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === realpathSync(process.argv[1])) {
  const records = JSON.parse(readFileSync(process.argv[2] ?? 0, 'utf8'));
  if (!Array.isArray(records)) throw Error('Expected JSON array of credential-store records');
  const credentials = records.map(inventoryCredential);
  const counts = {};
  for (const row of credentials) counts[row.classification] = (counts[row.classification] ?? 0) + 1;
  process.stdout.write(JSON.stringify({ schemaVersion: 1, scope: 'provided credential-store export only', counts, credentials }, null, 2) + '\n');
}
