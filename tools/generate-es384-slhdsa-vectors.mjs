// Independent deterministic public fixtures; never use these seeds in production.
// Requires the locked packages/core-ts dependencies. --check never writes files.
import { createHash, createPrivateKey, createPublicKey, sign as rsaSign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { p384 } from '../packages/core-ts/node_modules/@noble/curves/nist.js';
import { slh_dsa_sha2_128s } from '../packages/core-ts/node_modules/@noble/post-quantum/slh-dsa.js';

const b64 = value => Buffer.from(value).toString('base64url');
const sha256 = value => createHash('sha256').update(value).digest();
// Small independent canonical CBOR fixture encoder, not production protocol code.
const head = (major, n) => n < 24 ? Buffer.from([major * 32 + n])
  : n < 256 ? Buffer.from([major * 32 + 24, n])
  : n < 65536 ? Buffer.from([major * 32 + 25, n >> 8, n & 255])
  : Buffer.from([major * 32 + 26, n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
function cbor(value) {
  if (typeof value === 'number') return head(value < 0 ? 1 : 0, value < 0 ? -1 - value : value);
  if (typeof value === 'boolean') return Buffer.from([value ? 0xf5 : 0xf4]);
  if (typeof value === 'string') { const bytes = Buffer.from(value); return Buffer.concat([head(3, bytes.length), bytes]); }
  if (value instanceof Uint8Array) return Buffer.concat([head(2, value.length), value]);
  const entries = [...value.entries()].map(([k, v]) => [cbor(k), cbor(v)])
    .sort(([a], [b]) => a.length - b.length || Buffer.compare(a, b));
  return Buffer.concat([head(5, entries.length), ...entries.flat()]);
}
const map = entries => new Map(entries);
const rpId = 'example.com';
const origin = 'https://example.com';
const seed = Uint8Array.from({ length: 48 }, (_, i) => i);
const slhKey = slh_dsa_sha2_128s.keygen(seed);
const point = p384.getPublicKey(seed, false);
// Deliberately public fixture key. Checked in to make RSA fixtures reproducible.
const rsaPrivateKey = createPrivateKey(readFileSync(new URL('./fixtures/rsa3072-public-test-private-key.pem', import.meta.url)));
const rsaJwk = createPublicKey(rsaPrivateKey).export({ format: 'jwk' });
const rsaModulus = Buffer.from(rsaJwk.n, 'base64url');
const rsaExponent = Buffer.from(rsaJwk.e, 'base64url');
const rsa2048PrivateKey = createPrivateKey(readFileSync(new URL('./fixtures/rsa2048-public-test-private-key.pem', import.meta.url)));
const rsa2048Jwk = createPublicKey(rsa2048PrivateKey).export({ format: 'jwk' });
const profiles = [
  { name: 'es384', alg: -35, key: map([[1, 2], [3, -35], [-1, 2], [-2, point.slice(1, 49)], [-3, point.slice(49)]]),
    sign: message => p384.sign(message, seed, { format: 'der' }),
    wrongHashSign: message => p384.sign(sha256(message), seed, { format: 'der', prehash: false }) },
  { name: 'slhdsa128s', alg: -65537, experimental: true, key: map([[1, 7], [3, -65537], [-1, slhKey.publicKey]]),
    sign: (message, opts = {}) => slh_dsa_sha2_128s.sign(message, slhKey.secretKey, { extraEntropy: false, ...opts }) },
  { name: 'rsa3072', alg: -257, rsa: true, key: map([[1, 3], [3, -257], [-1, rsaModulus], [-2, rsaExponent]]),
    sign: message => rsaSign('sha256', message, rsaPrivateKey) },
  { name: 'rsa2048', alg: -257, rsa: true, key: map([[1, 3], [3, -257], [-1, Buffer.from(rsa2048Jwk.n, 'base64url')], [-2, Buffer.from(rsa2048Jwk.e, 'base64url')]]),
    sign: message => rsaSign('sha256', message, rsa2048PrivateKey) },
];
for (const p of profiles) {
  const credentialId = Buffer.from(`${p.name}-independent-credential`);
  const challenge = b64(Buffer.from(`${p.name}-independent-vector`));
  const client = type => Buffer.from(JSON.stringify({ type, challenge, origin }));
  const authData = Buffer.concat([sha256(rpId), Buffer.from([5, 0, 0, 0, 1])]);
  const clientData = client('webauthn.get');
  const message = Buffer.concat([authData, sha256(clientData)]);
  const signature = Uint8Array.from(p.sign(message));
  const key = cbor(p.key);
  const input = (publicKey = key, sig = signature, experimental = p.experimental ?? false) => ({
    rpId, expectedChallenge: challenge, expectedOrigin: origin,
    experimentalSlhDsa: experimental,
    storedPublicKeyCose: b64(publicKey), storedSignCount: 0,
    credential: { id: b64(credentialId), rawId: b64(credentialId), type: 'public-key', response: {
      authenticatorData: b64(authData), clientDataJSON: b64(clientData), signature: b64(sig),
    } },
  });
  const fail = (suffix, publicKey, sig, error = 'signature_invalid', experimental = p.experimental ?? false) => ({
    name: `reject_${p.name}_${suffix}`, description: `Reject ${suffix.replaceAll('_', ' ')}.`,
    input: input(publicKey, sig, experimental), expected: { success: false, error },
  });
  const damaged = signature.slice(); damaged[0] ^= 1;
  const authCases = [
    { name: `valid_${p.name}_authentication`, description: `Independent Noble ${p.name} signature over the WebAuthn message.`,
      input: input(), expected: { success: true, signCount: 1 } },
    fail('modified_signature', key, damaged),
    fail('truncated_signature', key, signature.slice(0, -1)),
    fail('oversized_signature', key, Buffer.concat([signature, Buffer.from([0])])),
  ];
  const badAlg = new Map(p.key); badAlg.set(3, -7);
  authCases.push(fail('algorithm_confusion', cbor(badAlg), signature, 'unsupported_cose_algorithm'));
  const privateKey = new Map(p.key); privateKey.set(p.experimental ? -2 : p.rsa ? -3 : -4, Buffer.from([1]));
  authCases.push(fail('private_parameter', cbor(privateKey), signature, 'unsupported_cose_algorithm'));
  if (p.experimental) {
    authCases.push(fail('disabled_profile', key, signature, 'unsupported_cose_algorithm', false));
    authCases.push(fail('nonempty_context', key, p.sign(message, { context: Buffer.from('nonempty') })));
    const shortKey = new Map(p.key); shortKey.set(-1, slhKey.publicKey.slice(0, -1));
    authCases.push(fail('public_key_length', cbor(shortKey), signature, 'unsupported_cose_algorithm'));
    for (const reserved of [-51, -52]) {
      const k = new Map(p.key); k.set(3, reserved);
      authCases.push(fail(`conflicting_identifier_${-reserved}`, cbor(k), signature, 'unsupported_cose_algorithm'));
    }
  } else if (p.rsa) {
    const small = new Map(p.key); small.set(-1, p.key.get(-1).slice(-128));
    authCases.push(fail('rsa1024_modulus', cbor(small), signature, 'unsupported_cose_algorithm'));
    const padded = new Map(p.key); padded.set(-1, Buffer.concat([Buffer.from([0]), p.key.get(-1)]));
    authCases.push(fail('nonminimal_modulus', cbor(padded), signature, 'unsupported_cose_algorithm'));
    const even = new Map(p.key); even.set(-2, Buffer.from([2]));
    authCases.push(fail('even_exponent', cbor(even), signature, 'unsupported_cose_algorithm'));
    const paddedExponent = new Map(p.key); paddedExponent.set(-2, Buffer.from([0, 1, 0, 1]));
    authCases.push(fail('nonminimal_exponent', cbor(paddedExponent), signature, 'unsupported_cose_algorithm'));
  } else {
    authCases.push(fail('wrong_hash', key, p.wrongHashSign(message)));
    const badCurve = new Map(p.key); badCurve.set(-1, 1);
    authCases.push(fail('curve_confusion', cbor(badCurve), signature, 'unsupported_cose_algorithm'));
    const offCurve = new Map(p.key); offCurve.set(-2, new Uint8Array(48)); offCurve.set(-3, new Uint8Array(48));
    authCases.push(fail('off_curve', cbor(offCurve), signature, 'unsupported_cose_algorithm'));
  }
  const registration = (rawKey, enabled = p.experimental ?? false, packed = false, statementAlg = p.alg) => {
    const regData = client('webauthn.create');
    const length = Buffer.alloc(2); length.writeUInt16BE(credentialId.length);
    const data = Buffer.concat([sha256(rpId), Buffer.from([0x45, 0, 0, 0, 0]), Buffer.alloc(16), length, credentialId, rawKey]);
    const statement = packed ? map([['alg', statementAlg], ['sig', p.sign(Buffer.concat([data, sha256(regData)]))]]) : new Map();
    return { rpId, expectedChallenge: challenge, expectedOrigin: origin, experimentalSlhDsa: enabled,
      credential: { id: b64(credentialId), rawId: b64(credentialId), type: 'public-key', response: {
        clientDataJSON: b64(regData),
        attestationObject: b64(cbor(map([['fmt', packed ? 'packed' : 'none'], ['authData', data], ['attStmt', statement]]))),
      } } };
  };
  const regCases = [
    { name: `valid_${p.name}_registration`, description: 'Canonical public key with none attestation.', input: registration(key), expected: { success: true, publicKeyCose: b64(key) } },
    { name: `valid_${p.name}_packed_self_registration`, description: 'Packed self-attestation uses the same negotiated credential algorithm.', input: registration(key, p.experimental ?? false, true), expected: { success: true, publicKeyCose: b64(key) } },
    { name: `reject_${p.name}_packed_self_algorithm_mismatch_registration`, description: 'Packed self-attestation algorithm must match the credential key.',
      input: registration(key, p.experimental ?? false, true, -7), expected: { success: false, error: 'unsupported_cose_algorithm' } },
  ];
  const regFail = (suffix, rawKey, enabled = p.experimental ?? false) => ({
    name: `reject_${p.name}_${suffix}_registration`, description: `Reject ${suffix.replaceAll('_', ' ')} at registration.`,
    input: registration(rawKey, enabled), expected: { success: false, error: 'unsupported_cose_algorithm' },
  });
  const extra = new Map(p.key); extra.set(2, Buffer.from('kid'));
  regCases.push(regFail('private_parameter', cbor(privateKey)), regFail('optional_parameter', cbor(extra)),
    regFail('algorithm_confusion', cbor(badAlg)), regFail('noncanonical', Buffer.concat([key.slice(0, 1), Buffer.from([0x18, 1]), key.slice(2)])));
  if (p.experimental) regCases.push(regFail('disabled_profile', key, false));
  if (p.rsa) {
    const small = new Map(p.key); small.set(-1, p.key.get(-1).slice(-128));
    regCases.push(regFail('rsa1024_modulus', cbor(small)));
  }
  const provenance = { implementation: p.rsa ? 'Node.js native crypto' : '@noble/post-quantum 0.5.4 / @noble/curves 2.0.1',
    ...(p.rsa ? { publicTestPrivateKey: `tools/fixtures/${p.name}-public-test-private-key.pem` } : { publicSeedBase64url: b64(seed) }),
    warning: 'Public deterministic test seed; never use in production.',
    profile: p.experimental ? 'Private-use -65537, SLH-DSA-SHA2-128s, pure FIPS205 empty context; not an IANA assignment.' : p.rsa ? `WebAuthn RS256 (-257), ${p.key.get(-1).length * 8}-bit modulus, SHA-256, strict PKCS#1 v1.5 signature; public fixture private key.` : 'WebAuthn ES384 (-35), P-384, SHA-384, strict DER signatures.' };
  for (const [kind, vectors] of [['authentication', authCases], ['registration', regCases]]) {
    const output = JSON.stringify({ description: `Independent ${p.name} WebAuthn ${kind} fixtures.`, provenance, vectors }, null, 2) + '\n';
    const target = new URL(`../spec/vectors/${p.name}_${kind}.json`, import.meta.url);
    if (process.argv.includes('--check')) { if (readFileSync(target, 'utf8') !== output) throw new Error(`Stale ${target.pathname}`); }
    else writeFileSync(target, output);
    console.log(`${process.argv.includes('--check') ? 'Verified' : 'Generated'} ${vectors.length} ${p.name} ${kind} fixtures`);
  }
}
