import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { decode, encode } from 'cborg';
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';
import { createCredential, getAssertion } from '../index.js';
import { verifyAuthentication, verifyRegistration, UnsupportedAlgorithmError, SignatureInvalidError } from '../../../core-ts/src/index.js';

const SLH = -65537;
const ceremony = { userPresent: true, userVerified: false, backupEligible: true, backupState: true };
const b64 = (value: Uint8Array) => Buffer.from(value).toString('base64url');
const bytes = (value: string) => new Uint8Array(Buffer.from(value, 'base64url'));
const create = (algorithms: number[], experimentalSlhDsa = false) => createCredential({
  rpId: 'example.com', rpName: 'Example', userId: new Uint8Array([1]), userName: 'reader',
  challenge: new Uint8Array([1, 2, 3]), origin: 'https://example.com', algorithms, ceremony, experimentalSlhDsa,
});
const request = (credential: Awaited<ReturnType<typeof create>>['credential'], experimentalSlhDsa = false) => ({
  rpId: 'example.com', origin: 'https://example.com', challenge: new Uint8Array([4, 5, 6]), credential, ceremony, experimentalSlhDsa,
});
const registrationInput = (result: Awaited<ReturnType<typeof create>>, experimentalSlhDsa = false) => ({
  rpId: 'example.com', expectedOrigin: 'https://example.com', expectedChallenge: b64(new Uint8Array([1, 2, 3])),
  clientDataJSON: result.response.clientDataJSON, attestationObject: result.response.attestationObject, experimentalSlhDsa,
});
const assertionInput = (key: Uint8Array, response: Awaited<ReturnType<typeof getAssertion>>['response'], experimentalSlhDsa = false) => ({
  rpId: 'example.com', expectedOrigin: 'https://example.com', expectedChallenge: b64(new Uint8Array([4, 5, 6])),
  storedPublicKeyCose: key, storedSignCount: 0, ...response, experimentalSlhDsa,
});

describe('ES384 P-384 compatibility', () => {
  it('creates canonical P-384 credentials and authenticates SHA-384 DER signatures', async () => {
    const result = await create([-35, -7]);
    const key = decode(result.publicKeyCose, { useMaps: true }) as Map<number, unknown>;
    expect([key.get(1), key.get(3), key.get(-1)]).toEqual([2, -35, 2]);
    expect((key.get(-2) as Uint8Array).length).toBe(48);
    expect((key.get(-3) as Uint8Array).length).toBe(48);
    expect(result.credential.privateKeySeed).toBeUndefined();
    const registration = verifyRegistration(registrationInput(result));
    const assertion = await getAssertion(request(result.credential));
    expect(verifyAuthentication(assertionInput(registration.publicKeyCose, assertion.response)).signCount).toBe(0);
    const signed = Buffer.concat([bytes(assertion.response.authenticatorData), createHash('sha256').update(bytes(assertion.response.clientDataJSON)).digest()]);
    const publicKey = createPublicKey({ key: Buffer.from(result.credential.publicKeySpki), format: 'der', type: 'spki' });
    expect(verify('sha384', signed, publicKey, bytes(assertion.response.signature))).toBe(true);
    expect(verify('sha256', signed, publicKey, bytes(assertion.response.signature))).toBe(false);
    expect(() => verifyAuthentication(assertionInput(registration.publicKeyCose, { ...assertion.response, signature: b64(new Uint8Array(96)) }))).toThrow(SignatureInvalidError);
    for (const curve of [1, 3]) {
      key.set(-1, curve);
      expect(() => verifyAuthentication(assertionInput(encode(key), assertion.response))).toThrow(UnsupportedAlgorithmError);
    }
    await expect(getAssertion(request({ ...result.credential, algorithm: -7 }))).rejects.toThrow();
  });
  it('preserves relying-party ordering and rejects unexpected seed material', async () => {
    expect((await create([-7, -35])).credential.algorithm).toBe(-7);
    const p384 = await create([-35]);
    await expect(getAssertion(request({ ...p384.credential, privateKeySeed: new Uint8Array(32) }))).rejects.toThrow();
  });
});

describe('private experimental SLH-DSA-SHA2-128s', () => {
  it('requires trusted opt-in to create, register, sign and verify', async () => {
    await expect(create([SLH])).rejects.toThrow('No supported algorithm');
    expect((await create([SLH, -7])).credential.algorithm).toBe(-7);
    const result = await create([SLH, -7], true);
    expect(result.credential.algorithm).toBe(SLH);
    expect(result.credential.privateKeySeed?.length).toBe(48);
    expect(result.credential.privateKeyPkcs8.length).toBe(0);
    expect(result.credential.publicKeySpki.length).toBe(0);
    expect(Buffer.from(result.publicKeyCose.subarray(0, 12)).toString('hex')).toBe('a30107033a00010000205820');
    const key = decode(result.publicKeyCose, { useMaps: true }) as Map<number, unknown>;
    expect((key.get(-1) as Uint8Array).length).toBe(32);
    expect(() => verifyRegistration(registrationInput(result))).toThrow(UnsupportedAlgorithmError);
    const registration = verifyRegistration(registrationInput(result, true));
    await expect(getAssertion(request(result.credential))).rejects.toThrow();
    const assertion = await getAssertion(request(result.credential, true));
    expect(bytes(assertion.response.signature).length).toBe(7856);
    expect(() => verifyAuthentication(assertionInput(registration.publicKeyCose, assertion.response))).toThrow(UnsupportedAlgorithmError);
    expect(verifyAuthentication(assertionInput(registration.publicKeyCose, assertion.response, true)).signCount).toBe(0);
    const signed = Buffer.concat([bytes(assertion.response.authenticatorData), createHash('sha256').update(bytes(assertion.response.clientDataJSON)).digest()]);
    expect(slh_dsa_sha2_128s.verify(bytes(assertion.response.signature), signed, key.get(-1) as Uint8Array)).toBe(true);
    expect(slh_dsa_sha2_128s.internal.verify(bytes(assertion.response.signature), signed, key.get(-1) as Uint8Array)).toBe(false);
    const tampered = bytes(assertion.response.signature); tampered[0] ^= 1;
    expect(() => verifyAuthentication(assertionInput(registration.publicKeyCose, { ...assertion.response, signature: b64(tampered) }, true))).toThrow(SignatureInvalidError);
    expect(() => verifyAuthentication(assertionInput(registration.publicKeyCose, { ...assertion.response, signature: b64(tampered.subarray(1)) }, true))).toThrow(SignatureInvalidError);
    for (const privateKeySeed of [undefined, new Uint8Array(32), new Uint8Array(48)]) {
      await expect(getAssertion(request({ ...result.credential, privateKeySeed }, true))).rejects.toThrow();
    }
    for (const alg of [-51, -52]) {
      key.set(3, alg);
      expect(() => verifyAuthentication(assertionInput(encode(key), assertion.response, true))).toThrow(UnsupportedAlgorithmError);
    }
  }, 30000);
});

describe('large RSA compatibility', () => {
  it('generates RSA-4096 and verifies bounded RS256 while rejecting malformed/weak public keys', async () => {
    const result = await create([-257, -7]);
    expect(result.credential.algorithm).toBe(-257);
    expect(result.credential.privateKeySeed).toBeUndefined();
    const publicKey = createPublicKey({ key: Buffer.from(result.credential.publicKeySpki), format: 'der', type: 'spki' });
    expect(publicKey.asymmetricKeyDetails?.modulusLength).toBe(4096);
    const key = decode(result.publicKeyCose, { useMaps: true }) as Map<number, unknown>;
    expect([key.get(1), key.get(3), (key.get(-1) as Uint8Array).length]).toEqual([3, -257, 512]);
    const registered = verifyRegistration(registrationInput(result));
    const assertion = await getAssertion(request(result.credential));
    expect(bytes(assertion.response.signature).length).toBe(512);
    expect(verifyAuthentication(assertionInput(registered.publicKeyCose, assertion.response)).signCount).toBe(0);
    const invalidKeys: Map<number, unknown>[] = [];
    const withN = new Map(key); withN.set(-1, new Uint8Array([0, ...(key.get(-1) as Uint8Array)])); invalidKeys.push(withN);
    const withE = new Map(key); withE.set(-2, new Uint8Array([0, 1, 0, 1])); invalidKeys.push(withE);
    const withPrivate = new Map(key); withPrivate.set(-3, new Uint8Array([1])); invalidKeys.push(withPrivate);
    const weak = generateKeyPairSync('rsa', { modulusLength: 1024 }).publicKey.export({ format: 'jwk' });
    invalidKeys.push(new Map([[1, 3], [3, -257], [-1, bytes(weak.n!)], [-2, bytes(weak.e!)]]));
    for (const invalid of invalidKeys) {
      expect(() => verifyAuthentication(assertionInput(encode(invalid), assertion.response))).toThrow(UnsupportedAlgorithmError);
    }
    await expect(getAssertion(request({ ...result.credential, privateKeySeed: new Uint8Array(32) }))).rejects.toThrow();
  }, 30000);
});

it('continues to sign and verify explicitly tagged pre-existing RSA-2048 credentials', async () => {
  const input = JSON.parse(readFileSync(new URL('../../../../spec/vectors/rsa2048_registration.json', import.meta.url), 'utf8')).vectors[0].input;
  const registration = verifyRegistration({ rpId: input.rpId, expectedOrigin: input.expectedOrigin,
    expectedChallenge: input.expectedChallenge, ...input.credential.response });
  const key = createPrivateKey(readFileSync(new URL('../../../../tools/fixtures/rsa2048-public-test-private-key.pem', import.meta.url)));
  const base = (await create([-7])).credential;
  const credential = { ...base, algorithm: -257 as const, publicKeyCose: registration.publicKeyCose,
    privateKeyPkcs8: new Uint8Array(key.export({ format: 'der', type: 'pkcs8' })),
    publicKeySpki: new Uint8Array(createPublicKey(key).export({ format: 'der', type: 'spki' })),
  };
  const assertion = await getAssertion(request(credential));
  expect(bytes(assertion.response.signature).length).toBe(256);
  expect(verifyAuthentication(assertionInput(registration.publicKeyCose, assertion.response)).signCount).toBe(0);
});
