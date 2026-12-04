import { describe, expect, it } from "vitest";
import { decode } from "cborg";
import { createCredential, getAssertion } from "../index.js";
import { verifyRegistration, verifyAuthentication } from "../../../core-ts/src/index.js";

const ceremony = { userPresent: true, userVerified: false, backupEligible: true, backupState: true };
const b64 = (value: Uint8Array) => Buffer.from(value).toString("base64url");
const bytes = (value: string) => new Uint8Array(Buffer.from(value, "base64url"));
const create = (algorithms: number[]) => createCredential({
  rpId: "example.com", rpName: "Example", userId: new Uint8Array([1]), userName: "reader",
  challenge: new Uint8Array([1, 2, 3]), origin: "https://example.com", algorithms, ceremony,
});
const request = (credential: Awaited<ReturnType<typeof create>>["credential"]) => ({
  rpId: "example.com", origin: "https://example.com", challenge: new Uint8Array([4, 5, 6]), credential, ceremony,
});

for (const [algorithm, publicLength, signatureLength] of [[-50, 2592, 4627], [-49, 1952, 3309]]) {
  describe(`pure ML-DSA ${algorithm}`, () => {
    it("creates a canonical public credential and signs a strict-core-verifiable assertion", async () => {
      const result = await create([algorithm, -7]);
      const publicKey = decode(result.publicKeyCose, { useMaps: true }) as Map<number, unknown>;
      expect(publicKey.get(1)).toBe(7);
      expect(publicKey.get(3)).toBe(algorithm);
      expect((publicKey.get(-1) as Uint8Array).length).toBe(publicLength);
      expect(publicKey.size).toBe(3);
      expect(result.credential.algorithm).toBe(algorithm);
      expect(result.credential.privateKeySeed?.length).toBe(32);
      expect(result.credential.privateKeyPkcs8.length).toBe(0);
      expect(result.credential.publicKeySpki.length).toBe(0);
      const registration = verifyRegistration({
        rpId: "example.com", expectedOrigin: "https://example.com", expectedChallenge: b64(new Uint8Array([1, 2, 3])),
        clientDataJSON: result.response.clientDataJSON, attestationObject: result.response.attestationObject,
      });
      expect(Array.from(registration.publicKeyCose)).toEqual(Array.from(result.publicKeyCose));
      const attestation = decode(bytes(result.response.attestationObject), { useMaps: true }) as Map<string, unknown>;
      expect(Array.from(bytes(result.response.authenticatorData))).toEqual(Array.from(attestation.get("authData") as Uint8Array));
      expect(registration.flags & 4).toBe(0);
      const assertion = await getAssertion(request(result.credential));
      expect(bytes(assertion.response.signature).length).toBe(signatureLength);
      const verified = verifyAuthentication({
        rpId: "example.com", expectedOrigin: "https://example.com", expectedChallenge: b64(new Uint8Array([4, 5, 6])),
        storedPublicKeyCose: registration.publicKeyCose, storedSignCount: 0, ...assertion.response,
      });
      expect(verified.signCount).toBe(0);
      expect(verified.flags & 4).toBe(0);
      const tampered = bytes(assertion.response.signature); tampered[0] ^= 1;
      expect(() => verifyAuthentication({
        rpId: "example.com", expectedOrigin: "https://example.com", expectedChallenge: b64(new Uint8Array([4, 5, 6])),
        storedPublicKeyCose: registration.publicKeyCose, storedSignCount: 0, ...assertion.response, signature: b64(tampered),
      })).toThrow();
    });
    it("rejects missing, malformed, or mismatched private seeds and algorithm metadata", async () => {
      const { credential } = await create([algorithm]);
      for (const privateKeySeed of [undefined, new Uint8Array(31), new Uint8Array(32)]) {
        await expect(getAssertion(request({ ...credential, privateKeySeed }))).rejects.toThrow();
      }
      await expect(getAssertion(request({ ...credential, algorithm: -7 }))).rejects.toThrow("algorithm mismatch");
      await expect(getAssertion(request({ ...credential, algorithm: undefined }))).rejects.toThrow("algorithm mismatch");
    });
    it("honors user verification and immutable backup eligibility before signing", async () => {
      const { credential } = await create([algorithm]);
      await expect(getAssertion({ ...request(credential), userVerification: "required" })).rejects.toThrow();
      await expect(getAssertion({ ...request(credential), ceremony: { ...ceremony, backupEligible: false, backupState: false } })).rejects.toThrow("Backup eligibility mismatch");
    });
  });
}

it("honors requested ordering, retains old ES256 records, and never substitutes an unsupported algorithm", async () => {
  const { credential } = await create([-7, -50]);
  expect(credential.algorithm).toBe(-7);
  const legacy = { ...credential }; delete legacy.algorithm;
  const assertion = await getAssertion(request(legacy));
  expect(bytes(assertion.response.signature).length).toBeLessThan(80);
  await expect(create([-8, -257])).rejects.toThrow("No supported algorithm");
});
