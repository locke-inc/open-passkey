import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { Passkey } from "../passkey.js";
import { MemoryChallengeStore, MemoryCredentialStore } from "../stores.js";

function setup(experimentalSlhDsa = false) {
  const challengeStore = new MemoryChallengeStore();
  const credentialStore = new MemoryCredentialStore();
  return { challengeStore, credentialStore, passkey: new Passkey({
    rpId: "example.com", rpDisplayName: "Example", origin: "https://example.com",
    challengeStore, credentialStore, experimentalSlhDsa,
  }) };
}
const fixture = (file: string) => JSON.parse(readFileSync(new URL(`../../../../spec/vectors/${file}`, import.meta.url), "utf8")).vectors[0].input;

describe("algorithm policy at the server boundary", () => {
  it.each([false, true])("keeps composite first, ML-DSA-87 second and ES256 last; private SLH opt-in=%s", async enabled => {
    const { passkey } = setup(enabled);
    const options = await passkey.beginRegistration({ userId: "new-user", username: "New User" });
    expect(options.pubKeyCredParams.map(p => p.alg)).toEqual(enabled
      ? [-65538, -50, -65537, -35, -257, -7] : [-65538, -50, -35, -257, -7]);
  });

  for (const family of ["es384", "rsa3072", "rsa2048", "slhdsa128s"]) {
    it.each([false, true])(`${family} registration and assertion use trusted configuration, opt-in=%s`, async enabled => {
      const registration = fixture(`${family}_registration.json`);
      const authentication = fixture(`${family}_authentication.json`);
      const { passkey, challengeStore, credentialStore } = setup(enabled);
      await challengeStore.store("fixture-user", JSON.stringify({ challenge: registration.expectedChallenge,
        prfSalt: Buffer.alloc(32).toString("base64url") }), 300000);
      const request = { userId: "fixture-user", credential: registration.credential, experimentalSlhDsa: true };
      if (family === "slhdsa128s" && !enabled) {
        await expect(passkey.finishRegistration(request)).rejects.toThrow();
      } else {
        expect((await passkey.finishRegistration(request)).registered).toBe(true);
      }
      // Seed independently for the assertion check even after rejected registration.
      await credentialStore.store({ credentialId: Buffer.from(authentication.credential.id, "base64url"),
        publicKeyCose: Buffer.from(authentication.storedPublicKeyCose, "base64url"),
        signCount: authentication.storedSignCount, userId: "fixture-user", prfSupported: false });
      await challengeStore.store("fixture-user", authentication.expectedChallenge, 300000);
      const assertion = { userId: "fixture-user", credential: authentication.credential, experimentalSlhDsa: true };
      if (family === "slhdsa128s" && !enabled) {
        await expect(passkey.finishAuthentication(assertion)).rejects.toThrow();
      } else {
        expect((await passkey.finishAuthentication(assertion)).authenticated).toBe(true);
      }
    });
  }
});
