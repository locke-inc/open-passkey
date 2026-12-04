import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { verifyAuthentication } from "../authentication.js";
import type { LegacyCredentialFormat } from "../types.js";

const input = JSON.parse(readFileSync(new URL("../../../../spec/vectors/mldsa87_authentication.json", import.meta.url), "utf8")).vectors[0].input;
const key = Buffer.from(input.storedPublicKeyCose, "base64url");
describe("ML-DSA-87 has no legacy format", () => {
  for (const format of ["open-passkey-mldsa65-v0", "open-passkey-composite-v0"]) {
    for (const kty of [7, 8]) {
      it(`rejects ${format} provenance with kty ${kty}`, () => {
        const publicKey = Buffer.from(key); publicKey[2] = kty;
        expect(() => verifyAuthentication({
          rpId: input.rpId, expectedOrigin: input.expectedOrigin, expectedChallenge: input.expectedChallenge,
          storedSignCount: 0, storedPublicKeyCose: publicKey, ...input.credential.response,
          legacyCredentialFormat: format as LegacyCredentialFormat,
        })).toThrow();
      });
    }
  }
});
