import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { encode } from "cbor-x";
import { describe, expect, it } from "vitest";
import { verifyAuthentication } from "../authentication.js";
import { verifyRegistration } from "../registration.js";
import { UnsupportedAlgorithmError } from "../errors.js";
import type { LegacyCredentialFormat } from "../types.js";

const load = (name: string) => JSON.parse(readFileSync(new URL(`../../../../spec/vectors/${name}`, import.meta.url), "utf8")).vectors[0].input;
const standard = load("mldsa65_authentication.json");
const composite = load("hybrid_authentication.json");
const decode = (s: string) => Buffer.from(s, "base64url");
const standardKey = decode(standard.storedPublicKeyCose);
const legacyKey = Buffer.from(standardKey);
legacyKey[2] = 8;

function assertion(input: typeof standard, key: Uint8Array, format?: string) {
  const response = input.credential.response;
  return verifyAuthentication({
    rpId: input.rpId, expectedOrigin: input.expectedOrigin,
    expectedChallenge: input.expectedChallenge, storedSignCount: input.storedSignCount,
    storedPublicKeyCose: key, ...response,
    legacyCredentialFormat: format as LegacyCredentialFormat | undefined,
  });
}

function register(key: Uint8Array) {
  const authData = Buffer.concat([
    createHash("sha256").update("example.com").digest(),
    Buffer.from([0x41, 0, 0, 0, 0]), Buffer.alloc(16), Buffer.from([0, 1, 1]), key,
  ]);
  return verifyRegistration({
    rpId: "example.com", expectedOrigin: "https://example.com", expectedChallenge: "c",
    clientDataJSON: Buffer.from(JSON.stringify({ type: "webauthn.create", origin: "https://example.com", challenge: "c" })).toString("base64url"),
    attestationObject: Buffer.from(encode({ fmt: "none", attStmt: {}, authData })).toString("base64url"),
  });
}

describe("credential format policy", () => {
  it("accepts standards-only ML-DSA registration with none attestation", () => {
    expect(Buffer.from(register(standardKey).publicKeyCose)).toEqual(standardKey);
  });
  const privateKey = Buffer.concat([Buffer.from([0xa4]), standardKey.subarray(1), Buffer.from([0x21, 0x40])]);
  const optionalKey = Buffer.concat([Buffer.from([0xa4]), standardKey.subarray(1), Buffer.from([0x02, 0x40])]);
  const overlongKty = Buffer.concat([standardKey.subarray(0, 2), Buffer.from([0x18, 0x07]), standardKey.subarray(3)]);
  const reordered = Buffer.concat([Buffer.from([0xa3]), standardKey.subarray(3, 6), standardKey.subarray(1, 3), standardKey.subarray(6)]);
  for (const [name, key] of [
    ["legacy ML-DSA", legacyKey], ["legacy composite", decode(composite.storedPublicKeyCose)],
    ["private AKP parameter", privateKey], ["optional COSE parameter", optionalKey],
    ["overlong integer", overlongKty], ["noncanonical field order", reordered],
  ] as const) {
    it(`rejects ${name} during none registration`, () => {
      expect(() => register(key)).toThrow(UnsupportedAlgorithmError);
    });
  }
  for (const [name, input, key, format, accepted] of [
    ["standard default", standard, standardKey, undefined, true],
    ["legacy ML-DSA proven", standard, legacyKey, "open-passkey-mldsa65-v0", true],
    ["legacy ML-DSA unknown", standard, legacyKey, undefined, false],
    ["legacy ML-DSA wrong provenance", standard, legacyKey, "open-passkey-composite-v0", false],
    ["standard tagged legacy", standard, standardKey, "open-passkey-mldsa65-v0", false],
    ["standard unknown provenance", standard, standardKey, "unknown", false],
    ["composite proven", composite, decode(composite.storedPublicKeyCose), "open-passkey-composite-v0", true],
    ["composite unknown", composite, decode(composite.storedPublicKeyCose), undefined, false],
    ["composite wrong provenance", composite, decode(composite.storedPublicKeyCose), "open-passkey-mldsa65-v0", false],
  ] as const) {
    it(`gates authentication: ${name}`, () => {
      if (accepted) expect(assertion(input, key, format).signCount).toBe(1);
      else expect(() => assertion(input, key, format)).toThrow(UnsupportedAlgorithmError);
    });
  }
  it("preserves historical noncanonical standard authentication encodings", () => {
    expect(assertion(standard, reordered).signCount).toBe(1);
  });
});
