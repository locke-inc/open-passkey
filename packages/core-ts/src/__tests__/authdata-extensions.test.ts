import { readFileSync } from "node:fs";
import { decode } from "cbor-x";
import { describe, it, expect } from "vitest";
import { parseAuthenticatorData } from "../authdata.js";

const fixture = JSON.parse(readFileSync(new URL("../../../../spec/vectors/mldsa65_registration.json", import.meta.url), "utf8"));
const credential = fixture.vectors[0].input.credential;
const authData = decode(Buffer.from(credential.response.attestationObject, "base64url")).authData as Uint8Array;

describe("credential public key and authenticator extension boundaries", () => {
  it("preserves the exact COSE key while excluding a signed PRF extension map", () => {
    const withExtension = Buffer.concat([authData, Buffer.from([0xa1, 0x63, 0x70, 0x72, 0x66, 0xf5])]);
    withExtension[32] |= 0x80;
    const parsed = parseAuthenticatorData(withExtension, true);
    expect(Buffer.from(parsed.credentialKey!).toString("base64url")).toBe(fixture.vectors[0].expected.publicKeyCose);
  });

  it.each([
    ["missing", []],
    ["array", [0x80]],
    ["truncated map", [0xa1, 0x61, 0x78]],
    ["extra item", [0xa0, 0xa0]],
    ["oversized container", [0xba, 0xff, 0xff, 0xff, 0xff]],
  ])("rejects %s extension data", (_name, suffix) => {
    const malformed = Buffer.concat([authData, Buffer.from(suffix as number[])]);
    malformed[32] |= 0x80;
    expect(() => parseAuthenticatorData(malformed, true)).toThrow();
  });

  it("rejects unflagged bytes rather than attaching them to the public key", () => {
    expect(() => parseAuthenticatorData(Buffer.concat([authData, Buffer.from([0xa0])]), true)).toThrow("authenticator_data_trailing_bytes");
  });
});
