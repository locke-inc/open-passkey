// Generate independent WebAuthn ML-DSA-65 fixtures using Noble, not Go/CIRCL.
// Run after installing packages/core-ts dependencies:
//   node tools/generate-mldsa65-vectors.mjs
// The fixed seed is public test material and MUST NOT be used in production.
import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";
import { ml_dsa65 } from "../packages/core-ts/node_modules/@noble/post-quantum/ml-dsa.js";

const seed = Uint8Array.from({ length: 32 }, (_, i) => i);
const { publicKey, secretKey } = ml_dsa65.keygen(seed);
const b64 = (data) => Buffer.from(data).toString("base64url");
const sha256 = (data) => createHash("sha256").update(data).digest();
const rpId = "example.com";
const challenge = b64(Buffer.from("standard-mldsa65-independent-vector"));
const clientDataJSON = Buffer.from(JSON.stringify({
  type: "webauthn.get", challenge, origin: "https://example.com",
}));
const authData = Buffer.concat([sha256(rpId), Buffer.from([0x05, 0, 0, 0, 1])]);
const message = Buffer.concat([authData, sha256(clientDataJSON)]);
const signature = ml_dsa65.sign(message, secretKey, { extraEntropy: false });
if (publicKey.length !== 1952 || signature.length !== 3309 ||
    !ml_dsa65.verify(signature, message, publicKey)) {
  throw new Error("Noble ML-DSA-65 self-check failed");
}

// Exact CTAP2 canonical CBOR for {1:7, 3:-49, -1:h'...'} (RFC 9964).
// Deliberately independent of the project's COSE encoder/constants.
const cose = (kty = 7, privateParameter = false) => Buffer.concat([
  Buffer.from([privateParameter ? 0xa4 : 0xa3, 0x01, kty, 0x03, 0x38, 0x30, 0x20, 0x59, 0x07, 0xa0]),
  publicKey,
  ...(privateParameter ? [Buffer.from([0x21, 0x58, 0x20]), seed] : []),
]);
const input = (key = cose(), sig = signature) => ({
  credential: {
    id: b64(Buffer.from("mldsa65-independent-credential")),
    rawId: b64(Buffer.from("mldsa65-independent-credential")),
    response: {
      authenticatorData: b64(authData),
      clientDataJSON: b64(clientDataJSON),
      signature: b64(sig),
    },
    type: "public-key",
  },
  expectedChallenge: challenge,
  expectedOrigin: "https://example.com",
  rpId,
  storedPublicKeyCose: b64(key),
  storedSignCount: 0,
});
const failure = (name, description, key, sig, error) => ({
  name, description, input: input(key, sig), expected: { success: false, error },
});
const tampered = signature.slice();
tampered[0] ^= 1;
const contextSignature = ml_dsa65.sign(message, secretKey, {
  extraEntropy: false, context: new TextEncoder().encode("nonempty"),
});
const vectors = [
  {
    name: "valid_standard_mldsa65_authentication",
    description: "Noble pure ML-DSA-65 with empty context, AKP kty 7, alg -49 and raw 3309-byte signature.",
    input: input(), expected: { success: true, signCount: 1 },
  },
  failure("invalid_standard_mldsa65_signature", "Signature bit flip must fail.", cose(), tampered, "signature_invalid"),
  failure("invalid_legacy_mldsa65_key_type", "Unproven legacy kty 8 must not be interpreted as standard AKP.", cose(8), signature, "unsupported_cose_algorithm"),
  failure("invalid_mldsa65_public_key_with_private_parameter", "An AKP public credential must not contain private parameter -2.", cose(7, true), signature, "unsupported_cose_algorithm"),
  failure("invalid_mldsa65_nonempty_context", "RFC 9964 requires empty ML-DSA context.", cose(), contextSignature, "signature_invalid"),
];
const result = {
  description: "RFC 9964 ML-DSA-65 WebAuthn assertions generated independently with @noble/post-quantum 0.5.4; regenerate with node tools/generate-mldsa65-vectors.mjs.",
  provenance: {
    implementation: "@noble/post-quantum 0.5.4",
    standard: "https://www.rfc-editor.org/rfc/rfc9964.html",
    seedHex: Buffer.from(seed).toString("hex"),
    warning: "Public deterministic test seed; never use in production.",
  },
  vectors,
};
writeFileSync(new URL("../spec/vectors/mldsa65_authentication.json", import.meta.url), JSON.stringify(result, null, 2) + "\n");
console.log(`Generated ${vectors.length} independent ML-DSA-65 vectors`);
