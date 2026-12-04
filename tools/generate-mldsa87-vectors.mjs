// Generate independent WebAuthn ML-DSA-87 fixtures using Noble, not Go/CIRCL.
// Run after installing packages/core-ts dependencies:
//   node tools/generate-mldsa87-vectors.mjs
// The fixed seed is public test material and MUST NOT be used in production.
import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";
import { ml_dsa87 } from "../packages/core-ts/node_modules/@noble/post-quantum/ml-dsa.js";

const seed = Uint8Array.from({ length: 32 }, (_, i) => i);
const { publicKey, secretKey } = ml_dsa87.keygen(seed);
const b64 = (data) => Buffer.from(data).toString("base64url");
const sha256 = (data) => createHash("sha256").update(data).digest();
const rpId = "example.com";
const challenge = b64(Buffer.from("standard-mldsa87-independent-vector"));
const clientDataJSON = Buffer.from(JSON.stringify({
  type: "webauthn.get", challenge, origin: "https://example.com",
}));
const authData = Buffer.concat([sha256(rpId), Buffer.from([0x05, 0, 0, 0, 1])]);
const message = Buffer.concat([authData, sha256(clientDataJSON)]);
const signature = ml_dsa87.sign(message, secretKey, { extraEntropy: false });
if (publicKey.length !== 2592 || signature.length !== 4627 ||
    !ml_dsa87.verify(signature, message, publicKey)) {
  throw new Error("Noble ML-DSA-87 self-check failed");
}

// Exact CTAP2 canonical CBOR for {1:7, 3:-50, -1:h'...'} (RFC 9964).
// Deliberately independent of the project's COSE encoder/constants.
const cose = (kty = 7, privateParameter = false) => Buffer.concat([
  Buffer.from([privateParameter ? 0xa4 : 0xa3, 0x01, kty, 0x03, 0x38, 0x31, 0x20, 0x59, 0x0a, 0x20]),
  publicKey,
  ...(privateParameter ? [Buffer.from([0x21, 0x58, 0x20]), seed] : []),
]);
const input = (key = cose(), sig = signature) => ({
  credential: {
    id: b64(Buffer.from("mldsa87-independent-credential")),
    rawId: b64(Buffer.from("mldsa87-independent-credential")),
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
const contextSignature = ml_dsa87.sign(message, secretKey, {
  extraEntropy: false, context: new TextEncoder().encode("nonempty"),
});
const vectors = [
  {
    name: "valid_standard_mldsa87_authentication",
    description: "Noble pure ML-DSA-87 with empty context, AKP kty 7, alg -50 and raw 4627-byte signature.",
    input: input(), expected: { success: true, signCount: 1 },
  },
  failure("invalid_standard_mldsa87_signature", "Signature bit flip must fail.", cose(), tampered, "signature_invalid"),
  failure("invalid_legacy_mldsa87_key_type", "Unproven legacy kty 8 must not be interpreted as standard AKP.", cose(8), signature, "unsupported_cose_algorithm"),
  failure("invalid_mldsa87_public_key_with_private_parameter", "An AKP public credential must not contain private parameter -2.", cose(7, true), signature, "unsupported_cose_algorithm"),
  failure("invalid_mldsa87_truncated_signature", "Truncated signature must fail.", cose(), signature.slice(0, -1), "signature_invalid"),
  failure("invalid_mldsa87_oversized_signature", "Extra signature bytes must fail.", cose(), Buffer.concat([signature, Buffer.from([0])]), "signature_invalid"),
  failure("invalid_mldsa87_wrong_parameter_key", "ML-DSA-65-sized key is invalid for alg -50.", Buffer.concat([Buffer.from([0xa3, 1, 7, 3, 0x38, 0x31, 0x20, 0x59, 7, 0xa0]), publicKey.slice(0, 1952)]), signature, "unsupported_cose_algorithm"),
  failure("invalid_mldsa87_nonempty_context", "RFC 9964 requires empty ML-DSA context.", cose(), contextSignature, "signature_invalid"),
];
const result = {
  description: "RFC 9964 ML-DSA-87 WebAuthn assertions generated independently with @noble/post-quantum 0.5.4; regenerate with node tools/generate-mldsa87-vectors.mjs.",
  provenance: {
    implementation: "@noble/post-quantum 0.5.4",
    standard: "https://www.rfc-editor.org/rfc/rfc9964.html",
    publicSeedBase64url: b64(seed),
    seedHex: Buffer.from(seed).toString("hex"),
    warning: "Public deterministic test seed; never use in production.",
  },
  vectors,
};
writeFileSync(new URL("../spec/vectors/mldsa87_authentication.json", import.meta.url), JSON.stringify(result, null, 2) + "\n");
console.log(`Generated ${vectors.length} independent ML-DSA-87 vectors`);
