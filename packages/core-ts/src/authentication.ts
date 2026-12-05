import { createHash, createVerify, createPublicKey } from "node:crypto";
import { decode } from "cbor-x";
import { slh_dsa_sha2_128s } from "@noble/post-quantum/slh-dsa.js";
import { ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { base64urlDecode, sha256 } from "./util.js";
import { verifyClientData } from "./clientdata.js";
import { parseAuthenticatorData, verifyRPIdHash } from "./authdata.js";
import { SignatureInvalidError, SignCountRollbackError, UnsupportedAlgorithmError, UserPresenceRequiredError, UserVerificationRequiredError, InvalidBackupStateError } from "./errors.js";
import {
  validateCredentialPublicKey,
  COSE_ALG_EXPERIMENTAL_MLDSA87_ES384,
  COSE_ALG_ES256,
  COSE_ALG_ES384,
  COSE_ALG_RS256,
  COSE_ALG_EXPERIMENTAL_SLH_DSA_SHA2_128S,
  COSE_ALG_MLDSA65,
  COSE_ALG_MLDSA87,
  COSE_ALG_COMPOSITE_MLDSA65_ES256,
  COSE_KTY_COMPOSITE,
} from "./cose.js";
import type { AuthenticationInput, AuthenticationResult, LegacyCredentialFormat } from "./types.js";

function identifyCOSEAlgorithm(coseBytes: Uint8Array): number {
  const raw = decode(coseBytes) as Record<string, unknown>;
  return raw["3"] as number;
}

function verifyClassicalSignature(coseKeyBytes: Uint8Array, authDataRaw: Uint8Array, clientDataHash: Uint8Array, sigBytes: Uint8Array): void {
  const key = decode(coseKeyBytes) as Record<string, unknown>;
  const alg = key["3"];
  const rsa = alg === COSE_ALG_RS256;
  if (!rsa) validateDEREcdsaSignature(sigBytes, alg === COSE_ALG_ES384 ? 48 : 32);
  try {
    const publicKey = createPublicKey({ key: rsa
      ? { kty: "RSA", n: Buffer.from(key["-1"] as Uint8Array).toString("base64url"), e: Buffer.from(key["-2"] as Uint8Array).toString("base64url") }
      : { kty: "EC", crv: alg === COSE_ALG_ES384 ? "P-384" : "P-256", x: Buffer.from(key["-2"] as Uint8Array).toString("base64url"), y: Buffer.from(key["-3"] as Uint8Array).toString("base64url") }, format: "jwk" });
    if (rsa && sigBytes.length !== (key["-1"] as Uint8Array).length) throw new SignatureInvalidError();
    const verifier = createVerify(alg === COSE_ALG_ES384 ? "SHA384" : "SHA256");
    verifier.update(Buffer.concat([authDataRaw, clientDataHash]));
    if (!verifier.verify(publicKey, sigBytes)) throw new SignatureInvalidError();
  } catch { throw new SignatureInvalidError(); }
}

/** WebAuthn ECDSA signatures are minimally encoded positive DER integers. */
function validateDEREcdsaSignature(signature: Uint8Array, coordinateBytes: number): void {
  const invalid = () => { throw new SignatureInvalidError(); };
  if (signature.length < 8 || signature[0] !== 0x30 || signature[1] !== signature.length - 2 || signature[1] >= 0x80) invalid();
  let offset = 2;
  for (let i = 0; i < 2; i++) {
    if (signature[offset++] !== 2) invalid();
    const length = signature[offset++];
    if (!length || length > coordinateBytes + 1 || offset + length > signature.length) invalid();
    if ((signature[offset] & 0x80) || (length > 1 && signature[offset] === 0 && !(signature[offset + 1] & 0x80)) || (length === coordinateBytes + 1 && signature[offset] !== 0)) invalid();
    offset += length;
  }
  if (offset !== signature.length) invalid();
}

/** Verify an ES256 signature given raw uncompressed EC point bytes (65 bytes). */
function verifyES256SignatureRaw(
  ecPointBytes: Uint8Array,
  authDataRaw: Uint8Array,
  clientDataHash: Uint8Array,
  sigBytes: Uint8Array,
): void {
  // Wrap the raw uncompressed point in SubjectPublicKeyInfo DER for P-256
  const ecOid = Buffer.from([0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]);
  const p256Oid = Buffer.from([0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]);
  const algoSeq = Buffer.concat([
    Buffer.from([0x30, ecOid.length + p256Oid.length]),
    ecOid,
    p256Oid,
  ]);
  const bitString = Buffer.concat([
    Buffer.from([0x03, ecPointBytes.length + 1, 0x00]),
    ecPointBytes,
  ]);
  const spki = Buffer.concat([
    Buffer.from([0x30, algoSeq.length + bitString.length]),
    algoSeq,
    bitString,
  ]);

  const verifier = createVerify("SHA256");
  verifier.update(Buffer.concat([authDataRaw, clientDataHash]));
  const valid = verifier.verify(
    { key: Buffer.concat([Buffer.from("-----BEGIN PUBLIC KEY-----\n"), Buffer.from(spki.toString("base64").replace(/(.{64})/g, "$1\n")), Buffer.from("\n-----END PUBLIC KEY-----")]), format: "pem" },
    Buffer.from(sigBytes),
  );

  if (!valid) {
    throw new SignatureInvalidError();
  }
}

function verifyMLDSASignature(
  coseKeyBytes: Uint8Array,
  authDataRaw: Uint8Array,
  clientDataHash: Uint8Array,
  sigBytes: Uint8Array,
): void {
  const raw = decode(coseKeyBytes) as Record<string, unknown>;
  const pub = raw["-1"] as Uint8Array;


  const verifyData = new Uint8Array([...authDataRaw, ...clientDataHash]);
  const algorithm = raw["3"] === COSE_ALG_MLDSA87 ? ml_dsa87 : ml_dsa65;
  // Malformed signature lengths are authentication failures, not backend exceptions.
  let valid = false;
  try { valid = algorithm.verify(sigBytes, verifyData, pub); } catch { /* reject */ }

  if (!valid) {
    throw new SignatureInvalidError();
  }
}

// ML-DSA-65 public key size (FIPS 204).
const MLDSA_PUB_KEY_SIZE = 1952;
// Uncompressed EC P-256 point: 0x04 || x(32) || y(32).
const ECDSA_UNCOMPRESSED_SIZE = 65;

function verifyCompositeSignature(
  coseKeyBytes: Uint8Array,
  authDataRaw: Uint8Array,
  clientDataHash: Uint8Array,
  sigBytes: Uint8Array,
): void {
  // Decode the composite COSE key
  const raw = decode(coseKeyBytes) as Record<string, unknown>;
  const kty = raw["1"];
  const alg = raw["3"];
  const compositeKey = raw["-1"] as Uint8Array;

  if (kty !== COSE_KTY_COMPOSITE || alg !== COSE_ALG_COMPOSITE_MLDSA65_ES256) {
    throw new UnsupportedAlgorithmError();
  }

  const expectedKeyLen = MLDSA_PUB_KEY_SIZE + ECDSA_UNCOMPRESSED_SIZE;
  if (compositeKey.length !== expectedKeyLen) {
    throw new UnsupportedAlgorithmError(
      `composite public key wrong length: got ${compositeKey.length}, want ${expectedKeyLen}`,
    );
  }

  // Split composite key: ML-DSA-65 (1952 bytes) || ECDSA uncompressed point (65 bytes)
  const mldsaPubKey = compositeKey.slice(0, MLDSA_PUB_KEY_SIZE);
  const ecdsaPubPoint = compositeKey.slice(MLDSA_PUB_KEY_SIZE);

  // Split composite signature: 4-byte big-endian ML-DSA sig length || ML-DSA sig || ES256 DER sig
  if (sigBytes.length < 4) {
    throw new SignatureInvalidError();
  }

  const view = new DataView(sigBytes.buffer, sigBytes.byteOffset, sigBytes.byteLength);
  const mldsaSigLen = view.getUint32(0);

  if (sigBytes.length < 4 + mldsaSigLen) {
    throw new SignatureInvalidError();
  }

  const mldsaSig = sigBytes.slice(4, 4 + mldsaSigLen);
  const ecdsaSig = sigBytes.slice(4 + mldsaSigLen);

  // Both components verify over the same data: authData || SHA256(clientDataJSON)
  // ML-DSA-65: signs the message directly (no additional hashing)
  const verifyData = new Uint8Array([...authDataRaw, ...clientDataHash]);
  const mldsaValid = ml_dsa65.verify(mldsaSig, verifyData, mldsaPubKey);
  if (!mldsaValid) {
    throw new SignatureInvalidError();
  }

  // ES256: verify using the raw EC point extracted from the composite key
  verifyES256SignatureRaw(ecdsaPubPoint, authDataRaw, clientDataHash, ecdsaSig);
}

export function verifyAuthentication(
  input: AuthenticationInput,
): AuthenticationResult {
  const clientDataJSONRaw = verifyClientData(
    input.clientDataJSON,
    "webauthn.get",
    input.expectedChallenge,
    input.expectedOrigin,
    input.additionalOrigins,
  );

  const authDataRaw = base64urlDecode(input.authenticatorData);
  const parsed = parseAuthenticatorData(authDataRaw, false);

  verifyRPIdHash(parsed.rpIdHash, input.rpId);

  if ((parsed.flags & 0x01) === 0) {
    throw new UserPresenceRequiredError();
  }
  if (input.requireUserVerification && (parsed.flags & 0x04) === 0) {
    throw new UserVerificationRequiredError();
  }

  // BS must be 0 if BE is 0 (§6.3.3)
  if ((parsed.flags & 0x08) === 0 && (parsed.flags & 0x10) !== 0) {
    throw new InvalidBackupStateError();
  }

  const clientDataHash = sha256(clientDataJSONRaw);
  const sigBytes = base64urlDecode(input.signature);
  verifyCredentialSignature(input.storedPublicKeyCose, authDataRaw, clientDataHash, sigBytes,
    input.legacyCredentialFormat, input.experimentalSlhDsa);

  // Sign count rollback detection per WebAuthn spec §7.2 step 21.
  // If both stored and reported counts are non-zero, the new count must be greater.
  if (input.storedSignCount > 0 && parsed.signCount <= input.storedSignCount) {
    throw new SignCountRollbackError();
  }

  return {
    signCount: parsed.signCount,
    flags: parsed.flags,
    backupEligible: (parsed.flags & 0x08) !== 0,
    backupState: (parsed.flags & 0x10) !== 0,
  };
}

/** Shared credential signature path for assertions and packed self-attestation. */
export function verifyCredentialSignature(coseKeyBytes: Uint8Array, authDataRaw: Uint8Array, clientDataHash: Uint8Array,
  signature: Uint8Array, legacyCredentialFormat?: LegacyCredentialFormat, experimentalSlhDsa = false): void {
  validateCredentialPublicKey(coseKeyBytes, legacyCredentialFormat, experimentalSlhDsa);
  switch (identifyCOSEAlgorithm(coseKeyBytes)) {
    case COSE_ALG_EXPERIMENTAL_MLDSA87_ES384: {
      const key = decode(coseKeyBytes) as Record<string, unknown>;
      const pub = key["-1"] as Uint8Array;
      const label = Buffer.from("COMPSIG-MLDSA87-ECDSA-P384-SHA512", "ascii");
      const representative = Buffer.concat([Buffer.from("CompositeAlgorithmSignatures2025", "ascii"), label, Buffer.from([0]), createHash("sha512").update(Buffer.concat([authDataRaw, clientDataHash])).digest()]);
      if (signature.length < 4635 || signature.length > 4731) throw new SignatureInvalidError();
      const tradSignature = signature.slice(4627);
      validateDEREcdsaSignature(tradSignature, 48);
      let valid = false;
      try {
        valid = ml_dsa87.verify(signature.slice(0, 4627), representative, pub.slice(0, 2592), { context: label });
        const tradKey = createPublicKey({ key: { kty: "EC", crv: "P-384", x: Buffer.from(pub.slice(2593, 2641)).toString("base64url"), y: Buffer.from(pub.slice(2641)).toString("base64url") }, format: "jwk" });
        const verifier = createVerify("SHA384"); verifier.update(representative);
        valid = valid && verifier.verify(tradKey, tradSignature);
      } catch { valid = false; }
      if (!valid) throw new SignatureInvalidError();
      return;
    }
    case COSE_ALG_ES256:
    case COSE_ALG_ES384:
    case COSE_ALG_RS256:
      verifyClassicalSignature(coseKeyBytes, authDataRaw, clientDataHash, signature);
      return;
    case COSE_ALG_MLDSA65:
    case COSE_ALG_MLDSA87:
      verifyMLDSASignature(coseKeyBytes, authDataRaw, clientDataHash, signature);
      return;
    case COSE_ALG_EXPERIMENTAL_SLH_DSA_SHA2_128S: {
      const key = decode(coseKeyBytes) as Record<string, unknown>;
      let valid = false;
      try { valid = slh_dsa_sha2_128s.verify(signature, Buffer.concat([authDataRaw, clientDataHash]), key["-1"] as Uint8Array); } catch { /* reject malformed backend input */ }
      if (!valid) throw new SignatureInvalidError();
      return;
    }
    case COSE_ALG_COMPOSITE_MLDSA65_ES256:
      verifyCompositeSignature(coseKeyBytes, authDataRaw, clientDataHash, signature);
      return;
    default: throw new UnsupportedAlgorithmError();
  }
}
