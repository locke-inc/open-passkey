import { decode } from "cbor-x";
import { createPublicKey } from "node:crypto";
import { UnsupportedAlgorithmError } from "./errors.js";
import type { LegacyCredentialFormat } from "./types.js";

// COSE algorithm identifiers (IANA registry).
// https://www.iana.org/assignments/cose/cose.xhtml

/** ECDSA w/ SHA-256 on P-256 (classical) */
export const COSE_ALG_ES256 = -7;

/** ML-DSA-65 / Dilithium3 (post-quantum, FIPS 204) */
export const COSE_ALG_MLDSA65 = -49;

/** ML-DSA-87 (post-quantum, FIPS 204) */
export const COSE_ALG_MLDSA87 = -50;

/** @deprecated Legacy Open Passkey composite only. IANA -52 is ESP512. */
export const COSE_ALG_COMPOSITE_MLDSA65_ES256 = -52;

// COSE key type identifiers.

/** Elliptic Curve (two coordinates) */
export const COSE_KTY_EC2 = 2;

/** AKP (RFC 9964). */
export const COSE_KTY_MLDSA = 7;

/** @deprecated Unregistered legacy Open Passkey key type. */
export const COSE_KTY_COMPOSITE = 9;

/** Validate a public credential's complete key shape. Legacy policy is trusted stored provenance. */
export function validateCredentialPublicKey(bytes: Uint8Array, format?: LegacyCredentialFormat): void {
  const key = decode(bytes) as Record<string, unknown>;
  const kty = key["1"], alg = key["3"], pub = key["-1"];
  if (format === "open-passkey-composite-v0") {
    if (kty !== 9 || alg !== -52 || !(pub instanceof Uint8Array) || pub.length !== 2017 || pub[1952] !== 4 || Object.hasOwn(key, "-2")) throw new UnsupportedAlgorithmError();
    validateECPoint(pub.slice(1953, 1985), pub.slice(1985));
    return;
  }
  if (format !== undefined && format !== "open-passkey-mldsa65-v0") throw new UnsupportedAlgorithmError();
  if (alg === COSE_ALG_MLDSA87) {
    if (format !== undefined || kty !== COSE_KTY_MLDSA || !(pub instanceof Uint8Array) || pub.length !== 2592 || Object.hasOwn(key, "-2")) throw new UnsupportedAlgorithmError();
    return;
  }
  if (alg === COSE_ALG_MLDSA65) {
    if (kty !== (format === "open-passkey-mldsa65-v0" ? 8 : COSE_KTY_MLDSA) || !(pub instanceof Uint8Array) || pub.length !== 1952 || Object.hasOwn(key, "-2")) throw new UnsupportedAlgorithmError();
    return;
  }
  if (format === undefined && alg === COSE_ALG_ES256 && kty === 2 && pub === 1) {
    if (Object.hasOwn(key, "-4")) throw new UnsupportedAlgorithmError();
    validateECPoint(key["-2"], key["-3"]);
    return;
  }
  throw new UnsupportedAlgorithmError();
}

/** WebAuthn §6.5.1: new public keys contain only required fields in CTAP2 canonical CBOR. */
export function validateRegistrationPublicKey(bytes: Uint8Array): void {
  validateCredentialPublicKey(bytes);
  const key = decode(bytes) as Record<string, unknown>;
  const mldsa87 = key["3"] === COSE_ALG_MLDSA87;
  const mldsa = mldsa87 || key["3"] === COSE_ALG_MLDSA65;
  const required = mldsa ? ["1", "3", "-1"] : ["1", "3", "-1", "-2", "-3"];
  if (Object.keys(key).length !== required.length || required.some((field) => !Object.hasOwn(key, field))) {
    throw new UnsupportedAlgorithmError();
  }
  // Fixed required-field shapes keep this comparison independent of permissive
  // CBOR decoding (duplicate keys, tags, indefinite lengths, overlong integers).
  const canonical = mldsa
    ? Buffer.concat([Buffer.from([0xa3, 0x01, 0x07, 0x03, 0x38, mldsa87 ? 0x31 : 0x30, 0x20, 0x59, mldsa87 ? 0x0a : 0x07, mldsa87 ? 0x20 : 0xa0]), key["-1"] as Uint8Array])
    : Buffer.concat([
      Buffer.from([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]),
      key["-2"] as Uint8Array, Buffer.from([0x22, 0x58, 0x20]), key["-3"] as Uint8Array,
    ]);
  if (!canonical.equals(Buffer.from(bytes))) throw new UnsupportedAlgorithmError();
}

function validateECPoint(x: unknown, y: unknown): void {
  if (!(x instanceof Uint8Array) || !(y instanceof Uint8Array) || x.length !== 32 || y.length !== 32) throw new UnsupportedAlgorithmError();
  try {
    createPublicKey({ key: { kty: "EC", crv: "P-256", x: Buffer.from(x).toString("base64url"), y: Buffer.from(y).toString("base64url") }, format: "jwk" });
  } catch { throw new UnsupportedAlgorithmError(); }
}
