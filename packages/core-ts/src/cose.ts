import { decode } from "cbor-x";
import { createPublicKey } from "node:crypto";
import { UnsupportedAlgorithmError } from "./errors.js";
import type { LegacyCredentialFormat } from "./types.js";

/** Private-use COSE identifier for the experimental ML-DSA-87-ES384 profile. */
export const COSE_ALG_EXPERIMENTAL_MLDSA87_ES384 = -65538;

/** IANA COSE algorithms. ES384 is specialized to P-384 by WebAuthn. */
export const COSE_ALG_ES256 = -7;
export const COSE_ALG_ES384 = -35;
/** RSASSA-PKCS1-v1_5 / SHA-256; this library requires 2048–8192-bit RSA keys. */
export const COSE_ALG_RS256 = -257;
export const COSE_ALG_MLDSA65 = -49;
export const COSE_ALG_MLDSA87 = -50;
/** Private-use experimental profile; NOT an IANA assignment or interoperable standard. */
export const COSE_ALG_EXPERIMENTAL_SLH_DSA_SHA2_128S = -65537;
/** @deprecated Legacy Open Passkey composite only. IANA -52 is ESP512. */
export const COSE_ALG_COMPOSITE_MLDSA65_ES256 = -52;
export const COSE_KTY_EC2 = 2;
export const COSE_KTY_RSA = 3;
/** AKP, RFC 9964. */
export const COSE_KTY_MLDSA = 7;
/** @deprecated Unregistered legacy Open Passkey key type. */
export const COSE_KTY_COMPOSITE = 9;

/** Validate the complete public key, using only trusted stored provenance and verifier configuration. */
export function validateCredentialPublicKey(bytes: Uint8Array, format?: LegacyCredentialFormat, experimentalSlhDsa = false): void {
  const key = decode(bytes) as Record<string, unknown>;
  const kty = key["1"], alg = key["3"], pub = key["-1"];
  if (format === "open-passkey-composite-v0") {
    if (kty !== 9 || alg !== -52 || !(pub instanceof Uint8Array) || pub.length !== 2017 || pub[1952] !== 4 || Object.hasOwn(key, "-2")) throw new UnsupportedAlgorithmError();
    validateECPoint(pub.slice(1953, 1985), pub.slice(1985), false);
    return;
  }
  if (format !== undefined && format !== "open-passkey-mldsa65-v0") throw new UnsupportedAlgorithmError();
  if (alg === COSE_ALG_EXPERIMENTAL_MLDSA87_ES384) {
    if (format !== undefined || kty !== 7 || !(pub instanceof Uint8Array) || pub.length !== 2689 || pub[2592] !== 4 || Object.hasOwn(key, "-2")) throw new UnsupportedAlgorithmError();
    validateECPoint(pub.slice(2593, 2641), pub.slice(2641), true);
    return;
  }
  if (alg === COSE_ALG_EXPERIMENTAL_SLH_DSA_SHA2_128S) {
    if (experimentalSlhDsa !== true || format !== undefined || kty !== 7 || !(pub instanceof Uint8Array) || pub.length !== 32 || Object.hasOwn(key, "-2")) throw new UnsupportedAlgorithmError();
    return;
  }
  if (alg === COSE_ALG_MLDSA87 || alg === COSE_ALG_MLDSA65) {
    const expectedKty = alg === COSE_ALG_MLDSA65 && format === "open-passkey-mldsa65-v0" ? 8 : 7;
    if ((alg === COSE_ALG_MLDSA87 && format !== undefined) || kty !== expectedKty || !(pub instanceof Uint8Array) || pub.length !== (alg === COSE_ALG_MLDSA87 ? 2592 : 1952) || Object.hasOwn(key, "-2")) throw new UnsupportedAlgorithmError();
    return;
  }
  if (format === undefined && (alg === COSE_ALG_ES256 || alg === COSE_ALG_ES384) && kty === 2 && pub === (alg === COSE_ALG_ES384 ? 2 : 1)) {
    if (Object.hasOwn(key, "-4")) throw new UnsupportedAlgorithmError();
    validateECPoint(key["-2"], key["-3"], alg === COSE_ALG_ES384);
    return;
  }
  if (format === undefined && alg === COSE_ALG_RS256 && kty === 3) {
    // All negative RSA labels after n/e describe private key material.
    if (Object.keys(key).some((label) => Number(label) <= -3)) throw new UnsupportedAlgorithmError();
    validateRSAParameters(pub, key["-2"]);
    return;
  }
  throw new UnsupportedAlgorithmError();
}

/** New public keys contain required fields only in CTAP2 canonical CBOR. */
export function validateRegistrationPublicKey(bytes: Uint8Array, experimentalSlhDsa = false): void {
  validateCredentialPublicKey(bytes, undefined, experimentalSlhDsa);
  const key = decode(bytes) as Record<string, unknown>;
  const alg = key["3"];
  const akp = alg === COSE_ALG_EXPERIMENTAL_MLDSA87_ES384 || alg === COSE_ALG_MLDSA65 || alg === COSE_ALG_MLDSA87 || alg === COSE_ALG_EXPERIMENTAL_SLH_DSA_SHA2_128S;
  const rsa = alg === COSE_ALG_RS256;
  const required = akp ? ["1", "3", "-1"] : rsa ? ["1", "3", "-1", "-2"] : ["1", "3", "-1", "-2", "-3"];
  if (Object.keys(key).length !== required.length || required.some((field) => !Object.hasOwn(key, field))) throw new UnsupportedAlgorithmError();
  const parts: Uint8Array[] = [Buffer.from([0xa0 + required.length])];
  for (const field of required) {
    parts.push(canonicalInteger(Number(field)));
    const value = key[field];
    parts.push(value instanceof Uint8Array ? Buffer.concat([canonicalByteStringLength(value.length), value]) : canonicalInteger(value as number));
  }
  if (!Buffer.concat(parts).equals(Buffer.from(bytes))) throw new UnsupportedAlgorithmError();
}

function canonicalInteger(value: number): Uint8Array {
  const major = value < 0 ? 0x20 : 0;
  const n = value < 0 ? -1 - value : value;
  if (n < 24) return Buffer.from([major + n]);
  if (n < 256) return Buffer.from([major + 24, n]);
  if (n < 65536) return Buffer.from([major + 25, n >>> 8, n & 255]);
  return Buffer.from([major + 26, n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
}
function canonicalByteStringLength(length: number): Uint8Array {
  const encoded = canonicalInteger(length);
  encoded[0] += 0x40;
  return encoded;
}
function validateECPoint(x: unknown, y: unknown, p384: boolean): void {
  const length = p384 ? 48 : 32;
  if (!(x instanceof Uint8Array) || !(y instanceof Uint8Array) || x.length !== length || y.length !== length) throw new UnsupportedAlgorithmError();
  try { createPublicKey({ key: { kty: "EC", crv: p384 ? "P-384" : "P-256", x: Buffer.from(x).toString("base64url"), y: Buffer.from(y).toString("base64url") }, format: "jwk" }); }
  catch { throw new UnsupportedAlgorithmError(); }
}
function validateRSAParameters(n: unknown, e: unknown): void {
  if (!(n instanceof Uint8Array) || !(e instanceof Uint8Array) || n.length < 256 || n.length > 1024 || !n[0] || !e.length || e.length > 4 || !e[0]) throw new UnsupportedAlgorithmError();
  const bits = (n.length - 1) * 8 + 32 - Math.clz32(n[0]);
  let exponent = 0;
  for (const value of e) exponent = exponent * 256 + value;
  if (bits < 2048 || bits > 8192 || !(n[n.length - 1] & 1) || exponent < 3 || exponent > 0x7fffffff || !(exponent & 1)) throw new UnsupportedAlgorithmError();
  try { createPublicKey({ key: { kty: "RSA", n: Buffer.from(n).toString("base64url"), e: Buffer.from(e).toString("base64url") }, format: "jwk" }); }
  catch { throw new UnsupportedAlgorithmError(); }
}
