import * as cborg from "cborg";

const COSE_KTY = 1;
const COSE_ALG = 3;
const COSE_CRV = -1;
const COSE_X = -2;
const COSE_Y = -3;

const KTY_EC2 = 2;
const CRV_P256 = 1;

export const ALG_EXPERIMENTAL_MLDSA87_ES384 = -65538;
export const ALG_ES256 = -7;
export const ALG_ES384 = -35;
export const ALG_RS256 = -257;
/** Private-use experimental profile, not an assigned COSE algorithm. */
export const ALG_EXPERIMENTAL_SLH_DSA_SHA2_128S = -65537;
export const ALG_MLDSA65 = -49;
export const ALG_MLDSA87 = -50;

/** RFC 9964 AKP public credential; pure ML-DSA with empty context. */
export function encodeMLDSAPublicKey(algorithm: -49 | -50, publicKey: Uint8Array): Uint8Array {
  if (algorithm !== ALG_MLDSA65 && algorithm !== ALG_MLDSA87) throw new Error("Unsupported ML-DSA algorithm");
  const length = algorithm === ALG_MLDSA87 ? 2592 : 1952;
  if (publicKey.length !== length) throw new Error("Invalid ML-DSA public key length");
  return cborg.encode(new Map<number, number | Uint8Array>([[1, 7], [3, algorithm], [-1, publicKey]]));
}


export function encodeES256PublicKey(x: Uint8Array, y: Uint8Array): Uint8Array {
  // COSE_Key for EC2 P-256: {1:2, 3:-7, -1:1, -2:x, -3:y}
  // cborg encodes Map objects with proper integer keys
  const map = new Map<number, number | Uint8Array>();
  map.set(COSE_KTY, KTY_EC2);
  map.set(COSE_ALG, ALG_ES256);
  map.set(COSE_CRV, CRV_P256);
  map.set(COSE_X, x);
  map.set(COSE_Y, y);
  return cborg.encode(map);
}

export function encodeES384PublicKey(x: Uint8Array, y: Uint8Array): Uint8Array {
  if (x.length !== 48 || y.length !== 48) throw new Error("Invalid P-384 coordinate length");
  return cborg.encode(new Map<number, number | Uint8Array>([[1, 2], [3, ALG_ES384], [-1, 2], [-2, x], [-3, y]]));
}

export function encodeRSAPublicKey(n: Uint8Array, e: Uint8Array): Uint8Array {
  if (!n.length || n[0] === 0 || !e.length || e[0] === 0) throw new Error("Invalid RSA public parameters");
  return cborg.encode(new Map<number, number | Uint8Array>([[1, 3], [3, ALG_RS256], [-1, n], [-2, e]]));
}

/** AKP representation for the private experimental SHA2-128s profile only. */
export function encodeSLHDSAPublicKey(publicKey: Uint8Array): Uint8Array {
  if (publicKey.length !== 32) throw new Error("Invalid SLH-DSA-SHA2-128s public key length");
  return cborg.encode(new Map<number, number | Uint8Array>([[1, 7], [3, ALG_EXPERIMENTAL_SLH_DSA_SHA2_128S], [-1, publicKey]]));
}

/** Experimental RFC 10073/draft-07 composite carried in an RFC 9964 AKP. */
export function encodeCompositePublicKey(mldsa: Uint8Array, point: Uint8Array): Uint8Array {
  if (mldsa.length !== 2592 || point.length !== 97 || point[0] !== 4) throw new Error("Invalid composite public key");
  const pub = new Uint8Array(2689); pub.set(mldsa); pub.set(point, 2592);
  return cborg.encode(new Map<number, number | Uint8Array>([[1, 7], [3, ALG_EXPERIMENTAL_MLDSA87_ES384], [-1, pub]]));
}
