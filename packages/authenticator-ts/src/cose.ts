import * as cborg from "cborg";

const COSE_KTY = 1;
const COSE_ALG = 3;
const COSE_CRV = -1;
const COSE_X = -2;
const COSE_Y = -3;

const KTY_EC2 = 2;
const CRV_P256 = 1;

export const ALG_ES256 = -7;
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
