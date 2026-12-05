import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { ALG_EXPERIMENTAL_MLDSA87_ES384, encodeCompositePublicKey } from "./cose.js";
import type { StoredCredential } from "./types.js";
import { concatBytes, toArrayBuffer } from "./util.js";

const sec1Header = Uint8Array.of(0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30);
const sec1Curve = Uint8Array.of(0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22);
// Minimal SEC1 key inside PKCS8. The named curve is in AlgorithmIdentifier.
const pkcs8Header = Uint8Array.of(
  0x30, 0x4e, 0x02, 0x01, 0x00, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48,
  0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, 0x04,
  0x37, 0x30, 0x35, 0x02, 0x01, 0x01, 0x04, 0x30,
);
const p384 = { name: "ECDSA", namedCurve: "P-384" };

/** Private wire v1: fresh ML-DSA seed32 || canonical RFC5915 P-384 SEC1 DER64. */
export async function exportCompositePrivateKey(credential: StoredCredential): Promise<Uint8Array> {
  const seed = credential.privateKeySeed;
  if (credential.algorithm !== ALG_EXPERIMENTAL_MLDSA87_ES384 || credential.compositeKeyVersion !== 1 || seed?.length !== 32) {
    throw new Error("Invalid composite credential version or seed");
  }

  const key = await crypto.subtle.importKey("pkcs8", toArrayBuffer(credential.privateKeyPkcs8), p384, true, ["sign"]);
  const jwk = await crypto.subtle.exportKey("jwk", key);
  const scalar = decodeJwk(jwk.d!);
  if (scalar.length !== 48) throw new Error("Invalid composite private key encoding");
  return concatBytes(seed, sec1Header, scalar, sec1Curve);
}

/** The caller stores the format and version alongside the encrypted bytes. */
export async function importCompositePrivateKey(bytes: Uint8Array, publicKeyCose: Uint8Array): Promise<{
  privateKeySeed: Uint8Array;
  privateKeyPkcs8: Uint8Array;
  publicKeySpki: Uint8Array;
  publicKeyCose: Uint8Array;
  compositeKeyVersion: 1;
}> {
  if (bytes.length !== 96 ||
      sec1Header.some((value, i) => bytes[32 + i] !== value) ||
      sec1Curve.some((value, i) => bytes[87 + i] !== value)) {
    throw new Error("Invalid composite private key encoding");
  }

  const seed = bytes.slice(0, 32);
  const pkcs8 = concatBytes(pkcs8Header, bytes.slice(39, 87));
  const key = await crypto.subtle.importKey("pkcs8", toArrayBuffer(pkcs8), p384, true, ["sign"]);
  const { x, y } = await crypto.subtle.exportKey("jwk", key);
  const ecPublicKey = await crypto.subtle.importKey("jwk", { kty: "EC", crv: "P-384", x, y }, p384, true, ["verify"]);
  const { publicKey: pqPublicKey, secretKey } = ml_dsa87.keygen(seed);
  secretKey.fill(0);

  const point = concatBytes(Uint8Array.of(4), decodeJwk(x!), decodeJwk(y!));
  const derivedCose = encodeCompositePublicKey(pqPublicKey, point);
  if (derivedCose.length !== publicKeyCose.length || derivedCose.some((value, i) => value !== publicKeyCose[i])) {
    throw new Error("Composite private key does not match public credential");
  }
  return {
    privateKeySeed: seed,
    privateKeyPkcs8: pkcs8,
    publicKeySpki: new Uint8Array(await crypto.subtle.exportKey("spki", ecPublicKey)),
    publicKeyCose: derivedCose,
    compositeKeyVersion: 1,
  };
}

function decodeJwk(value: string): Uint8Array {
  return Uint8Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/")), char => char.charCodeAt(0));
}
