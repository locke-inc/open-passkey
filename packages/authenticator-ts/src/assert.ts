import * as cborg from "cborg";
import { slh_dsa_sha2_128s } from "@noble/post-quantum/slh-dsa.js";
import { ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { ALG_EXPERIMENTAL_MLDSA87_ES384, encodeCompositePublicKey, ALG_ES256, ALG_ES384, ALG_RS256, ALG_MLDSA65, ALG_MLDSA87, ALG_EXPERIMENTAL_SLH_DSA_SHA2_128S, encodeMLDSAPublicKey, encodeSLHDSAPublicKey } from "./cose.js";
import { p1363ToDer } from "./der.js";
import { sha256, base64urlEncode, concatBytes, uint32BE, toArrayBuffer } from "./util.js";
import type { GetAssertionInput, GetAssertionResult, StoredCredential } from "./types.js";
import {
  authenticatorFlags,
  requireCeremonyFacts,
  requireRequestedUserVerification,
} from "./ceremony.js";
import { encodeCollectedClientData, validateCeremonyContext } from "./origin.js";

export async function getAssertion(input: GetAssertionInput): Promise<GetAssertionResult> {
  validateCeremonyContext(input.rpId, input.origin, input.topOrigin, input.crossOrigin);
  const credential = input.credential;
  if (credential.rpId !== input.rpId) {
    throw new Error("Credential RP ID mismatch: credential does not match request");
  }
  const ceremony = requireCeremonyFacts(input.ceremony);
  requireRequestedUserVerification(input.userVerification, ceremony);
  if (credential.backupEligible !== ceremony.backupEligible) throw new Error("Backup eligibility mismatch");

  // Build authenticatorData for assertion
  const rpIdHash = await sha256(new TextEncoder().encode(input.rpId));
  const flagsByte = authenticatorFlags(ceremony, false);
  const flags = new Uint8Array([flagsByte]);
  // Existing nonzero counters retain monotonic behavior after provider upgrades.
  const signCount = credential.signCount > 0 ? credential.signCount + 1 : 0;
  if (!Number.isSafeInteger(signCount) || signCount > 0xffffffff) throw new Error("Credential counter exhausted");
  const signCountBytes = uint32BE(signCount);
  const authData = concatBytes(rpIdHash, flags, signCountBytes);

  // Build clientDataJSON
  const clientDataJSONBytes = encodeCollectedClientData(
    "webauthn.get",
    base64urlEncode(input.challenge),
    input.origin,
    input.topOrigin,
    input.crossOrigin,
  );

  // Sign: authData || SHA-256(clientDataJSON)
  const clientDataHash = await sha256(clientDataJSONBytes);
  const signatureBase = concatBytes(authData, clientDataHash);

  const algorithm = credential.algorithm ?? ALG_ES256;
  const publicKey = cborg.decode(credential.publicKeyCose, { useMaps: true }) as Map<number, unknown>;
  if (!(publicKey instanceof Map) || publicKey.get(3) !== algorithm) throw new Error("Stored credential algorithm mismatch");
  let signature: Uint8Array;
  if (algorithm === ALG_EXPERIMENTAL_MLDSA87_ES384) {
    if (credential.compositeKeyVersion !== 1 || credential.privateKeySeed?.length !== 32) throw new Error("Invalid composite private key version or seed");
    const { publicKey: pqPublic, secretKey } = ml_dsa87.keygen(credential.privateKeySeed);
    try {
      const privateKey = await globalThis.crypto.subtle.importKey("pkcs8", toArrayBuffer(credential.privateKeyPkcs8), { name: "ECDSA", namedCurve: "P-384" }, true, ["sign"]);
      const jwk = await globalThis.crypto.subtle.exportKey("jwk", privateKey);
      const point = concatBytes(new Uint8Array([4]), decodeJwk(jwk.x!), decodeJwk(jwk.y!));
      const expected = encodeCompositePublicKey(pqPublic, point);
      if (expected.length !== credential.publicKeyCose.length || expected.some((v, i) => v !== credential.publicKeyCose[i])) throw new Error("Composite private keys do not match credential public key");
      const label = new TextEncoder().encode("COMPSIG-MLDSA87-ECDSA-P384-SHA512");
      const representative = concatBytes(new TextEncoder().encode("CompositeAlgorithmSignatures2025"), label, new Uint8Array([0]), new Uint8Array(await globalThis.crypto.subtle.digest("SHA-512", toArrayBuffer(signatureBase))));
      const pqSignature = ml_dsa87.sign(representative, secretKey, { context: label });
      const ecSignature = p1363ToDer(new Uint8Array(await globalThis.crypto.subtle.sign({ name: "ECDSA", hash: "SHA-384" }, privateKey, toArrayBuffer(representative))));
      signature = concatBytes(pqSignature, ecSignature);
    } finally { secretKey.fill(0); }
  } else if (algorithm === ALG_MLDSA87 || algorithm === ALG_MLDSA65 || algorithm === ALG_EXPERIMENTAL_SLH_DSA_SHA2_128S) {
    const slh = algorithm === ALG_EXPERIMENTAL_SLH_DSA_SHA2_128S;
    if (slh && input.experimentalSlhDsa !== true) throw new Error("Experimental SLH-DSA requires explicit opt-in");
    if (credential.privateKeyPkcs8.length || credential.publicKeySpki.length) throw new Error("Unexpected classical key material on PQ credential");
    const seed = credential.privateKeySeed;
    if (!(seed instanceof Uint8Array) || seed.length !== (slh ? 48 : 32)) throw new Error("Invalid PQ privateKeySeed length");
    const implementation = slh ? slh_dsa_sha2_128s : algorithm === ALG_MLDSA87 ? ml_dsa87 : ml_dsa65;
    const { publicKey: derivedPublicKey, secretKey } = implementation.keygen(seed);
    try {
      const encoded = algorithm === ALG_EXPERIMENTAL_SLH_DSA_SHA2_128S ? encodeSLHDSAPublicKey(derivedPublicKey) : encodeMLDSAPublicKey(algorithm, derivedPublicKey);
      if (encoded.length !== credential.publicKeyCose.length || encoded.some((value, index) => value !== credential.publicKeyCose[index])) throw new Error("PQ seed does not match credential public key");
      // Pure FIPS 204/205 with empty context; never substitute the internal/prehash signer.
      signature = implementation.sign(signatureBase, secretKey);
    } finally { secretKey.fill(0); }
  } else if (algorithm === ALG_ES256 || algorithm === ALG_ES384 || algorithm === ALG_RS256) {
    if (credential.privateKeySeed !== undefined) throw new Error("Unexpected PQ seed on classical credential");
    const privateKey = await globalThis.crypto.subtle.importKey(
      "pkcs8", toArrayBuffer(credential.privateKeyPkcs8),
      algorithm === ALG_RS256 ? { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" } : { name: "ECDSA", namedCurve: algorithm === ALG_ES384 ? "P-384" : "P-256" }, false, ["sign"],
    );
    if (algorithm === ALG_RS256) {
      const bits = (privateKey.algorithm as RsaKeyAlgorithm).modulusLength;
      if (bits < 2048 || bits > 8192) throw new Error("RSA signing requires 2048–8192 bits");
    }
    const rawSignature = new Uint8Array(await globalThis.crypto.subtle.sign(
      algorithm === ALG_RS256 ? { name: "RSASSA-PKCS1-v1_5" } : { name: "ECDSA", hash: algorithm === ALG_ES384 ? "SHA-384" : "SHA-256" },
      privateKey, toArrayBuffer(signatureBase),
    ));
    signature = algorithm === ALG_RS256 ? rawSignature : p1363ToDer(rawSignature);
  } else { throw new Error("Unsupported stored credential algorithm"); }

  const now = new Date().toISOString();
  const updatedCredential: StoredCredential = {
    ...credential,
    signCount,
    backupState: ceremony.backupState,
    lastUsedAt: now,
  };

  return {
    response: {
      authenticatorData: base64urlEncode(authData),
      clientDataJSON: base64urlEncode(clientDataJSONBytes),
      signature: base64urlEncode(signature),
      userHandle: credential.userId === null ? null : base64urlEncode(credential.userId),
    },
    updatedCredential,
  };
}

function decodeJwk(value: string): Uint8Array {
  return Uint8Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
}
