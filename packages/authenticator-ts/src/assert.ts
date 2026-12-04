import * as cborg from "cborg";
import { ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { ALG_ES256, ALG_MLDSA65, ALG_MLDSA87, encodeMLDSAPublicKey } from "./cose.js";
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
  const signCountBytes = uint32BE(0);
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
  if (algorithm === ALG_MLDSA87 || algorithm === ALG_MLDSA65) {
    const seed = credential.privateKeySeed;
    if (!(seed instanceof Uint8Array) || seed.length !== 32) throw new Error("ML-DSA requires a 32-byte privateKeySeed");
    const implementation = algorithm === ALG_MLDSA87 ? ml_dsa87 : ml_dsa65;
    const { publicKey: derivedPublicKey, secretKey } = implementation.keygen(seed);
    try {
      const encoded = encodeMLDSAPublicKey(algorithm, derivedPublicKey);
      if (encoded.length !== credential.publicKeyCose.length || encoded.some((value, index) => value !== credential.publicKeyCose[index])) throw new Error("ML-DSA seed does not match credential public key");
      // Pure ML-DSA, empty context. Noble uses fresh WebCrypto hedging entropy.
      signature = implementation.sign(signatureBase, secretKey);
    } finally { secretKey.fill(0); }
  } else if (algorithm === ALG_ES256) {
    if (credential.privateKeySeed !== undefined) throw new Error("Unexpected ML-DSA seed on ES256 credential");
    const privateKey = await globalThis.crypto.subtle.importKey(
      "pkcs8", toArrayBuffer(credential.privateKeyPkcs8),
      { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"],
    );
    const p1363Sig = new Uint8Array(await globalThis.crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" }, privateKey, toArrayBuffer(signatureBase),
    ));
    signature = p1363ToDer(p1363Sig);
  } else { throw new Error("Unsupported stored credential algorithm"); }

  const now = new Date().toISOString();
  const updatedCredential: StoredCredential = {
    ...credential,
    signCount: 0,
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
