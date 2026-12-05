import * as cborg from "cborg";
import { slh_dsa_sha2_128s } from "@noble/post-quantum/slh-dsa.js";
import { ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { ALG_EXPERIMENTAL_MLDSA87_ES384, encodeCompositePublicKey, encodeES256PublicKey, encodeES384PublicKey, encodeRSAPublicKey, encodeMLDSAPublicKey, encodeSLHDSAPublicKey, ALG_ES256, ALG_ES384, ALG_RS256, ALG_MLDSA65, ALG_MLDSA87, ALG_EXPERIMENTAL_SLH_DSA_SHA2_128S } from "./cose.js";
import { sha256, base64urlEncode, randomBytes, concatBytes, uint32BE, uint16BE } from "./util.js";
import type { CreateCredentialInput, CreateCredentialResult, StoredCredential, CredentialAlgorithm } from "./types.js";
import {
  authenticatorFlags,
  negotiateCreateExtensions,
  requireCeremonyFacts,
  requireRequestedUserVerification,
} from "./ceremony.js";
import { encodeCollectedClientData, validateCeremonyContext } from "./origin.js";

const AAGUID = new Uint8Array(16); // 16 zero bytes for software authenticator

export async function createCredential(input: CreateCredentialInput): Promise<CreateCredentialResult> {
  validateCeremonyContext(input.rpId, input.origin, input.topOrigin, input.crossOrigin);
  const ceremony = requireCeremonyFacts(input.ceremony);
  requireRequestedUserVerification(input.userVerification, ceremony);
  const extensions = negotiateCreateExtensions(input.extensions);

  // Honor the RP's preference order; never substitute an unrequested algorithm.
  const algorithm = input.algorithms.find((alg) => alg === ALG_EXPERIMENTAL_MLDSA87_ES384 || alg === ALG_ES256 || alg === ALG_ES384 || alg === ALG_RS256 || alg === ALG_MLDSA65 || alg === ALG_MLDSA87 || (input.experimentalSlhDsa === true && alg === ALG_EXPERIMENTAL_SLH_DSA_SHA2_128S)) as CredentialAlgorithm | undefined;
  if (algorithm === undefined) throw new Error("No supported algorithm found. Supported: experimental ML-DSA-87-ES384 (-65538), ML-DSA-87 (-50), ML-DSA-65 (-49), ES384 (-35), RS256 (-257), ES256 (-7); SLH requires explicit experimental opt-in.");
  let privateKeyPkcs8 = new Uint8Array(0);
  let publicKeySpki = new Uint8Array(0);
  let privateKeySeed: Uint8Array | undefined;
  let publicKeyCose: Uint8Array;
  if (algorithm === ALG_EXPERIMENTAL_MLDSA87_ES384) {
    privateKeySeed = randomBytes(32);
    const { publicKey, secretKey } = ml_dsa87.keygen(privateKeySeed);
    try {
      const pair = await globalThis.crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, true, ["sign", "verify"]);
      privateKeyPkcs8 = new Uint8Array(await globalThis.crypto.subtle.exportKey("pkcs8", pair.privateKey));
      publicKeySpki = new Uint8Array(await globalThis.crypto.subtle.exportKey("spki", pair.publicKey));
      publicKeyCose = encodeCompositePublicKey(publicKey, new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", pair.publicKey)));
    } finally { secretKey.fill(0); }
  } else if (algorithm === ALG_ES256 || algorithm === ALG_ES384 || algorithm === ALG_RS256) {
    const keyPair = await globalThis.crypto.subtle.generateKey(
      algorithm === ALG_RS256
        ? { name: "RSASSA-PKCS1-v1_5", modulusLength: 4096, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }
        : { name: "ECDSA", namedCurve: algorithm === ALG_ES384 ? "P-384" : "P-256" },
      true, ["sign", "verify"],
    );
    privateKeyPkcs8 = new Uint8Array(await globalThis.crypto.subtle.exportKey("pkcs8", keyPair.privateKey));
    publicKeySpki = new Uint8Array(await globalThis.crypto.subtle.exportKey("spki", keyPair.publicKey));
    const jwk = await globalThis.crypto.subtle.exportKey("jwk", keyPair.publicKey);
    publicKeyCose = algorithm === ALG_RS256 ? encodeRSAPublicKey(base64urlDecodeRaw(jwk.n!), base64urlDecodeRaw(jwk.e!))
      : algorithm === ALG_ES384 ? encodeES384PublicKey(base64urlDecodeRaw(jwk.x!), base64urlDecodeRaw(jwk.y!))
      : encodeES256PublicKey(base64urlDecodeRaw(jwk.x!), base64urlDecodeRaw(jwk.y!));
  } else {
    privateKeySeed = randomBytes(algorithm === ALG_EXPERIMENTAL_SLH_DSA_SHA2_128S ? 48 : 32);
    const implementation = algorithm === ALG_EXPERIMENTAL_SLH_DSA_SHA2_128S ? slh_dsa_sha2_128s : algorithm === ALG_MLDSA87 ? ml_dsa87 : ml_dsa65;
    const { publicKey, secretKey } = implementation.keygen(privateKeySeed);
    try { publicKeyCose = algorithm === ALG_EXPERIMENTAL_SLH_DSA_SHA2_128S ? encodeSLHDSAPublicKey(publicKey) : encodeMLDSAPublicKey(algorithm, publicKey); }
    finally { secretKey.fill(0); }
  }

  // Generate random credential ID (32 bytes)
  const credentialId = randomBytes(32);

  // Build authenticatorData for registration from verified ceremony facts.
  const rpIdHash = await sha256(new TextEncoder().encode(input.rpId));
  const flagsByte = authenticatorFlags(ceremony, true);
  const flags = new Uint8Array([flagsByte]);
  const signCount = uint32BE(0);

  // Attested credential data: AAGUID(16) || credIdLen(2) || credId || COSEkey
  const credIdLen = uint16BE(credentialId.length);
  const attestedCredData = concatBytes(AAGUID, credIdLen, credentialId, publicKeyCose);
  const authData = concatBytes(rpIdHash, flags, signCount, attestedCredData);

  // Build clientDataJSON
  const clientDataJSONBytes = encodeCollectedClientData(
    "webauthn.create",
    base64urlEncode(input.challenge),
    input.origin,
    input.topOrigin,
    input.crossOrigin,
  );

  // Build attestationObject (fmt: "none")
  const attestationObject = cborg.encode(new Map<string, unknown>([
    ["fmt", "none"],
    ["attStmt", new Map()],
    ["authData", authData],
  ]));

  const now = new Date().toISOString();
  const credential: StoredCredential = {
    algorithm,
    ...(algorithm === ALG_EXPERIMENTAL_MLDSA87_ES384 ? { compositeKeyVersion: 1 as const } : {}),
    ...(privateKeySeed ? { privateKeySeed } : {}),
    credentialId,
    rpId: input.rpId,
    rpName: input.rpName,
    userId: input.userId,
    userName: input.userName,
    privateKeyPkcs8,
    publicKeyCose,
    publicKeySpki,
    signCount: 0,
    createdAt: now,
    lastUsedAt: now,
    backupEligible: ceremony.backupEligible,
    backupState: ceremony.backupState,
  };

  return {
    credential,
    response: {
      attestationObject: base64urlEncode(attestationObject),
      authenticatorData: base64urlEncode(authData),
      clientDataJSON: base64urlEncode(clientDataJSONBytes),
    },
    credentialId: base64urlEncode(credentialId),
    publicKeyCose,
    clientExtensionResults: extensions.clientExtensionResults,
  };
}

function base64urlDecodeRaw(input: string): Uint8Array {
  let padded = input.replace(/-/g, "+").replace(/_/g, "/");
  while (padded.length % 4 !== 0) padded += "=";
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}
