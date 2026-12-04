import { sha256 } from "./util.js";
import { verifyCredentialSignature } from "./authentication.js";

/** Packed self-attestation uses the same algorithm and public key as the credential. */
export function verifyES256SelfAttestation(coseKeyBytes: Uint8Array, authDataRaw: Uint8Array,
  clientDataJSONRaw: Uint8Array, sigBytes: Uint8Array, experimentalSlhDsa = false): void {
  verifyCredentialSignature(coseKeyBytes, authDataRaw, sha256(clientDataJSONRaw), sigBytes, undefined, experimentalSlhDsa);
}
