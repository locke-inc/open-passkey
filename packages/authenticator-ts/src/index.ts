export { createCredential } from "./create.js";
export { getAssertion } from "./assert.js";
export type {
  StoredCredential,
  CredentialAlgorithm,
  CreateCredentialInput,
  CreateCredentialResult,
  GetAssertionInput,
  GetAssertionResult,
  CeremonyFacts,
  ClientExtensionResults,
  CreateExtensionInputs,
} from "./types.js";
export { ALG_EXPERIMENTAL_MLDSA87_ES384, encodeCompositePublicKey, ALG_ES256, ALG_ES384, ALG_RS256, ALG_MLDSA65, ALG_MLDSA87, ALG_EXPERIMENTAL_SLH_DSA_SHA2_128S, encodeSLHDSAPublicKey } from "./cose.js";
export { p1363ToDer } from "./der.js";
export { validateRpIdForOrigin } from "./origin.js";

export { exportCompositePrivateKey, importCompositePrivateKey } from "./composite.js";
