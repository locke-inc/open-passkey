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
export { ALG_ES256, ALG_MLDSA65, ALG_MLDSA87 } from "./cose.js";
export { p1363ToDer } from "./der.js";
export { validateRpIdForOrigin } from "./origin.js";
