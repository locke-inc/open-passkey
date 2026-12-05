/**
 * Core WebAuthn/FIDO2 protocol verification library.
 *
 * This is the "Core Protocol" layer — no HTTP handling, no framework bindings,
 * no session management. It verifies registration and authentication ceremonies
 * given raw WebAuthn structures.
 *
 * Supported algorithms:
 * - ES256 (ECDSA P-256, COSE alg -7) — classical, widely supported
 * - ML-DSA-65 (COSE alg -49) and ML-DSA-87 (COSE alg -50), FIPS 204 — post-quantum
 * Legacy Open Passkey composite verification requires explicit stored provenance.
 * Its -52 identifier conflicts with IANA ESP512.
 */

export { verifyRegistration } from "./registration.js";
export { verifyAuthentication } from "./authentication.js";
export { verifyTpmAttestation, parseTpmPubArea, parseTpmCertInfo, computeTpmName } from "./tpm.js";
export { verifyAndroidKeyAttestation, androidAttestationSecurityLevel, androidAttestationChallenge, parseAndroidKeyDescription } from "./android-key.js";
export type { AndroidKeyDescription } from "./android-key.js";
export type {
  RegistrationInput,
  RegistrationResult,
  LegacyCredentialFormat,
  AuthenticationInput,
  AuthenticationResult,
} from "./types.js";
export {
  WebAuthnError,
  TypeMismatchError,
  ChallengeMismatchError,
  OriginMismatchError,
  RPIDMismatchError,
  SignatureInvalidError,
  UnsupportedAlgorithmError,
  SignCountRollbackError,
  UserPresenceRequiredError,
  UserVerificationRequiredError,
  UnsupportedAttestationFormatError,
  TokenBindingUnsupportedError,
  InvalidBackupStateError,
  InvalidAttestationStatementError,
} from "./errors.js";
export {
  COSE_ALG_EXPERIMENTAL_MLDSA87_ES384,
  COSE_ALG_ES256,
  COSE_ALG_ES384,
  COSE_ALG_RS256,
  COSE_ALG_EXPERIMENTAL_SLH_DSA_SHA2_128S,
  COSE_ALG_MLDSA65,
  COSE_ALG_MLDSA87,
  COSE_ALG_COMPOSITE_MLDSA65_ES256,
  COSE_KTY_EC2,
  COSE_KTY_RSA,
  COSE_KTY_MLDSA,
  COSE_KTY_COMPOSITE,
} from "./cose.js";
