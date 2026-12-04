/** Experimental SLH uses private COSE -65537; enable only in coordinated deployments. */
export interface RegistrationInput {
  experimentalSlhDsa?: boolean;
  rpId: string;
  expectedChallenge: string; // base64url-encoded
  expectedOrigin: string;
  additionalOrigins?: string[];
  clientDataJSON: string; // base64url-encoded
  attestationObject: string; // base64url-encoded
  requireUserVerification?: boolean;
}

export interface RegistrationResult {
  credentialId: Uint8Array;
  publicKeyCose: Uint8Array;
  signCount: number;
  rpIdHash: Uint8Array;
  flags: number;
  backupEligible: boolean;
  backupState: boolean;
  attestationFormat: string;
  attestationX5C?: Uint8Array[];
}

/** Trusted per-credential enrollment provenance. Never derive from client input or numeric alg alone. */
export type LegacyCredentialFormat = "open-passkey-mldsa65-v0" | "open-passkey-composite-v0";

export interface AuthenticationInput {
  experimentalSlhDsa?: boolean;
  legacyCredentialFormat?: LegacyCredentialFormat;
  rpId: string;
  expectedChallenge: string; // base64url-encoded
  expectedOrigin: string;
  additionalOrigins?: string[];
  storedPublicKeyCose: Uint8Array;
  storedSignCount: number;
  clientDataJSON: string; // base64url-encoded
  authenticatorData: string; // base64url-encoded
  signature: string; // base64url-encoded
  requireUserVerification?: boolean;
}

export interface AuthenticationResult {
  signCount: number;
  flags: number;
  backupEligible: boolean;
  backupState: boolean;
}
