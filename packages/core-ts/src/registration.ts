import { createVerify, X509Certificate } from "node:crypto";
import { decode } from "cbor-x";
import { base64urlDecode, sha256 } from "./util.js";
import { verifyClientData } from "./clientdata.js";
import { parseAuthenticatorData, verifyRPIdHash } from "./authdata.js";
import {
  COSE_ALG_ES256,
  COSE_ALG_ES384,
  COSE_ALG_RS256,
  validateRegistrationPublicKey,
} from "./cose.js";
import {
  UserPresenceRequiredError,
  UserVerificationRequiredError,
  UnsupportedAttestationFormatError,
  InvalidBackupStateError,
  InvalidAttestationStatementError,
  SignatureInvalidError,
  UnsupportedAlgorithmError,
} from "./errors.js";
import type { RegistrationInput, RegistrationResult } from "./types.js";

// Import verifyAuthentication's signature helpers for self-attestation reuse
import { verifyES256SelfAttestation } from "./packed.js";
import { verifyTpmAttestation } from "./tpm.js";
import { verifyAndroidKeyAttestation } from "./android-key.js";

export function verifyRegistration(
  input: RegistrationInput,
): RegistrationResult {
  const clientDataJSONRaw = verifyClientData(
    input.clientDataJSON,
    "webauthn.create",
    input.expectedChallenge,
    input.expectedOrigin,
    input.additionalOrigins,
  );

  // Decode CBOR attestation object
  const attObjBytes = base64urlDecode(input.attestationObject);
  const attObj = decode(attObjBytes);

  const fmt: string = attObj.fmt;
  const authData: Uint8Array = attObj.authData;
  let attStmt:
    | {
        alg?: number;
        sig?: Uint8Array;
        x5c?: Uint8Array[];
        ver?: unknown;
        certInfo?: Uint8Array;
        pubArea?: Uint8Array;
      }
    | undefined;

  switch (fmt) {
    case "none":
      break;
    case "packed": {
      const raw = attObj.attStmt;
      if (!raw || raw.alg === undefined || !raw.sig) {
        throw new InvalidAttestationStatementError("missing alg or sig");
      }
      attStmt = { alg: raw.alg, sig: raw.sig, x5c: raw.x5c };
      break;
    }
    case "tpm": {
      const raw = attObj.attStmt;
      if (!raw || raw.alg === undefined || !raw.sig) {
        throw new InvalidAttestationStatementError("missing alg or sig");
      }
      attStmt = {
        alg: raw.alg,
        sig: raw.sig,
        x5c: raw.x5c,
        ver: raw.ver,
        certInfo: raw.certInfo,
        pubArea: raw.pubArea,
      };
      break;
    }
    case "android-key": {
      const raw = attObj.attStmt;
      if (!raw || raw.alg === undefined || !raw.sig) {
        throw new InvalidAttestationStatementError("missing alg or sig");
      }
      attStmt = { alg: raw.alg, sig: raw.sig, x5c: raw.x5c };
      break;
    }
    default:
      throw new UnsupportedAttestationFormatError(fmt);
  }

  const parsed = parseAuthenticatorData(authData, true);

  verifyRPIdHash(parsed.rpIdHash, input.rpId);

  if ((parsed.flags & 0x01) === 0) {
    throw new UserPresenceRequiredError();
  }
  if (input.requireUserVerification && (parsed.flags & 0x04) === 0) {
    throw new UserVerificationRequiredError();
  }

  // BS must be 0 if BE is 0 (§6.3.3)
  if ((parsed.flags & 0x08) === 0 && (parsed.flags & 0x10) !== 0) {
    throw new InvalidBackupStateError();
  }

  validateRegistrationPublicKey(parsed.credentialKey!, input.experimentalSlhDsa);

  // Verify attestation statement (none carries nothing to verify).
  // Same-documented policy for every x5c format: signatures verify with
  // x5c[0]; no chain-to-root validation.
  if (attStmt && fmt !== "none") {
    const clientDataHash = sha256(clientDataJSONRaw);
    if (fmt === "packed") {
      if (attStmt.x5c && attStmt.x5c.length > 0) {
        // Full attestation: verify with x5c[0]
        verifyPackedFullAttestation(attStmt, authData, clientDataHash);
      } else {
        // Self-attestation must use the credential's algorithm, not a caller's substitute.
        const credentialKey = decode(parsed.credentialKey!) as Record<string, unknown>;
        if (attStmt.alg !== credentialKey["3"]) throw new UnsupportedAlgorithmError();
        verifyES256SelfAttestation(parsed.credentialKey!, authData, clientDataJSONRaw, attStmt.sig!, input.experimentalSlhDsa);
      }
    } else if (fmt === "tpm") {
      verifyTpmAttestation(attStmt, authData, clientDataHash, parsed.credentialKey!);
    } else if (fmt === "android-key") {
      verifyAndroidKeyAttestation(attStmt, authData, clientDataHash);
    }
  }

  const result: RegistrationResult = {
    credentialId: parsed.credentialId!,
    publicKeyCose: parsed.credentialKey!,
    signCount: parsed.signCount,
    rpIdHash: parsed.rpIdHash,
    flags: parsed.flags,
    backupEligible: (parsed.flags & 0x08) !== 0,
    backupState: (parsed.flags & 0x10) !== 0,
    attestationFormat: fmt,
  };

  if (attStmt?.x5c && attStmt.x5c.length > 0) {
    result.attestationX5C = attStmt.x5c;
  }

  return result;
}

function verifyPackedFullAttestation(
  stmt: { alg?: number; sig?: Uint8Array; x5c?: Uint8Array[] },
  authData: Uint8Array,
  clientDataHash: Uint8Array,
): void {
  if (!stmt.x5c || stmt.x5c.length === 0) {
    throw new InvalidAttestationStatementError("x5c is empty");
  }

  const certDer = stmt.x5c[0];
  const cert = new X509Certificate(certDer);

  const verifyData = new Uint8Array([...authData, ...clientDataHash]);

  switch (stmt.alg) {
    case COSE_ALG_ES256:
    case COSE_ALG_ES384:
    case COSE_ALG_RS256: {
      if (stmt.alg === COSE_ALG_ES384 && cert.publicKey.asymmetricKeyDetails?.namedCurve !== "secp384r1") throw new UnsupportedAlgorithmError();
      if (stmt.alg === COSE_ALG_RS256 && (cert.publicKey.asymmetricKeyType !== "rsa" || (cert.publicKey.asymmetricKeyDetails?.modulusLength ?? 0) < 2048 || (cert.publicKey.asymmetricKeyDetails?.modulusLength ?? 0) > 8192)) throw new UnsupportedAlgorithmError();
      const verifier = createVerify(stmt.alg === COSE_ALG_ES384 ? "SHA384" : "SHA256");
      verifier.update(verifyData);
      const valid = verifier.verify(
        { key: cert.publicKey, format: "pem" } as any,
        Buffer.from(stmt.sig!),
      );
      if (!valid) {
        throw new SignatureInvalidError();
      }
      break;
    }
    default:
      throw new UnsupportedAlgorithmError(`attestation alg ${stmt.alg}`);
  }
}
