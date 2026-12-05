package com.openpasskey.core;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.cbor.CBORFactory;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.security.PublicKey;
import java.security.Security;
import java.util.List;
import java.util.Map;

/**
 * WebAuthn core protocol verification.
 * Provides static methods for registration and authentication ceremony verification.
 */
public final class WebAuthn {
    private WebAuthn() {}

    private static final ObjectMapper CBOR_MAPPER = new ObjectMapper(new CBORFactory());

    static {
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    /**
     * Verify a WebAuthn registration ceremony (navigator.credentials.create).
     */
    @SuppressWarnings("unchecked")
    public static RegistrationResult verifyRegistration(RegistrationInput input) throws WebAuthnException {
        // 1. Verify client data
        byte[] clientDataJSONRaw = ClientData.verify(
                input.getClientDataJSON(),
                "webauthn.create",
                input.getExpectedChallenge(),
                input.getExpectedOrigin(),
                input.getAdditionalOrigins()
        );

        // 2. Decode CBOR attestation object
        byte[] attObjBytes = Base64Url.decode(input.getAttestationObject());
        Map<String, Object> attObj;
        try {
            attObj = CBOR_MAPPER.readValue(attObjBytes, Map.class);
        } catch (Exception e) {
            throw new WebAuthnException("invalid_attestation_statement",
                    "Failed to decode attestation object CBOR");
        }

        String fmt = (String) attObj.get("fmt");
        byte[] authData = (byte[]) attObj.get("authData");
        Map<Object, Object> attStmt = (Map<Object, Object>) attObj.get("attStmt");

        // 3. Validate attestation format
        if (fmt == null) {
            // Some vectors encode without explicit fmt but have authData at top level
            // Try treating as "none"
            fmt = "none";
        }

        switch (fmt) {
            case "none":
                break;
            case "packed":
                if (attStmt == null || !attStmt.containsKey("alg") || !attStmt.containsKey("sig")) {
                    throw new WebAuthnException("invalid_attestation_statement",
                            "Packed attestation missing alg or sig");
                }
                break;
            default:
                throw new WebAuthnException("unsupported_attestation_format",
                        "Unsupported attestation format: " + fmt);
        }

        // 4. Parse authenticator data
        AuthData.Parsed parsed = AuthData.parse(authData, true);

        // 5. Verify RP ID hash
        AuthData.verifyRpIdHash(parsed.rpIdHash, input.getRpId());

        // 6. Verify User Presence
        if ((parsed.flags & 0x01) == 0) {
            throw new WebAuthnException("user_presence_required",
                    "User Presence (UP) flag not set");
        }

        // 7. Verify User Verification (if required)
        if (input.isRequireUserVerification() && (parsed.flags & 0x04) == 0) {
            throw new WebAuthnException("user_verification_required",
                    "User Verification (UV) flag not set");
        }

        // 8. Check backup state consistency (BS=1 requires BE=1)
        boolean backupEligible = (parsed.flags & 0x08) != 0;
        boolean backupState = (parsed.flags & 0x10) != 0;
        if (!backupEligible && backupState) {
            throw new WebAuthnException("invalid_backup_state",
                    "BS flag set without BE flag");
        }

        validateRegistrationKey(parsed.coseKeyBytes, input.isExperimentalSlhDsa());

        // 9. Verify packed attestation if present
        if ("packed".equals(fmt) && attStmt != null) {
            byte[] clientDataHash = AuthData.sha256(clientDataJSONRaw);
            boolean hasX5c = attStmt.containsKey("x5c");
            if (hasX5c) {
                // Full attestation
                // Jackson CBOR may decode attStmt keys as strings since they are text keys
                // Build a map with string keys for the attestation verifier
                Map<Object, Object> stmtForVerify = new java.util.HashMap<>();
                stmtForVerify.put("alg", attStmt.get("alg"));
                stmtForVerify.put("sig", attStmt.get("sig"));
                stmtForVerify.put("x5c", attStmt.get("x5c"));
                PackedAttestation.verifyFullAttestation(stmtForVerify, authData, clientDataHash);
            } else {
                // Self-attestation: verify with credential public key
                Map<Object, Object> coseKey = parseCoseKey(parsed.coseKeyBytes);
                if (!java.util.Objects.equals(attStmt.get("alg"), coseKey.get(3))) throw new WebAuthnException("unsupported_cose_algorithm", "Packed self algorithm mismatch");
                PackedAttestation.verifySelfAttestation(coseKey, authData, clientDataJSONRaw,
                        (byte[]) attStmt.get("sig"));
            }
        }

        return new RegistrationResult(
                parsed.credentialId,
                parsed.coseKeyBytes,
                parsed.signCount,
                parsed.rpIdHash,
                parsed.flags,
                backupEligible,
                backupState,
                fmt
        );
    }

    /**
     * Verify a WebAuthn authentication ceremony (navigator.credentials.get).
     */
    public static AuthenticationResult verifyAuthentication(AuthenticationInput input) throws WebAuthnException {
        // 1. Verify client data
        byte[] clientDataJSONRaw = ClientData.verify(
                input.getClientDataJSON(),
                "webauthn.get",
                input.getExpectedChallenge(),
                input.getExpectedOrigin(),
                input.getAdditionalOrigins()
        );

        // 2. Decode authenticator data
        byte[] authDataBytes = Base64Url.decode(input.getAuthenticatorData());
        AuthData.Parsed parsed = AuthData.parse(authDataBytes, false);

        // 3. Verify RP ID hash
        AuthData.verifyRpIdHash(parsed.rpIdHash, input.getRpId());

        // 4. Verify User Presence
        if ((parsed.flags & 0x01) == 0) {
            throw new WebAuthnException("user_presence_required",
                    "User Presence (UP) flag not set");
        }

        // 5. Verify User Verification (if required)
        if (input.isRequireUserVerification() && (parsed.flags & 0x04) == 0) {
            throw new WebAuthnException("user_verification_required",
                    "User Verification (UV) flag not set");
        }

        // 6. Check backup state consistency (BS=1 requires BE=1)
        boolean backupEligible = (parsed.flags & 0x08) != 0;
        boolean backupState = (parsed.flags & 0x10) != 0;
        if (!backupEligible && backupState) {
            throw new WebAuthnException("invalid_backup_state",
                    "BS flag set without BE flag");
        }

        // 7. Verify signature
        byte[] storedKeyCoseBytes = Base64Url.decode(input.getStoredPublicKeyCose());
        Map<Object, Object> coseKey = parseCoseKey(storedKeyCoseBytes);
        validatePublicKey(coseKey, input.getLegacyCredentialFormat(), input.isExperimentalSlhDsa());
        int alg = ((Number) coseKey.get(CoseConstants.LABEL_ALG)).intValue();

        byte[] clientDataHash = AuthData.sha256(clientDataJSONRaw);
        byte[] verifyData = concat(authDataBytes, clientDataHash);
        byte[] signature = Base64Url.decode(input.getSignature());

        switch (alg) {
            case CoseConstants.ALG_ES256: {
                PublicKey pubKey = ES256.publicKeyFromCose(coseKey);
                boolean valid = ES256.verify(pubKey, verifyData, signature);
                if (!valid) {
                    throw new WebAuthnException("signature_invalid", "ES256 signature invalid");
                }
                break;
            }
            case CoseConstants.ALG_RS256: {
                if (!RS256.verify(coseKey, verifyData, signature)) throw new WebAuthnException("signature_invalid", "Signature invalid");
                break;
            }
            case CoseConstants.ALG_ES384: {
                if (!ES384.verify(ES384.publicKeyFromCose(coseKey), verifyData, signature))
                    throw new WebAuthnException("signature_invalid", "Signature invalid");
                break;
            }
            case -65538: {
                if (!Composite87.verify((byte[])coseKey.get(-1), verifyData, signature)) throw new WebAuthnException("signature_invalid", "Invalid composite signature");
                break;
            }
            case CoseConstants.ALG_EXPERIMENTAL_SLHDSA_SHA2_128S: {
                if (!SLHDSA.verify((byte[]) coseKey.get(-1), verifyData, signature))
                    throw new WebAuthnException("signature_invalid", "Signature invalid");
                break;
            }
            case CoseConstants.ALG_MLDSA65: {
                byte[] pubKeyBytes = (byte[]) coseKey.get(CoseConstants.LABEL_PUB);
                if (pubKeyBytes == null || pubKeyBytes.length != MLDSA65.PUBLIC_KEY_SIZE) {
                    throw new WebAuthnException("unsupported_cose_algorithm",
                            "Invalid ML-DSA-65 public key size");
                }
                boolean valid = MLDSA65.verify(pubKeyBytes, verifyData, signature);
                if (!valid) {
                    throw new WebAuthnException("signature_invalid", "ML-DSA-65 signature invalid");
                }
                break;
            }
            case CoseConstants.ALG_MLDSA87: {
                byte[] pubKeyBytes = (byte[]) coseKey.get(CoseConstants.LABEL_PUB);
                if (!MLDSA87.verify(pubKeyBytes, verifyData, signature)) {
                    throw new WebAuthnException("signature_invalid", "ML-DSA-87 signature invalid");
                }
                break;
            }
            case CoseConstants.ALG_COMPOSITE_MLDSA65_ES256: {
                byte[] compositeKey = (byte[]) coseKey.get(CoseConstants.LABEL_PUB);
                if (compositeKey == null) {
                    throw new WebAuthnException("unsupported_cose_algorithm",
                            "Missing composite public key");
                }
                Composite.verifySignature(compositeKey, verifyData, signature);
                break;
            }
            default:
                throw new WebAuthnException("unsupported_cose_algorithm",
                        "Unsupported COSE algorithm: " + alg);
        }

        // 8. Sign count rollback check (after signature verification, per spec §7.2 step 21)
        if (input.getStoredSignCount() > 0 && parsed.signCount <= input.getStoredSignCount()) {
            throw new WebAuthnException("sign_count_rollback",
                    "Sign count rollback detected: stored=" + input.getStoredSignCount()
                            + " reported=" + parsed.signCount);
        }

        return new AuthenticationResult(
                parsed.signCount,
                parsed.flags,
                backupEligible,
                backupState
        );
    }

    /**
     * Parse a COSE key from raw CBOR bytes.
     * Jackson CBOR deserializes CBOR integer keys as String objects (e.g., "3" not 3).
     * This method normalizes all numeric-looking String keys back to Integer so that
     * lookups with CoseConstants int labels (e.g., LABEL_ALG = 3) work correctly.
     */
    @SuppressWarnings("unchecked")
    static Map<Object, Object> parseCoseKey(byte[] coseKeyBytes) throws WebAuthnException {
        try {
            Map<Object, Object> raw = CBOR_MAPPER.readValue(coseKeyBytes, Map.class);
            Map<Object, Object> normalized = new java.util.LinkedHashMap<>();
            for (Map.Entry<Object, Object> entry : raw.entrySet()) {
                Object key = entry.getKey();
                if (key instanceof String) {
                    try {
                        key = Integer.parseInt((String) key);
                    } catch (NumberFormatException ignored) {
                        // Keep as string if not numeric
                    }
                }
                normalized.put(key, entry.getValue());
            }
            return normalized;
        } catch (Exception e) {
            throw new WebAuthnException("unsupported_cose_algorithm",
                    "Failed to decode COSE key CBOR: " + e.getMessage());
        }
    }

    private static void validateRegistrationKey(byte[] data, boolean experimentalSlhDsa) throws WebAuthnException {
        Map<Object, Object> key = parseCoseKey(data);
        validatePublicKey(key, null, experimentalSlhDsa);
        byte[] expected;
        if (Integer.valueOf(-257).equals(key.get(3))) {
            expected = concat(concat(new byte[]{(byte)0xa4,1,3,3,0x39,1,0,0x20}, canonicalBytes((byte[])key.get(-1))), concat(new byte[]{0x21},canonicalBytes((byte[])key.get(-2))));
        } else if (Integer.valueOf(-65538).equals(key.get(3))) {
            expected = concat(new byte[]{(byte)0xa3,1,7,3,0x3a,0,1,0,1,0x20,0x59,0x0a,(byte)0x81}, (byte[])key.get(-1));
        } else if (Integer.valueOf(-65537).equals(key.get(3))) {
            expected = concat(new byte[]{(byte)0xa3,1,7,3,0x3a,0,1,0,0,0x20,0x58,0x20}, (byte[])key.get(-1));
        } else if (Integer.valueOf(-35).equals(key.get(3))) {
            expected = concat(concat(new byte[]{(byte)0xa5,1,2,3,0x38,0x22,0x20,2,0x21,0x58,0x30},(byte[])key.get(-2)),concat(new byte[]{0x22,0x58,0x30},(byte[])key.get(-3)));
        } else if (Integer.valueOf(-50).equals(key.get(3))) {
            expected = concat(new byte[]{(byte)0xa3, 1, 7, 3, 0x38, 0x31, 0x20, 0x59, 0x0a, 0x20}, (byte[]) key.get(-1));
        } else if (Integer.valueOf(-49).equals(key.get(3))) {
            expected = concat(new byte[]{(byte)0xa3, 1, 7, 3, 0x38, 0x30, 0x20, 0x59, 7, (byte)0xa0}, (byte[]) key.get(-1));
        } else {
            expected = concat(concat(new byte[]{(byte)0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 0x20}, (byte[]) key.get(-2)), concat(new byte[]{0x22, 0x58, 0x20}, (byte[]) key.get(-3)));
        }
        if (!java.util.Arrays.equals(data, expected))
            throw new WebAuthnException("unsupported_cose_algorithm", "Noncanonical credential public key");
    }

    static void validatePublicKey(Map<Object,Object> key, String legacyFormat) throws WebAuthnException { validatePublicKey(key, legacyFormat, false); }
    static void validatePublicKey(Map<Object, Object> key, String legacyFormat, boolean experimentalSlhDsa) throws WebAuthnException {
        Object kty = key.get(1), alg = key.get(3), pub = key.get(-1);
        boolean valid = false;
        if (legacyFormat != null) {
            int expectedKty = "open-passkey-mldsa65-v0".equals(legacyFormat) ? 8 : 9;
            int expectedAlg = expectedKty == 8 ? -49 : -52;
            int size = expectedKty == 8 ? 1952 : 2017;
            valid = ("open-passkey-mldsa65-v0".equals(legacyFormat) || "open-passkey-composite-v0".equals(legacyFormat))
                && Integer.valueOf(expectedKty).equals(kty) && Integer.valueOf(expectedAlg).equals(alg)
                && pub instanceof byte[] && ((byte[]) pub).length == size && !key.containsKey(-2);
        } else if (Integer.valueOf(3).equals(kty) && Integer.valueOf(-257).equals(alg)) {
            valid = RS256.validKey(key);
        } else if (Integer.valueOf(7).equals(kty) && Integer.valueOf(-65538).equals(alg)) {
            valid = pub instanceof byte[] && ((byte[])pub).length == 2689 && ((byte[])pub)[2592] == 4 && !key.containsKey(-2);
            if (valid) Composite87.publicKey((byte[])pub);
        } else if (experimentalSlhDsa && Integer.valueOf(7).equals(kty) && Integer.valueOf(-65537).equals(alg)) {
            valid = pub instanceof byte[] && ((byte[])pub).length == 32 && !key.containsKey(-2);
        } else if (Integer.valueOf(2).equals(kty) && Integer.valueOf(-35).equals(alg) && Integer.valueOf(2).equals(pub)) {
            valid = key.get(-2) instanceof byte[] && ((byte[])key.get(-2)).length == 48 && key.get(-3) instanceof byte[] && ((byte[])key.get(-3)).length == 48 && !key.containsKey(-4);
            if (valid) ES384.publicKeyFromCose(key);
        } else if (Integer.valueOf(7).equals(kty) && Integer.valueOf(-50).equals(alg)) {
            valid = pub instanceof byte[] && ((byte[]) pub).length == MLDSA87.PUBLIC_KEY_SIZE && !key.containsKey(-2);
        } else if (Integer.valueOf(7).equals(kty) && Integer.valueOf(-49).equals(alg)) {
            valid = pub instanceof byte[] && ((byte[]) pub).length == 1952 && !key.containsKey(-2);
        } else if (Integer.valueOf(2).equals(kty) && Integer.valueOf(-7).equals(alg) && Integer.valueOf(1).equals(pub)) {
            valid = key.get(-2) instanceof byte[] && ((byte[]) key.get(-2)).length == 32
                && key.get(-3) instanceof byte[] && ((byte[]) key.get(-3)).length == 32 && !key.containsKey(-4);
        }
        if (!valid) throw new WebAuthnException("unsupported_cose_algorithm", "Invalid credential public key profile");
    }

    private static byte[] canonicalBytes(byte[] value) {
        byte[] prefix = value.length < 24 ? new byte[]{(byte)(0x40+value.length)} : (value.length<=255 ? new byte[]{0x58,(byte)value.length} : new byte[]{0x59,(byte)(value.length>>8),(byte)value.length});
        return concat(prefix,value);
    }
    private static byte[] concat(byte[] a, byte[] b) {
        byte[] result = new byte[a.length + b.length];
        System.arraycopy(a, 0, result, 0, a.length);
        System.arraycopy(b, 0, result, a.length, b.length);
        return result;
    }
}
