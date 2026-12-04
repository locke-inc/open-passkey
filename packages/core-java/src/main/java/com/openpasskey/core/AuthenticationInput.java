package com.openpasskey.core;

import java.util.List;

/**
 * Input parameters for WebAuthn authentication verification.
 * All binary fields are base64url-encoded strings (no padding).
 */
public class AuthenticationInput {
    private final String rpId;
    private final String expectedChallenge;
    private final String expectedOrigin;
    private final List<String> additionalOrigins;
    private final String storedPublicKeyCose;
    private final int storedSignCount;
    private final String clientDataJSON;
    private final String authenticatorData;
    private final String signature;
    private String legacyCredentialFormat;
    private final boolean requireUserVerification;
    private boolean experimentalSlhDsa;

    public AuthenticationInput(String rpId, String expectedChallenge, String expectedOrigin,
                               String storedPublicKeyCose, int storedSignCount,
                               String clientDataJSON, String authenticatorData, String signature) {
        this(rpId, expectedChallenge, expectedOrigin, null, storedPublicKeyCose, storedSignCount,
             clientDataJSON, authenticatorData, signature, false);
    }

    public AuthenticationInput(String rpId, String expectedChallenge, String expectedOrigin,
                               String storedPublicKeyCose, int storedSignCount,
                               String clientDataJSON, String authenticatorData, String signature,
                               boolean requireUserVerification) {
        this(rpId, expectedChallenge, expectedOrigin, null, storedPublicKeyCose, storedSignCount,
             clientDataJSON, authenticatorData, signature, requireUserVerification);
    }

    public AuthenticationInput(String rpId, String expectedChallenge, String expectedOrigin,
                               List<String> additionalOrigins,
                               String storedPublicKeyCose, int storedSignCount,
                               String clientDataJSON, String authenticatorData, String signature,
                               boolean requireUserVerification) {
        this.rpId = rpId;
        this.expectedChallenge = expectedChallenge;
        this.expectedOrigin = expectedOrigin;
        this.additionalOrigins = additionalOrigins;
        this.storedPublicKeyCose = storedPublicKeyCose;
        this.storedSignCount = storedSignCount;
        this.clientDataJSON = clientDataJSON;
        this.authenticatorData = authenticatorData;
        this.signature = signature;
        this.requireUserVerification = requireUserVerification;
    }

    /** Set only from audited stored credential provenance, never a client request. */
    public AuthenticationInput withLegacyCredentialFormat(String format) {
        this.legacyCredentialFormat = format;
        return this;
    }
    public String getLegacyCredentialFormat() { return legacyCredentialFormat; }

    public String getRpId() { return rpId; }
    public String getExpectedChallenge() { return expectedChallenge; }
    public String getExpectedOrigin() { return expectedOrigin; }
    public List<String> getAdditionalOrigins() { return additionalOrigins; }
    public String getStoredPublicKeyCose() { return storedPublicKeyCose; }
    public int getStoredSignCount() { return storedSignCount; }
    public String getClientDataJSON() { return clientDataJSON; }
    public String getAuthenticatorData() { return authenticatorData; }
    public String getSignature() { return signature; }
    public boolean isRequireUserVerification() { return requireUserVerification; }
    /** Trusted server configuration, never copied from ceremony JSON. */
    public AuthenticationInput withExperimentalSlhDsa(boolean enabled) { this.experimentalSlhDsa = enabled; return this; }
    public boolean isExperimentalSlhDsa() { return experimentalSlhDsa; }
}
