package com.openpasskey.core;
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAParameters;
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAPublicKeyParameters;
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSASigner;
/** Experimental private-use SHA2-128s, pure FIPS 205 with empty context. */
public final class SLHDSA {
    private SLHDSA() {}
    public static boolean verify(byte[] publicKey, byte[] message, byte[] signature) {
        if (publicKey.length != 32 || signature.length != 7856) return false;
        try {
            SLHDSASigner verifier = new SLHDSASigner();
            verifier.init(false, new SLHDSAPublicKeyParameters(SLHDSAParameters.sha2_128s, publicKey));
            return verifier.verifySignature(message, signature);
        } catch (Exception e) { return false; }
    }
}
