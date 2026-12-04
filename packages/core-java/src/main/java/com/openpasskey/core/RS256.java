package com.openpasskey.core;
import java.math.BigInteger;
import java.security.*;
import java.security.spec.RSAPublicKeySpec;
import java.util.Map;
/** Classical RSA compatibility, minimum 2048 and maximum 8192 bits. */
public final class RS256 {
    private RS256() {}
    public static boolean validKey(Map<Object,Object> key) {
        Object n=key.get(-1), e=key.get(-2);
        if (!(n instanceof byte[]) || !(e instanceof byte[])) return false;
        byte[] nb=(byte[])n, eb=(byte[])e;
        if (nb.length<256 || nb.length>1024 || eb.length<1 || eb.length>4 || nb[0]==0 || eb[0]==0) return false;
        for(Object label:key.keySet()) if(label instanceof Number && ((Number)label).intValue()<=-3) return false;
        BigInteger modulus=new BigInteger(1,nb), exponent=new BigInteger(1,eb);
        return modulus.bitLength()>=2048 && modulus.bitLength()<=8192 && modulus.testBit(0) && exponent.compareTo(BigInteger.valueOf(3))>=0 && exponent.compareTo(BigInteger.valueOf(2147483647))<=0 && exponent.testBit(0);
    }
    public static boolean verify(Map<Object,Object> key,byte[] message,byte[] signature) {
        if(!validKey(key)) return false;
        try {
            PublicKey publicKey=KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(new BigInteger(1,(byte[])key.get(-1)),new BigInteger(1,(byte[])key.get(-2))));
            Signature verifier=Signature.getInstance("SHA256withRSA"); verifier.initVerify(publicKey); verifier.update(message); return verifier.verify(signature);
        } catch(GeneralSecurityException e) { return false; }
    }
}
