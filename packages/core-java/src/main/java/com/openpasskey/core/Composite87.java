package com.openpasskey.core;
import java.util.*;
import java.security.*;
import java.security.spec.*;
import java.nio.charset.StandardCharsets;
import org.bouncycastle.pqc.crypto.mldsa.*;
import org.bouncycastle.crypto.params.ParametersWithContext;

/** Experimental private-use -65538; RFC10073 combiner and JOSE/COSE draft07 AKP. */
final class Composite87 {
 static final byte[] LABEL="COMPSIG-MLDSA87-ECDSA-P384-SHA512".getBytes(StandardCharsets.US_ASCII);
 static PublicKey publicKey(byte[] pub) throws WebAuthnException {
  try {
   if(pub.length!=2689 || pub[2592]!=4) throw new Exception();
   byte[] prefix=HexFormat.of().parseHex("3076301006072a8648ce3d020106052b81040022036200");
   byte[] spki=new byte[prefix.length+97];System.arraycopy(prefix,0,spki,0,prefix.length);System.arraycopy(pub,2592,spki,prefix.length,97);
   PublicKey key=KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(spki));
   // Validate the point at registration as well as signature verification.
   java.security.interfaces.ECPublicKey ec=(java.security.interfaces.ECPublicKey)key;
   java.math.BigInteger x=ec.getW().getAffineX(),y=ec.getW().getAffineY(),p=((ECFieldFp)ec.getParams().getCurve().getField()).getP();
   if(x.signum()<0 || y.signum()<0 || x.compareTo(p)>=0 || y.compareTo(p)>=0 || !y.multiply(y).mod(p).equals(x.multiply(x).multiply(x).add(ec.getParams().getCurve().getA().multiply(x)).add(ec.getParams().getCurve().getB()).mod(p))) throw new Exception();
   return key;
  } catch(Exception e) {throw new WebAuthnException("unsupported_cose_algorithm", "Invalid composite public key");}
 }
 static boolean verify(byte[] pub,byte[] message,byte[] signature) {
  try {
   if(signature.length<4635 || signature.length>4731) return false;
   var out=new java.io.ByteArrayOutputStream();out.write("CompositeAlgorithmSignatures2025".getBytes(StandardCharsets.US_ASCII));out.write(LABEL);out.write(0);out.write(MessageDigest.getInstance("SHA-512").digest(message));byte[] rep=out.toByteArray();
   MLDSASigner pq=new MLDSASigner();pq.init(false,new ParametersWithContext(new MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_87,Arrays.copyOfRange(pub,0,2592)),LABEL));pq.update(rep,0,rep.length);
   if(!pq.verifySignature(Arrays.copyOfRange(signature,0,4627))) return false;
   Signature ec=Signature.getInstance("SHA384withECDSA");ec.initVerify(publicKey(pub));ec.update(rep);return ec.verify(Arrays.copyOfRange(signature,4627,signature.length));
  } catch(Exception e) {return false;}
 }
}
