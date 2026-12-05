using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using PeterO.Cbor;
namespace OpenPasskey.Core;
internal static class Composite87 {
 static readonly byte[] Label=Encoding.ASCII.GetBytes("COMPSIG-MLDSA87-ECDSA-P384-SHA512");
 internal static ECDsa PublicKey(byte[] pub) {
  if(pub.Length!=2689 || pub[2592]!=4) throw new CryptographicException();
  return ECDsa.Create(new ECParameters {Curve=ECCurve.NamedCurves.nistP384,Q=new ECPoint {X=pub[2593..2641],Y=pub[2641..]}});
 }
 internal static void Verify(byte[] cose,byte[] message,byte[] signature) {
  try {
   if(signature.Length<4635 || signature.Length>4731) throw new CryptographicException();
   byte[] pub=CBORObject.DecodeFromBytes(cose)[CBORObject.FromObject(-1)].GetByteString();
   byte[] rep=Encoding.ASCII.GetBytes("CompositeAlgorithmSignatures2025").Concat(Label).Append((byte)0).Concat(SHA512.HashData(message)).ToArray();
   var pq=new MLDsaSigner(MLDsaParameters.ml_dsa_87,false);
   pq.Init(false,new ParametersWithContext(MLDsaPublicKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_87,pub[..2592]),Label));pq.BlockUpdate(rep,0,rep.Length);
   using var ec=PublicKey(pub);
   if(!pq.VerifySignature(signature[..4627]) || !ec.VerifyData(rep,signature[4627..],HashAlgorithmName.SHA384,DSASignatureFormat.Rfc3279DerSequence)) throw new CryptographicException();
  } catch {throw new WebAuthnException("signature_invalid");}
 }
}
