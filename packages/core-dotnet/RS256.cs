using System.Numerics;
using System.Security.Cryptography;
using PeterO.Cbor;
namespace OpenPasskey.Core;
internal static class RS256 {
    public static bool ValidKey(CBORObject key) {
        var n=key[CBORObject.FromObject(-1)]; var e=key[CBORObject.FromObject(-2)];
        if(n?.Type!=CBORType.ByteString || e?.Type!=CBORType.ByteString) return false;
        byte[] nb=n.GetByteString(), eb=e.GetByteString();
        if(nb.Length<256 || nb.Length>1024 || eb.Length<1 || eb.Length>4 || nb[0]==0 || eb[0]==0) return false;
        foreach(var label in key.Keys) if(label.Type==CBORType.Integer && label.AsInt32()<=-3) return false;
        var modulus=new BigInteger(nb,true,true); var exponent=new BigInteger(eb,true,true);
        return modulus.GetBitLength()>=2048 && modulus.GetBitLength()<=8192 && !modulus.IsEven && exponent>=3 && exponent<=2147483647 && !exponent.IsEven;
    }
    public static void Verify(byte[] keyBytes,byte[] message,byte[] signature) {
        var key=CBORObject.DecodeFromBytes(keyBytes);
        if(!ValidKey(key)) throw new WebAuthnException("unsupported_cose_algorithm");
        try {
            using var rsa=RSA.Create(new RSAParameters { Modulus=key[CBORObject.FromObject(-1)].GetByteString(), Exponent=key[CBORObject.FromObject(-2)].GetByteString() });
            if(!rsa.VerifyData(message,signature,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1)) throw new WebAuthnException("signature_invalid");
        } catch(CryptographicException) { throw new WebAuthnException("signature_invalid"); }
    }
}
