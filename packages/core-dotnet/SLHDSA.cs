using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using PeterO.Cbor;

namespace OpenPasskey.Core;

internal static class SLHDSA
{
    public static void Verify(byte[] coseKeyBytes, byte[] verifyData, byte[] signature)
    {
        CBORObject coseKey = CBORObject.DecodeFromBytes(coseKeyBytes);
        int kty = coseKey[CBORObject.FromObject(1)].AsInt32();
        int alg = coseKey[CBORObject.FromObject(3)].AsInt32();

        if (kty != CoseConstants.KtyMLDSA || alg != CoseConstants.AlgExperimentalSlhDsaSha2128s || coseKey.ContainsKey(CBORObject.FromObject(-2)))
            throw new WebAuthnException("unsupported_cose_algorithm");

        byte[] pub = coseKey[CBORObject.FromObject(-1)].GetByteString();

        VerifyWithRawKey(pub, verifyData, signature);
    }

    public static void VerifyWithRawKey(byte[] rawPubKeyBytes, byte[] verifyData, byte[] signature)
    {
        if (rawPubKeyBytes.Length != CoseConstants.SlhDsaPubKeySize || signature.Length != 7856)
            throw new WebAuthnException("signature_invalid");
        var pubKeyParams = SlhDsaPublicKeyParameters.FromEncoding(SlhDsaParameters.slh_dsa_sha2_128s, rawPubKeyBytes);
        var signer = new SlhDsaSigner(SlhDsaParameters.slh_dsa_sha2_128s, false);
        signer.Init(false, pubKeyParams);
        signer.BlockUpdate(verifyData, 0, verifyData.Length);
        bool valid = signer.VerifySignature(signature);

        if (!valid)
            throw new WebAuthnException("signature_invalid");
    }
}
