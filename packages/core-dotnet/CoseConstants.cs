namespace OpenPasskey.Core;

public static class CoseConstants
{
    // Algorithm identifiers
    public const int AlgES256 = -7;
    public const int AlgES384 = -35;
    public const int AlgRS256 = -257;
    // Private-use, not assigned by IANA.
    public const int AlgExperimentalSlhDsaSha2128s = -65537;
    public const int SlhDsaPubKeySize = 32;
    public const int AlgMLDSA65 = -49;
    public const int AlgMLDSA87 = -50;
    public const int AlgExperimentalMLDSA87ES384 = -65538;
    public const int AlgCompositeMLDSA65ES256 = -52;

    // Key type identifiers
    public const int KtyEC2 = 2;
    public const int KtyMLDSA = 7;
    public const int KtyComposite = 9;

    // ML-DSA-65 public key size (FIPS 204)
    public const int MLDSA65PubKeySize = 1952;
    public const int MLDSA87PubKeySize = 2592;

    // Uncompressed EC P-256 point: 0x04 || x(32) || y(32)
    public const int ECDSAUncompressedSize = 65;
}
