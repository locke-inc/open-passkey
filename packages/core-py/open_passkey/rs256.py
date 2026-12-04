"""RS256 compatibility verification with a strict 2048..8192-bit key policy."""
import cbor2
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from .errors import SignatureInvalidError, UnsupportedAlgorithmError

def valid_rsa(key):
    n, e = key.get(-1), key.get(-2)
    if not isinstance(n, bytes) or not isinstance(e, bytes) or not 256 <= len(n) <= 1024 or not 1 <= len(e) <= 4 or n[0] == 0 or e[0] == 0 or any(isinstance(label,int) and label <= -3 for label in key):
        return False
    modulus, exponent = int.from_bytes(n,"big"), int.from_bytes(e,"big")
    return 2048 <= modulus.bit_length() <= 8192 and modulus % 2 == 1 and 3 <= exponent <= 2147483647 and exponent % 2 == 1

def verify_rs256_signature(key_bytes, auth_data, client_hash, signature):
    key = cbor2.loads(key_bytes)
    if (key.get(1),key.get(3)) != (3,-257) or not valid_rsa(key):
        raise UnsupportedAlgorithmError()
    public = rsa.RSAPublicNumbers(int.from_bytes(key[-2],"big"),int.from_bytes(key[-1],"big")).public_key()
    try:
        public.verify(signature,auth_data+client_hash,padding.PKCS1v15(),hashes.SHA256())
    except (InvalidSignature,ValueError):
        raise SignatureInvalidError()
