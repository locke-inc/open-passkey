"""ES384 (P-384/SHA-384), a classical compatibility algorithm."""
import cbor2
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from .errors import SignatureInvalidError, UnsupportedAlgorithmError

def verify_es384_signature(key_bytes, auth_data, client_hash, signature):
    key = cbor2.loads(key_bytes)
    if (key.get(1), key.get(3), key.get(-1)) != (2, -35, 2):
        raise UnsupportedAlgorithmError()
    try:
        public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), b"\x04" + key[-2] + key[-3])
        public.verify(signature, auth_data + client_hash, ec.ECDSA(hashes.SHA384()))
    except (InvalidSignature, ValueError):
        raise SignatureInvalidError()
