"""Private-use -65538 composite: RFC10073 combiner and draft-07 serialization."""
import hashlib
import cbor2
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
from .mldsa65 import _get_oqs
from .errors import SignatureInvalidError
LABEL = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512"
def verify_composite87_signature(cose, auth_data, client_hash, signature):
    pub = cbor2.loads(cose)[-1]
    if not 4635 <= len(signature) <= 4731:
        raise SignatureInvalidError()
    representative = b"CompositeAlgorithmSignatures2025" + LABEL + b"\x00" + hashlib.sha512(auth_data + client_hash).digest()
    with _get_oqs().Signature("ML-DSA-87") as verifier:
        if not verifier.verify_with_ctx_str(representative, signature[:4627], LABEL, pub[:2592]):
            raise SignatureInvalidError()
    try:
        key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), pub[2592:])
        key.verify(signature[4627:], representative, ec.ECDSA(hashes.SHA384()))
    except (ValueError, InvalidSignature):
        raise SignatureInvalidError()
