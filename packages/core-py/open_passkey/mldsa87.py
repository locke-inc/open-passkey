"""Pure ML-DSA-87 (FIPS 204), empty-context WebAuthn verification."""

import cbor2

from .cose import COSE_ALG_MLDSA87, COSE_KTY_MLDSA
from .errors import SignatureInvalidError, UnsupportedAlgorithmError
from .mldsa65 import _get_oqs

MLDSA87_PUBLIC_KEY_SIZE = 2592
MLDSA87_SIGNATURE_SIZE = 4627


def verify_mldsa87_signature(cose_key_bytes: bytes, auth_data_raw: bytes,
                             client_data_hash: bytes, sig_bytes: bytes) -> None:
    key = cbor2.loads(cose_key_bytes)
    pub = key.get(-1)
    if (key.get(1), key.get(3)) != (COSE_KTY_MLDSA, COSE_ALG_MLDSA87) or -2 in key or not isinstance(pub, bytes) or len(pub) != MLDSA87_PUBLIC_KEY_SIZE:
        raise UnsupportedAlgorithmError()
    if len(sig_bytes) != MLDSA87_SIGNATURE_SIZE:
        raise SignatureInvalidError()
    with _get_oqs().Signature("ML-DSA-87") as verifier:
        if not verifier.verify(auth_data_raw + client_data_hash, sig_bytes, pub):
            raise SignatureInvalidError()
