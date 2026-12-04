"""Experimental private-use SLH-DSA-SHA2-128s; pure FIPS 205, empty context."""
import cbor2
from .errors import SignatureInvalidError, UnsupportedAlgorithmError
from .mldsa65 import _get_oqs

def verify_slhdsa_signature(key_bytes, auth_data, client_hash, signature):
    key = cbor2.loads(key_bytes)
    pub = key.get(-1)
    if (key.get(1), key.get(3)) != (7, -65537) or -2 in key or not isinstance(pub, bytes) or len(pub) != 32:
        raise UnsupportedAlgorithmError()
    if len(signature) != 7856:
        raise SignatureInvalidError()
    # Never alias the pre-standard SPHINCS+ implementations: they have a different contract.
    oqs = _get_oqs()
    name = "SLH_DSA_PURE_SHA2_128S"
    if name not in oqs.get_enabled_sig_mechanisms():
        raise RuntimeError("SLH-DSA requires liboqs with pure FIPS 205 SLH_DSA_PURE_SHA2_128S support")
    with oqs.Signature(name) as verifier:
        if not verifier.verify(auth_data + client_hash, signature, pub):
            raise SignatureInvalidError()
