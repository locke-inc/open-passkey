"""Strict public key profiles; legacy exceptions require stored provenance."""
import cbor2
from cryptography.hazmat.primitives.asymmetric import ec
from .errors import UnsupportedAlgorithmError


def validate_public_key(data: bytes, legacy_credential_format: str | None = None, experimental_slh_dsa: bool = False) -> None:
    key = cbor2.loads(data)
    if not isinstance(key, dict):
        raise UnsupportedAlgorithmError()
    kty, alg, pub = key.get(1), key.get(3), key.get(-1)
    if legacy_credential_format is not None:
        profiles = {'open-passkey-mldsa65-v0': (8, -49, 1952),
                    'open-passkey-composite-v0': (9, -52, 2017)}
        profile = profiles.get(legacy_credential_format)
        if profile is None or (kty, alg) != profile[:2] or not isinstance(pub, bytes) or len(pub) != profile[2] or -2 in key:
            raise UnsupportedAlgorithmError()
        return
    if kty == 7 and alg == -65538 and isinstance(pub, bytes) and len(pub) == 2689 and -2 not in key:
        try:
            ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), pub[2592:])
            return
        except ValueError:
            raise UnsupportedAlgorithmError()
    if kty == 7 and alg in (-49, -50) and isinstance(pub, bytes) and len(pub) == {-49: 1952, -50: 2592}[alg] and -2 not in key:
        return
    if (kty, alg) == (3, -257):
        from .rs256 import valid_rsa
        if valid_rsa(key):
            return
    if experimental_slh_dsa and kty == 7 and alg == -65537 and isinstance(pub, bytes) and len(pub) == 32 and -2 not in key:
        return
    if (kty, alg, key.get(-1)) in ((2, -7, 1), (2, -35, 2)):
        size, curve = (48, ec.SECP384R1()) if alg == -35 else (32, ec.SECP256R1())
        x, y = key.get(-2), key.get(-3)
        if isinstance(x, bytes) and isinstance(y, bytes) and len(x) == len(y) == size and -4 not in key:
            try:
                ec.EllipticCurvePublicKey.from_encoded_point(curve, b'\x04' + x + y)
                return
            except ValueError:
                pass
    raise UnsupportedAlgorithmError()


def validate_registration_key(data: bytes, experimental_slh_dsa: bool = False) -> None:
    validate_public_key(data, experimental_slh_dsa=experimental_slh_dsa)
    key = cbor2.loads(data)
    labels = {1, 3, -1} if key[3] in (-49, -50, -65537, -65538) else ({1, 3, -1, -2} if key[3] == -257 else {1, 3, -1, -2, -3})
    if set(key) != labels or cbor2.dumps(key, canonical=True) != data:
        raise UnsupportedAlgorithmError()
