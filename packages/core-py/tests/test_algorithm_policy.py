"""Registration rejects legacy/private keys even with fmt=none."""
import cbor2
import pytest
from open_passkey import verify_registration
from open_passkey.errors import UnsupportedAlgorithmError
from open_passkey.base64url import base64url_decode, base64url_encode
from .test_vectors import load_vectors

@pytest.mark.parametrize('key', [
    {1: 8, 3: -49, -1: bytes(1952)},
    {1: 9, 3: -52, -1: bytes(2017)},
    {1: 7, 3: -49, -1: bytes(1952), -2: b'private'},
    {1: 7, 3: -49, -1: bytes(1951)},
])
def test_registration_rejects_nonstandard_public_key(key):
    inp = load_vectors('registration.json')[0]['input']
    response = inp['credential']['response']
    att = cbor2.loads(base64url_decode(response['attestationObject']))
    auth = att['authData']
    key_offset = 55 + int.from_bytes(auth[53:55], 'big')
    att['fmt'] = 'none'
    att['attStmt'] = {}
    att['authData'] = auth[:key_offset] + cbor2.dumps(key)
    with pytest.raises(UnsupportedAlgorithmError):
        verify_registration(rp_id=inp['rpId'], expected_challenge=inp['expectedChallenge'],
            expected_origin=inp['expectedOrigin'], client_data_json=response['clientDataJSON'],
            attestation_object=base64url_encode(cbor2.dumps(att)))


@pytest.mark.parametrize("legacy", ["open-passkey-mldsa65-v0", "open-passkey-composite-v0"])
def test_mldsa87_has_no_legacy_exception(legacy):
    from open_passkey.key_policy import validate_public_key
    key = base64url_decode(load_vectors("mldsa87_authentication.json")[0]["input"]["storedPublicKeyCose"])
    validate_public_key(key)
    with pytest.raises(UnsupportedAlgorithmError):
        validate_public_key(key, legacy)
