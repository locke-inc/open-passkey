"""Derive format-policy fixtures from the public Noble key and existing ceremony.

Requires cbor2 (a core-py dependency). None attestation does not prove possession.
Run with --check to verify the checked-in fixture without changing it.
"""
import base64
import copy
import json
from pathlib import Path
import sys

import cbor2

root = Path(__file__).resolve().parents[1]
vectors = root / "spec" / "vectors"


def decode(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def encode(value):
    return base64.urlsafe_b64encode(value).decode().rstrip("=")


source = json.loads((vectors / "registration.json").read_text())["vectors"][0]
pq = json.loads((vectors / "mldsa87_authentication.json").read_text())
key = cbor2.loads(decode(pq["vectors"][0]["input"]["storedPublicKeyCose"]))
cases = []
profiles = [
    ("valid_standard_mldsa87_registration", key, False, True),
    ("valid_standard_mldsa87_registration_with_prf", key, True, True),
    ("reject_legacy_mldsa87_registration", {**key, 1: 8}, False, False),
    ("reject_private_mldsa87_registration", {**key, -2: b"private"}, False, False),
    ("reject_extra_mldsa87_registration", {**key, 2: b"kid"}, False, False),
    ("reject_noncanonical_mldsa87_registration", key, False, False),
    ("reject_wrong_parameter_mldsa87_registration", {**key, -1: key[-1][:1952]}, False, False),
]
for name, fields, extensions, valid in profiles:
    case = copy.deepcopy(source)
    case["name"] = name
    case["description"] = "Standards COSE public key registration policy, including signed extension boundary."
    response = case["input"]["credential"]["response"]
    attestation = cbor2.loads(decode(response["attestationObject"]))
    auth = bytearray(attestation["authData"])
    offset = 55 + int.from_bytes(auth[53:55], "big")
    auth = auth[:offset]
    auth[32] = (auth[32] | 0x80) if extensions else (auth[32] & ~0x80)
    raw_key = cbor2.dumps(fields, canonical=True)
    if name == "reject_noncanonical_mldsa87_registration":
        raw_key = raw_key[:1] + b"\x18\x01" + raw_key[2:]
    extension_bytes = cbor2.dumps({"prf": {"enabled": True}}) if extensions else b""
    attestation = {"fmt": "none", "authData": bytes(auth) + raw_key + extension_bytes, "attStmt": {}}
    response["attestationObject"] = encode(cbor2.dumps(attestation, canonical=True))
    case["expected"] = {"success": valid}
    if valid:
        case["expected"]["publicKeyCose"] = encode(raw_key)
    else:
        case["expected"]["error"] = "unsupported_cose_algorithm"
    cases.append(case)

result = {
    "description": "RFC9964 AKP registration encoding and signed extension boundary regression vectors. Derived from public independent ML-DSA key fixture; none attestation does not prove key possession.",
    "vectors": cases,
}
output = json.dumps(result, indent=2) + "\n"
target = vectors / "mldsa87_registration.json"
if "--check" in sys.argv:
    if target.read_text() != output:
        raise SystemExit("ML-DSA registration fixture is stale")
else:
    target.write_text(output)
print(f"Verified {len(cases)} ML-DSA registration vectors")
