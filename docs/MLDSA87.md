# ML-DSA-87 WebAuthn integration

This change adds the FIPS 204 ML-DSA-87 algorithm to Open Passkey. It does not
establish FIPS 140-3 module validation, NSA product approval, native authenticator
availability, or post-quantum security of every transport and recovery mechanism.

## Protocol contract

- COSE algorithm `-50`; asymmetric key-pair type `7` (AKP), as specified by
  [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html).
- Credential public key: canonical CBOR `{1: 7, 3: -50, -1: publicKeyBytes}` with
  exactly 2592 public-key bytes. New registrations reject optional, duplicate,
  noncanonical, private, mismatched-parameter, and historical key encodings.
- Sign the WebAuthn verification message
  `authenticatorData || SHA256(clientDataJSON)` using **pure ML-DSA-87 with an
  empty context**. Return the raw 4627-byte signature. The WebAuthn client-data
  hash is part of the message; do not prehash that entire message or substitute
  HashML-DSA, a legacy Dilithium algorithm, DER, or a composite wrapper.
- Server registration options prefer `-50`, then `-35` (P-384), `-257` (RSA),
  and `-7` (ES256). Explicit experimental SLH opt-in inserts private `-65537`
  after `-50`. ML-DSA-65 remains supported for existing credentials. This preserves classical compatibility; it does not require PQ for
  every login. Never relabel an existing ES256/65 key as 87.

## Software authenticator integration

The TypeScript software authenticator supports ML-DSA-87, ML-DSA-65, and ES256 creation and
assertions. It chooses the first supported algorithm in the caller's preference
list. An ES256-only caller continues to receive ES256; a caller offering only an
unsupported algorithm receives an error.

New credentials record their `algorithm`. ML-DSA-87 credentials carry a secret
32-byte `privateKeySeed`; the legacy `privateKeyPkcs8` and `publicKeySpki` fields
are empty for that algorithm. Consumers must encrypt and persist the seed and
algorithm along with the credential public key. Never log the seed, put it in a
page-world response, or treat it as an EC PKCS#8 blob. Historical credentials
without an algorithm discriminator remain ES256. Assertion processing checks the
algorithm, key encoding, and private-key representation rather than guessing from
byte lengths. Browser integrations must update their serialization before
advertising support.

User presence, user verification, backup state, RP/origin checks, and cancellation
remain independent requirements. Selecting ML-DSA does not authorize a ceremony
or make an on-page approval UI trustworthy. This authenticator accepts explicit
ceremony facts; an integration must obtain them from its actual trusted approval
and verification boundary.

## Compatibility and rollout

Publish core libraries and their server bindings together using the coordinated
release procedure in [the release contract](SECURITY_ROLLOUT_2026_12.md). Current
version manifests are not a published ML-DSA-87 release: an old registry core
cannot verify the new server's offers. Source CI explicitly links the freshly
built core into the TypeScript server; package publication must update consumer
version bounds and verify actual packed artifacts. This PR neither publishes
packages nor deploys consumers.

Existing credentials retain their algorithm and continue to authenticate. The
legacy `open-passkey-mldsa65-v0` annotation applies only to the original 65
encoding; it never enables an 87 key. Unknown formats fail closed.

The RP and authenticator must both support 87. Library verifier support cannot
force a browser, OS provider, or unrelated website to support it. Services that
need a PQ-only policy must restrict their registration offers and enforce the
accepted algorithm on the server; the compatibility defaults do not make that
claim. Verify a replacement credential's login and recovery before retiring an
old credential. PRF output is credential-specific, so data protected by the old
credential's PRF may require authenticated migration. This change does not alter
the PRF vault scheme; see [PRF security boundaries](PRF_SECURITY.md).

## Evidence and assurance boundary

Independent Noble-generated public fixtures are checked by the Go/CIRCL
implementation and the language verifiers. Fixtures include malformed keys,
parameter confusion, context mismatch, truncated or modified signatures, and
registration canonical encoding. The reference RP also verifies software-produced
87 registrations and assertions through the separate core verifier.

These are implementation and interoperability checks, not certification. Formal
algorithm validation uses NIST CAVP/ACVTS through an accredited lab; FIPS 140-3
module validation additionally covers the defined module and operating
environment. NSA CNSA 2.0 selects ML-DSA-87, but algorithm selection alone does not
establish an approved solution. Sources:
[FIPS 204](https://csrc.nist.gov/pubs/fips/204/final),
[CAVP](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program),
[CNSA guidance](https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/).

Current extended policy: [algorithm order, private SLH profile and RSA compatibility](ALGORITHM_POLICY.md).
