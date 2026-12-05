# Algorithm policy and experimental composite/SLH profiles

## Registration order

Default offers in every shared server binding (private hybrid first):

1. Experimental ML-DSA-87-ES384 (`-65538`, RFC10073 combiner / pinned JOSE-COSE draft-07 serialization).
2. ML-DSA-87 (`-50`, FIPS 204 / RFC 9964).
3. ES384 (`-35`, ECDSA P-384 / SHA-384).
4. RS256 (`-257`, RSA PKCS#1 v1.5 / SHA-256).
5. ES256 (`-7`, ECDSA P-256 / SHA-256), the last compatibility fallback.

Hybrid has no enable flag. Unsupported authenticators negotiate the next supported
algorithm; malformed hybrid credentials or failed components are always rejected.
See [the full versioned hybrid contract](COMPOSITE87.md).

Setting the **trusted server configuration** `experimentalSlhDsa: true` inserts
experimental SLH-DSA-SHA2-128s immediately after ML-DSA-87:
`[-65538, -50, -65537, -35, -257, -7]`. Go calls the option `ExperimentalSLHDSA`;
Python/Ruby/Rust use `experimental_slh_dsa`; .NET uses `ExperimentalSlhDsa`.
The producer's create/assert inputs require the matching explicit opt-in.
Request JSON cannot turn this configuration on. Defaults reject the private
SLH public key at enrollment and reject its assertions even if a key is stored.

ML-DSA-65 remains supported for existing credentials and explicit producer
requests, but is no longer included in the default registration offer. Existing
credentials retain their algorithms; no record is relabeled or silently upgraded.

These are compatibility defaults, not a PQ-only authentication policy. An
application accepting classical credentials or classical recovery methods must
not claim that every login is post-quantum. Preferences do not combine signatures.

## Why SLH-DSA is experimental

As checked on 2026-12-04, the [IANA COSE algorithm registry](https://www.iana.org/assignments/cose/cose.xhtml)
has no assigned SLH-DSA identifier. [draft-ietf-cose-sphincs-plus-11](https://datatracker.ietf.org/doc/draft-ietf-cose-sphincs-plus/)
requests `-51` and `-52` for SHA2-128s and SHAKE-128s. Those are placeholders;
the current registry assigns them to **ESP384** and **ESP512**. Never interpret
those numbers as SLH-DSA. They also must not activate any historical composite
migration exception.

Open Passkey's experimental profile uses **private-use `-65537`**, in the
registry's explicitly reserved range below `-65536`. This is a local protocol
choice, **not an IANA assignment, draft identifier, or claim of interoperability**.
It is disabled by default. Both endpoints must deliberately agree on this exact
profile; unrelated systems can use the same private number differently.

Profile `open-passkey-slh-dsa-sha2-128s-v0`:

- FIPS 205 **pure SLH-DSA-SHA2-128s**, empty context; not HashSLH-DSA or old SPHINCS+.
- AKP COSE public key `{1: 7, 3: -65537, -1: publicKeyBytes}`; public key 32 bytes.
- Raw signature 7,856 bytes over `authenticatorData || SHA256(clientDataJSON)`.
  Libraries supply the FIPS 205 pure-message framing; callers must not add a
  second framing prefix or prehash the entire WebAuthn message.
- New public credential keys contain only required fields in canonical CBOR.
- The TypeScript producer persists an explicit algorithm plus a secret 48-byte
  SLH key-generation seed. Encrypt it as signing material; never send it to the
  webpage or reinterpret it as the 32-byte ML-DSA seed or PKCS#8 bytes.
- Algorithm, key type, parameter set, seed/public-key match, signature length,
  context and trusted opt-in are checked. Packed self-attestation binds its
  algorithm to the credential algorithm.

SHA2-128s supplies hash-based diversity from lattice-based ML-DSA. It is NIST
security category 1, **not** category 5 like ML-DSA-87. Its small public key does
not imply a small signature or fast signing. Benchmark real extension ceremonies
before enabling it. The crypto implementations are reused from established
libraries; this does not establish FIPS 140-3 module validation or product approval.

The software is ready for controlled interoperability testing while assignment
progresses. When a final profile/identifier is adopted, treat it as a distinct
credential format: preserve original bytes, verify the published contract, and
re-enroll/migrate credentials explicitly. Never rewrite the algorithm number of
an enrolled private-use credential.

## Verification backends

Go reuses CIRCL's SLH-DSA; TypeScript uses Noble; Java/.NET use Bouncy Castle;
Rust uses the `fips205` crate. Python/PHP/Ruby require **liboqs 0.16.0** with
`SLH_DSA_PURE_SHA2_128S`; Python requires **liboqs-python >=0.16.0.2**. CI pins the
native release commit. Missing optional backend support produces an explicit
error rather than silently substituting pre-standard SPHINCS+ or another
algorithm. Shared fixtures exercise the same pure FIPS 205 signatures across all
eight language cores, including context and packed-attestation mismatch rejection.

## Existing initiatives and identifier choices

- [COSE working-group implementation request (2024)](https://mailarchive.ietf.org/arch/msg/cose/yRVtFDEsaNHwLMR8AIGWrTCVQx8/)
  asks for ML-DSA and SLH-DSA implementations for real examples.
- The [WG example generator](https://github.com/cose-wg/draft-ietf-cose-sphincs-plus/blob/main/examples/main.go)
  cross-checks CIRCL with Trail of Bits; its SHA2-128s and SHAKE-128s examples use
  draft `-51` and `-52`. Its SHA2-128f example uses `-53`, another value now
  assigned elsewhere (Ed448). These examples are not safe registry assignments.
- [IETF 125 prototype report](https://datatracker.ietf.org/meeting/125/materials/slides-125-cose-draft-ietf-cose-falcon-and-draft-ietf-cose-sphincs-plus-00)
  describes a t_cose PQ branch implementing SLH-DSA/FN-DSA and ML-DSA.
- The draft's [shepherd report](https://datatracker.ietf.org/doc/draft-ietf-cose-sphincs-plus/history/)
  points to test-vector software; it does not establish broad deployed passkey
  provider support. The draft's current IANA review must be resolved before
  public interoperability can rely on a final number.

## Classical compatibility and RSA key sizes

ES384 binds `alg=-35` to P-384 (`crv=2`) and SHA-384. WebAuthn deployments still
use this identifier; RFC 9864 also defines the fully specified ESP384 (`-51`).
This library does not interpret ESP384 as SLH-DSA. P-384 offers greater classical
strength than P-256; both remain vulnerable to sufficiently capable quantum
computers and neither is a hedge against a fundamental discrete-log breakthrough.

RS256 specifies the signature construction and SHA-256, **not** an RSA key size.
The TypeScript software authenticator generates **4096-bit** RSA with exponent
65537. Verifiers keep **2048-bit** credentials working for backward compatibility,
accept 2048–8192-bit moduli, and reject malformed keys, private parameters and
unsupported sizes. Existing RSA-2048 records are not rewritten or disabled by a
preference change. Applications may separately impose a stronger enrollment
policy; default compatibility does not certify old credentials as PQ-safe.

RSA is offered before ES256 as requested for compatibility. It is not a
post-quantum fallback. Public key and exponent byte strings use minimal unsigned
encoding. ECDSA assertions use DER; RSA signatures are raw modulus-sized bytes.
