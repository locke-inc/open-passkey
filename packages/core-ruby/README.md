# Open Passkey Ruby core

WebAuthn registration and assertion verification.

## Extended algorithm policy

ES384 (P-384), RS256 (RSA-2048 compatibility through RSA-8192), and experimental SLH-DSA-SHA2-128s verification are supported alongside ML-DSA-87/65 and ES256. SLH uses private `-65537` and requires trusted opt-in for registration and authentication; no standard COSE assignment exists yet. See [algorithm policy](../../docs/ALGORITHM_POLICY.md).

Pure SLH verification requires liboqs 0.16.0 with `SLH_DSA_PURE_SHA2_128S`; older SPHINCS+ backends are not accepted. Pass `experimental_slh_dsa: true` only from trusted verifier configuration.
