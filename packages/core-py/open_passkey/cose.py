"""COSE algorithm and key type constants."""

# COSE algorithm identifiers (IANA registry)
COSE_ALG_ES256 = -7
COSE_ALG_MLDSA65 = -49
COSE_ALG_MLDSA87 = -50
COSE_ALG_EXPERIMENTAL_MLDSA87_ES384 = -65538
COSE_ALG_COMPOSITE_MLDSA65_ES256 = -52

# COSE key type identifiers
COSE_KTY_EC2 = 2
COSE_KTY_MLDSA = 7
COSE_KTY_COMPOSITE = 9

COSE_ALG_ES384 = -35
# Private use, not assigned by IANA; trusted experimental opt-in is required.
COSE_ALG_EXPERIMENTAL_SLHDSA_SHA2_128S = -65537
