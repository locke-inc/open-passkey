/// COSE algorithm identifiers
pub const COSE_ALG_ES256: i128 = -7;
pub const COSE_ALG_ES384: i128 = -35;
pub const COSE_ALG_RS256: i128 = -257;
/// Private-use experimental profile; not an IANA assignment.
pub const COSE_ALG_EXPERIMENTAL_SLH_DSA_SHA2_128S: i128 = -65537;
pub const COSE_ALG_MLDSA65: i128 = -49;
pub const COSE_ALG_MLDSA87: i128 = -50;
pub const COSE_ALG_EXPERIMENTAL_MLDSA87_ES384: i128 = -65538;
pub const COSE_ALG_COMPOSITE_MLDSA65_ES256: i128 = -52;

/// COSE key type identifiers
pub const COSE_KTY_EC2: i128 = 2;
pub const COSE_KTY_MLDSA: i128 = 7;
pub const COSE_KTY_COMPOSITE: i128 = 9;

/// COSE key labels
pub const COSE_KEY_KTY: i128 = 1;
pub const COSE_KEY_ALG: i128 = 3;
pub const COSE_KEY_X: i128 = -2;
pub const COSE_KEY_Y: i128 = -3;
pub const COSE_KEY_PUB: i128 = -1;
