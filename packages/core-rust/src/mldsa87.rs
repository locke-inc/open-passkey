use fips204::ml_dsa_87;
use fips204::traits::{SerDes, Verifier};
use sha2::{Digest, Sha256};

use crate::types::WebAuthnError;

/// Expected ML-DSA-87 public key size in bytes.
pub const MLDSA87_PUBLIC_KEY_SIZE: usize = 2592;

/// Expected ML-DSA-87 signature size in bytes.
pub const MLDSA87_SIGNATURE_SIZE: usize = 4627;

/// Verify an ML-DSA-87 detached signature.
///
/// ML-DSA signs the message directly (no additional hashing).
/// Verification data = authData || SHA256(clientDataJSON).
pub fn verify_mldsa87(
    public_key_bytes: &[u8],
    auth_data: &[u8],
    client_data_json_raw: &[u8],
    signature_bytes: &[u8],
) -> Result<(), WebAuthnError> {
    if public_key_bytes.len() != MLDSA87_PUBLIC_KEY_SIZE {
        return Err(WebAuthnError::SignatureInvalid);
    }

    let pk_array: [u8; 2592] = public_key_bytes
        .try_into()
        .map_err(|_| WebAuthnError::SignatureInvalid)?;
    let pk = ml_dsa_87::PublicKey::try_from_bytes(pk_array)
        .map_err(|_| WebAuthnError::SignatureInvalid)?;

    let sig_array: [u8; 4627] = signature_bytes
        .try_into()
        .map_err(|_| WebAuthnError::SignatureInvalid)?;

    // Verification data = authData || SHA256(clientDataJSON)
    let client_data_hash = Sha256::digest(client_data_json_raw);
    let mut verification_data = Vec::with_capacity(auth_data.len() + 32);
    verification_data.extend_from_slice(auth_data);
    verification_data.extend_from_slice(&client_data_hash);

    if pk.verify(&verification_data, &sig_array, &[]) {
        Ok(())
    } else {
        Err(WebAuthnError::SignatureInvalid)
    }
}
