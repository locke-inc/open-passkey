use crate::types::WebAuthnError;
use sha2::{Digest, Sha256};

pub(crate) fn webauthn_message(auth_data: &[u8], client_data: &[u8]) -> Vec<u8> {
    let mut message = auth_data.to_vec();
    message.extend_from_slice(&Sha256::digest(client_data));
    message
}

pub(crate) fn p384_key(x: &[u8], y: &[u8]) -> Result<p384::ecdsa::VerifyingKey, WebAuthnError> {
    if x.len() != 48 || y.len() != 48 {
        return Err(WebAuthnError::UnsupportedCoseAlgorithm);
    }
    let mut point = vec![4];
    point.extend_from_slice(x);
    point.extend_from_slice(y);
    p384::ecdsa::VerifyingKey::from_sec1_bytes(&point)
        .map_err(|_| WebAuthnError::UnsupportedCoseAlgorithm)
}

pub(crate) fn rsa_key(n: &[u8], e: &[u8]) -> Result<rsa::RsaPublicKey, WebAuthnError> {
    use rsa::traits::PublicKeyParts;
    if n.len() < 256
        || n.len() > 1024
        || e.is_empty()
        || e.len() > 4
        || n[0] == 0
        || e[0] == 0
        || n[n.len() - 1] & 1 == 0
    {
        return Err(WebAuthnError::UnsupportedCoseAlgorithm);
    }
    let exponent = e.iter().fold(0u64, |v, b| (v << 8) | u64::from(*b));
    if exponent < 3 || exponent > 0x7fff_ffff || exponent & 1 == 0 {
        return Err(WebAuthnError::UnsupportedCoseAlgorithm);
    }
    let key = rsa::RsaPublicKey::new_with_max_size(
        rsa::BigUint::from_bytes_be(n),
        rsa::BigUint::from_bytes_be(e),
        8192,
    )
    .map_err(|_| WebAuthnError::UnsupportedCoseAlgorithm)?;
    if key.n().bits() < 2048 || key.n().bits() > 8192 {
        return Err(WebAuthnError::UnsupportedCoseAlgorithm);
    }
    Ok(key)
}

pub(crate) fn verify_es384(
    x: &[u8],
    y: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), WebAuthnError> {
    use p384::ecdsa::signature::Verifier;
    let key = p384_key(x, y)?;
    let sig =
        p384::ecdsa::Signature::from_der(signature).map_err(|_| WebAuthnError::SignatureInvalid)?;
    key.verify(message, &sig)
        .map_err(|_| WebAuthnError::SignatureInvalid)
}

pub(crate) fn verify_rs256(
    n: &[u8],
    e: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), WebAuthnError> {
    use rsa::signature::Verifier;
    let key = rsa::pkcs1v15::VerifyingKey::<Sha256>::new(rsa_key(n, e)?);
    let sig = rsa::pkcs1v15::Signature::try_from(signature)
        .map_err(|_| WebAuthnError::SignatureInvalid)?;
    key.verify(message, &sig)
        .map_err(|_| WebAuthnError::SignatureInvalid)
}

pub(crate) fn verify_experimental_slhdsa(
    public: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), WebAuthnError> {
    use fips205::{
        slh_dsa_sha2_128s,
        traits::{SerDes, Verifier},
    };
    let public: [u8; 32] = public
        .try_into()
        .map_err(|_| WebAuthnError::UnsupportedCoseAlgorithm)?;
    let sig: [u8; 7856] = signature
        .try_into()
        .map_err(|_| WebAuthnError::SignatureInvalid)?;
    let key = slh_dsa_sha2_128s::PublicKey::try_from_bytes(public)
        .map_err(|_| WebAuthnError::UnsupportedCoseAlgorithm)?;
    if key.verify(message, &sig, &[]) {
        Ok(())
    } else {
        Err(WebAuthnError::SignatureInvalid)
    }
}
