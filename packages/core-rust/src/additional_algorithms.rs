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

pub(crate) fn rsa_key(n: &[u8], e: &[u8]) -> Result<rsa::PublicKey, WebAuthnError> {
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
    rsa::PublicKey::new_with_size_limits(
        rsa::BoxedUint::from_be_slice_vartime(n),
        rsa::BoxedUint::from_be_slice_vartime(e),
        2048..=8192,
    )
    .map_err(|_| WebAuthnError::UnsupportedCoseAlgorithm)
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
    let key = rsa::pkcs1v15::VerifyingKey::<rsa::sha2::Sha256>::new(rsa_key(n, e)?);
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

/// RFC10073 combiner, fixed ML-DSA context; no fallback after a component fails.
pub(crate) fn verify_composite87(
    public: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), WebAuthnError> {
    use fips204::{
        ml_dsa_87,
        traits::{SerDes, Verifier},
    };
    use sha2::Sha512;
    if public.len() != 2689 || signature.len() < 4635 || signature.len() > 4731 {
        return Err(WebAuthnError::SignatureInvalid);
    }
    let label = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";
    let mut representative = b"CompositeAlgorithmSignatures2025".to_vec();
    representative.extend_from_slice(label);
    representative.push(0);
    representative.extend_from_slice(&Sha512::digest(message));
    let pk = ml_dsa_87::PublicKey::try_from_bytes(
        public[..2592]
            .try_into()
            .map_err(|_| WebAuthnError::SignatureInvalid)?,
    )
    .map_err(|_| WebAuthnError::SignatureInvalid)?;
    let sig: [u8; 4627] = signature[..4627]
        .try_into()
        .map_err(|_| WebAuthnError::SignatureInvalid)?;
    if !pk.verify(&representative, &sig, label) {
        return Err(WebAuthnError::SignatureInvalid);
    }
    verify_es384(
        &public[2593..2641],
        &public[2641..],
        &representative,
        &signature[4627..],
    )
}
