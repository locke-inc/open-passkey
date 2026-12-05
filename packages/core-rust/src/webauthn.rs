use ciborium::Value;

use crate::additional_algorithms;
use crate::authdata;
use crate::base64url;
use crate::clientdata;
use crate::composite;
use crate::cose;
use crate::es256;
use crate::mldsa65;
use crate::mldsa87;
use crate::packed;
use crate::types::{
    AuthenticationInput, AuthenticationResult, RegistrationInput, RegistrationResult, WebAuthnError,
};

/// Helper to get a value from a COSE key CBOR map by integer key.
fn get_cose_int_value(map: &[(Value, Value)], key: i128) -> Option<i128> {
    map.iter()
        .find(|(k, _)| matches!(k, Value::Integer(i) if i128::from(*i) == key))
        .and_then(|(_, v)| match v {
            Value::Integer(i) => Some(i128::from(*i)),
            _ => None,
        })
}

fn get_cose_bytes(map: &[(Value, Value)], key: i128) -> Option<Vec<u8>> {
    map.iter()
        .find(|(k, _)| matches!(k, Value::Integer(i) if i128::from(*i) == key))
        .and_then(|(_, v)| match v {
            Value::Bytes(b) => Some(b.clone()),
            _ => None,
        })
}

// Legacy selection must come from audited stored credential provenance.
fn validate_public_key(
    map: &[(Value, Value)],
    legacy_format: Option<&str>,
    experimental_slh_dsa: bool,
) -> Result<(), WebAuthnError> {
    // Never let a duplicate integer label select a different key view.
    let mut labels = std::collections::HashSet::new();
    for (key, _) in map {
        if let Value::Integer(label) = key {
            if !labels.insert(i128::from(*label)) {
                return Err(WebAuthnError::UnsupportedCoseAlgorithm);
            }
        }
    }
    let kty = get_cose_int_value(map, 1);
    let alg = get_cose_int_value(map, 3);
    let pub_key = get_cose_bytes(map, -1);
    let has = |label| {
        map.iter()
            .any(|(k, _)| matches!(k, Value::Integer(i) if i128::from(*i) == label))
    };
    let valid = if let Some(format) = legacy_format {
        let profile = match format {
            "open-passkey-mldsa65-v0" => Some((8, -49, 1952)),
            "open-passkey-composite-v0" => Some((9, -52, 2017)),
            _ => None,
        };
        profile.map_or(false, |(t, a, n)| {
            kty == Some(t)
                && alg == Some(a)
                && pub_key.as_ref().map_or(false, |p| p.len() == n)
                && !has(-2)
        })
    } else if kty == Some(7) && matches!(alg, Some(-49) | Some(-50)) {
        let size = if alg == Some(-50) { 2592 } else { 1952 };
        pub_key.as_ref().map_or(false, |p| p.len() == size) && !has(-2)
    } else if kty == Some(7) && alg == Some(-65538) {
        if let Some(ref p) = pub_key {
            p.len() == 2689
                && p[2592] == 4
                && !has(-2)
                && additional_algorithms::p384_key(&p[2593..2641], &p[2641..]).is_ok()
        } else {
            false
        }
    } else if kty == Some(7) && alg == Some(-65537) {
        experimental_slh_dsa && pub_key.as_ref().map_or(false, |p| p.len() == 32) && !has(-2)
    } else if kty == Some(3) && alg == Some(-257) {
        let n = get_cose_bytes(map, -1).ok_or(WebAuthnError::UnsupportedCoseAlgorithm)?;
        let e = get_cose_bytes(map, -2).ok_or(WebAuthnError::UnsupportedCoseAlgorithm)?;
        additional_algorithms::rsa_key(&n, &e)?;
        !labels.iter().any(|label| *label <= -3)
    } else if kty == Some(2)
        && alg == Some(-35)
        && get_cose_int_value(map, -1) == Some(2)
        && !has(-4)
    {
        let x = get_cose_bytes(map, -2).ok_or(WebAuthnError::UnsupportedCoseAlgorithm)?;
        let y = get_cose_bytes(map, -3).ok_or(WebAuthnError::UnsupportedCoseAlgorithm)?;
        additional_algorithms::p384_key(&x, &y)?;
        true
    } else {
        kty == Some(2)
            && alg == Some(-7)
            && get_cose_int_value(map, -1) == Some(1)
            && get_cose_bytes(map, -2).map_or(false, |p| p.len() == 32)
            && get_cose_bytes(map, -3).map_or(false, |p| p.len() == 32)
            && !has(-4)
    };
    if valid {
        Ok(())
    } else {
        Err(WebAuthnError::UnsupportedCoseAlgorithm)
    }
}

fn validate_registration_key(
    data: &[u8],
    map: &[(Value, Value)],
    experimental_slh_dsa: bool,
) -> Result<(), WebAuthnError> {
    validate_public_key(map, None, experimental_slh_dsa)?;
    let alg = get_cose_int_value(map, 3);
    let required: &[i128] = if matches!(alg, Some(-49) | Some(-50) | Some(-65537) | Some(-65538)) {
        &[1, 3, -1]
    } else if alg == Some(-257) {
        &[1, 3, -1, -2]
    } else {
        &[1, 3, -1, -2, -3]
    };
    if map.len() != required.len() {
        return Err(WebAuthnError::UnsupportedCoseAlgorithm);
    }
    let canonical_fields = required
        .iter()
        .map(|label| {
            map.iter()
                .find(|(key, _)| matches!(key, Value::Integer(i) if i128::from(*i) == *label))
                .cloned()
                .ok_or(WebAuthnError::UnsupportedCoseAlgorithm)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut expected = Vec::new();
    ciborium::into_writer(&Value::Map(canonical_fields), &mut expected)
        .map_err(|_| WebAuthnError::UnsupportedCoseAlgorithm)?;
    if data == expected.as_slice() {
        Ok(())
    } else {
        Err(WebAuthnError::UnsupportedCoseAlgorithm)
    }
}

/// Verify a WebAuthn registration ceremony.
pub fn verify_registration(input: RegistrationInput) -> Result<RegistrationResult, WebAuthnError> {
    // 1. Verify client data
    let client_data = clientdata::verify_client_data(
        &input.client_data_json,
        "webauthn.create",
        &input.expected_challenge,
        &input.expected_origin,
        input.additional_origins.as_ref(),
    )?;

    // 2. Decode attestation object (CBOR)
    let att_obj_bytes = base64url::decode(&input.attestation_object)?;
    let att_obj: Value = ciborium::from_reader(att_obj_bytes.as_slice()).map_err(|e| {
        WebAuthnError::InvalidInput(format!("invalid attestation object CBOR: {}", e))
    })?;

    let att_map = match &att_obj {
        Value::Map(m) => m,
        _ => {
            return Err(WebAuthnError::InvalidInput(
                "attestation object not a map".into(),
            ))
        }
    };

    // Extract fmt
    let fmt = att_map
        .iter()
        .find(|(k, _)| matches!(k, Value::Text(s) if s == "fmt"))
        .and_then(|(_, v)| match v {
            Value::Text(s) => Some(s.as_str()),
            _ => None,
        })
        .unwrap_or("none");

    // Extract attStmt
    let att_stmt = att_map
        .iter()
        .find(|(k, _)| matches!(k, Value::Text(s) if s == "attStmt"))
        .and_then(|(_, v)| match v {
            Value::Map(m) => Some(m.as_slice()),
            _ => None,
        });

    // Extract authData
    let auth_data_bytes = att_map
        .iter()
        .find(|(k, _)| matches!(k, Value::Text(s) if s == "authData"))
        .and_then(|(_, v)| match v {
            Value::Bytes(b) => Some(b.clone()),
            _ => None,
        })
        .ok_or_else(|| {
            WebAuthnError::InvalidInput("missing authData in attestation object".into())
        })?;

    // 3. Parse authenticator data
    let auth_data = authdata::parse_auth_data(&auth_data_bytes)?;

    // 4. Verify RP ID hash
    authdata::verify_rp_id_hash(&auth_data.rp_id_hash, &input.rp_id)?;

    // 5. Verify flags
    authdata::verify_flags(&auth_data, input.require_user_verification)?;

    // 6. Extract credential data
    let credential_id = auth_data
        .credential_id
        .as_ref()
        .ok_or_else(|| WebAuthnError::InvalidInput("no credential id in auth data".into()))?
        .clone();

    let cred_public_key_bytes = auth_data
        .credential_public_key
        .as_ref()
        .ok_or_else(|| WebAuthnError::InvalidInput("no public key in auth data".into()))?
        .clone();

    let credential_key: Value = ciborium::from_reader(cred_public_key_bytes.as_slice())
        .map_err(|_| WebAuthnError::UnsupportedCoseAlgorithm)?;
    match &credential_key {
        Value::Map(map) => {
            validate_registration_key(&cred_public_key_bytes, map, input.experimental_slh_dsa)?
        }
        _ => return Err(WebAuthnError::UnsupportedCoseAlgorithm),
    }

    // 7. Verify attestation
    match fmt {
        "none" => {
            // No verification needed
        }
        "packed" => {
            let stmt = att_stmt.ok_or(WebAuthnError::InvalidAttestationStatement)?;
            packed::verify_packed_attestation(
                stmt,
                &auth_data_bytes,
                &client_data.raw_bytes,
                &cred_public_key_bytes,
                input.experimental_slh_dsa,
            )?;
        }
        _ => {
            return Err(WebAuthnError::UnsupportedAttestationFormat);
        }
    }

    Ok(RegistrationResult {
        credential_id,
        public_key_cose: cred_public_key_bytes,
        sign_count: auth_data.sign_count,
        backup_eligible: auth_data.backup_eligible(),
        backup_state: auth_data.backup_state(),
        rp_id_hash: auth_data.rp_id_hash,
    })
}

/// Verify a WebAuthn authentication ceremony.
pub fn verify_authentication(
    input: AuthenticationInput,
) -> Result<AuthenticationResult, WebAuthnError> {
    // 1. Verify client data
    let client_data = clientdata::verify_client_data(
        &input.client_data_json,
        "webauthn.get",
        &input.expected_challenge,
        &input.expected_origin,
        input.additional_origins.as_ref(),
    )?;

    // 2. Decode authenticator data
    let auth_data_bytes = base64url::decode(&input.authenticator_data)?;
    let auth_data = authdata::parse_auth_data(&auth_data_bytes)?;

    // 3. Verify RP ID hash
    authdata::verify_rp_id_hash(&auth_data.rp_id_hash, &input.rp_id)?;

    // 4. Verify flags
    authdata::verify_flags(&auth_data, input.require_user_verification)?;

    // 5. Check sign count rollback
    if input.stored_sign_count > 0 && auth_data.sign_count <= input.stored_sign_count {
        return Err(WebAuthnError::SignCountRollback);
    }

    // 6. Decode stored public key and verify signature
    let stored_key_bytes = base64url::decode(&input.stored_public_key_cose)?;
    let signature_bytes = base64url::decode(&input.signature)?;

    verify_signature(
        &stored_key_bytes,
        &auth_data_bytes,
        &client_data.raw_bytes,
        &signature_bytes,
        input.legacy_credential_format.as_deref(),
        input.experimental_slh_dsa,
    )?;

    Ok(AuthenticationResult {
        sign_count: auth_data.sign_count,
        backup_eligible: auth_data.backup_eligible(),
        backup_state: auth_data.backup_state(),
    })
}

/// Shared credential signature routing for assertions and packed self-attestation.
pub(crate) fn verify_signature(
    stored_key_bytes: &[u8],
    auth_data_bytes: &[u8],
    client_data_raw: &[u8],
    signature_bytes: &[u8],
    legacy_format: Option<&str>,
    experimental_slh_dsa: bool,
) -> Result<(), WebAuthnError> {
    let cose_key: Value = ciborium::from_reader(stored_key_bytes)
        .map_err(|e| WebAuthnError::InvalidInput(format!("invalid COSE key CBOR: {}", e)))?;

    let map = match &cose_key {
        Value::Map(m) => m.as_slice(),
        _ => return Err(WebAuthnError::InvalidInput("COSE key not a map".into())),
    };

    validate_public_key(map, legacy_format, experimental_slh_dsa)?;
    let alg = get_cose_int_value(map, cose::COSE_KEY_ALG)
        .ok_or(WebAuthnError::UnsupportedCoseAlgorithm)?;

    match alg {
        cose::COSE_ALG_ES384 => {
            let x = get_cose_bytes(map, -2).ok_or(WebAuthnError::UnsupportedCoseAlgorithm)?;
            let y = get_cose_bytes(map, -3).ok_or(WebAuthnError::UnsupportedCoseAlgorithm)?;
            let message = additional_algorithms::webauthn_message(auth_data_bytes, client_data_raw);
            additional_algorithms::verify_es384(&x, &y, &message, signature_bytes)?;
        }
        cose::COSE_ALG_RS256 => {
            let n = get_cose_bytes(map, -1).ok_or(WebAuthnError::UnsupportedCoseAlgorithm)?;
            let e = get_cose_bytes(map, -2).ok_or(WebAuthnError::UnsupportedCoseAlgorithm)?;
            let message = additional_algorithms::webauthn_message(auth_data_bytes, client_data_raw);
            additional_algorithms::verify_rs256(&n, &e, &message, signature_bytes)?;
        }
        -65538 => {
            let public = get_cose_bytes(map, -1).ok_or(WebAuthnError::UnsupportedCoseAlgorithm)?;
            let message = additional_algorithms::webauthn_message(auth_data_bytes, client_data_raw);
            additional_algorithms::verify_composite87(&public, &message, signature_bytes)?;
        }
        cose::COSE_ALG_EXPERIMENTAL_SLH_DSA_SHA2_128S => {
            let public = get_cose_bytes(map, -1).ok_or(WebAuthnError::UnsupportedCoseAlgorithm)?;
            let message = additional_algorithms::webauthn_message(auth_data_bytes, client_data_raw);
            additional_algorithms::verify_experimental_slhdsa(&public, &message, signature_bytes)?;
        }
        cose::COSE_ALG_ES256 => {
            let x = get_cose_bytes(map, cose::COSE_KEY_X)
                .ok_or_else(|| WebAuthnError::InvalidInput("missing x in COSE key".into()))?;
            let y = get_cose_bytes(map, cose::COSE_KEY_Y)
                .ok_or_else(|| WebAuthnError::InvalidInput("missing y in COSE key".into()))?;

            es256::verify_es256(&x, &y, auth_data_bytes, client_data_raw, signature_bytes)?;
        }
        cose::COSE_ALG_MLDSA65 => {
            let pub_key = get_cose_bytes(map, cose::COSE_KEY_PUB)
                .ok_or_else(|| WebAuthnError::InvalidInput("missing pub in COSE key".into()))?;

            mldsa65::verify_mldsa65(&pub_key, auth_data_bytes, client_data_raw, signature_bytes)?;
        }
        cose::COSE_ALG_MLDSA87 => {
            let pub_key = get_cose_bytes(map, cose::COSE_KEY_PUB)
                .ok_or(WebAuthnError::UnsupportedCoseAlgorithm)?;
            mldsa87::verify_mldsa87(&pub_key, auth_data_bytes, client_data_raw, signature_bytes)?;
        }
        cose::COSE_ALG_COMPOSITE_MLDSA65_ES256 => {
            let pub_key = get_cose_bytes(map, cose::COSE_KEY_PUB)
                .ok_or_else(|| WebAuthnError::InvalidInput("missing pub in COSE key".into()))?;

            composite::verify_composite(
                &pub_key,
                auth_data_bytes,
                client_data_raw,
                signature_bytes,
            )?;
        }
        _ => {
            return Err(WebAuthnError::UnsupportedCoseAlgorithm);
        }
    }

    Ok(())
}
