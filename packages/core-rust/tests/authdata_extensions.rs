use ciborium::Value;
use open_passkey_core::{authdata, base64url, verify_registration, RegistrationInput};
use sha2::{Digest, Sha256};

fn fixture() -> (serde_json::Value, Vec<u8>, Vec<u8>) {
    let file: serde_json::Value =
        serde_json::from_str(include_str!("../../../spec/vectors/registration.json")).unwrap();
    let vector = file["vectors"][0].clone();
    let key = base64url::decode(vector["expected"]["publicKeyCose"].as_str().unwrap()).unwrap();
    let mut prefix = Sha256::digest(b"example.com").to_vec();
    prefix.extend_from_slice(&[0xc1, 0, 0, 0, 0]);
    prefix.extend_from_slice(&[0; 16]);
    prefix.extend_from_slice(&[0, 1, 1]);
    (vector, key, prefix)
}

#[test]
fn registration_with_signed_extensions_keeps_exact_cose_key() {
    let (vector, key, mut auth) = fixture();
    auth.extend_from_slice(&key);
    auth.extend_from_slice(b"\xa1\x6bhmac-secret\xf5");
    assert_eq!(
        authdata::parse_auth_data(&auth)
            .unwrap()
            .credential_public_key
            .unwrap(),
        key
    );
    let att = Value::Map(vec![
        (Value::Text("fmt".into()), Value::Text("none".into())),
        (Value::Text("authData".into()), Value::Bytes(auth)),
        (Value::Text("attStmt".into()), Value::Map(vec![])),
    ]);
    let mut encoded = vec![];
    ciborium::into_writer(&att, &mut encoded).unwrap();
    let input = &vector["input"];
    let result = verify_registration(RegistrationInput {
        experimental_slh_dsa: false,
        attestation_object: base64url::encode(&encoded),
        client_data_json: input["credential"]["response"]["clientDataJSON"]
            .as_str()
            .unwrap()
            .into(),
        expected_challenge: input["expectedChallenge"].as_str().unwrap().into(),
        expected_origin: input["expectedOrigin"].as_str().unwrap().into(),
        additional_origins: None,
        rp_id: input["rpId"].as_str().unwrap().into(),
        require_user_verification: false,
    })
    .unwrap();
    assert_eq!(result.public_key_cose, key);
}

#[test]
fn reject_missing_nonmap_or_trailing_signed_extensions() {
    let (_, key, prefix) = fixture();
    for suffix in [&b""[..], &b"\x01"[..], &b"\xa0\0"[..]] {
        let mut auth = prefix.clone();
        auth.extend_from_slice(&key);
        auth.extend_from_slice(suffix);
        assert!(authdata::parse_auth_data(&auth).is_err());
    }
    let mut no_ed = prefix;
    no_ed[32] = 0x41;
    no_ed.extend_from_slice(&key);
    no_ed.push(0xa0);
    assert!(authdata::parse_auth_data(&no_ed).is_err());
}
