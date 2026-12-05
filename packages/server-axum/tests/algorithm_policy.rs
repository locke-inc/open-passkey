use std::{fs, sync::Arc, time::Duration};

use axum::{extract::State, http::StatusCode, response::IntoResponse, Json};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use open_passkey_axum::{
    handlers,
    types::{BeginRegistrationRequest, FinishAuthenticationRequest, FinishRegistrationRequest},
    MemoryChallengeStore, MemoryCredentialStore, PasskeyConfig, PasskeyState, StoredCredential,
};
use serde_json::{json, Value};

fn state(experimental_slh_dsa: bool) -> Arc<PasskeyState> {
    Arc::new(PasskeyState::new(
        PasskeyConfig {
            rp_id: "example.com".into(),
            rp_display_name: "Example".into(),
            origin: "https://example.com".into(),
            additional_origins: None,
            challenge_length: 32,
            challenge_timeout_seconds: 300,
            allow_multiple_credentials: true,
            experimental_slh_dsa,
            session: None,
        },
        Arc::new(MemoryChallengeStore::new()),
        Arc::new(MemoryCredentialStore::new()),
    ))
}

fn fixture(family: &str, ceremony: &str) -> Value {
    let file = fs::read_to_string(format!("../../spec/vectors/{family}_{ceremony}.json")).unwrap();
    serde_json::from_str::<Value>(&file).unwrap()["vectors"][0]["input"].clone()
}

#[tokio::test]
async fn registration_preference_and_experimental_profile_come_from_server_config() {
    for enabled in [false, true] {
        // Unknown client policy fields must never enable a private-use profile.
        let request: BeginRegistrationRequest = serde_json::from_value(json!({
            "userId": "new-user", "username": "New User", "experimentalSlhDsa": true,
        }))
        .unwrap();
        let response = handlers::begin_registration(State(state(enabled)), Json(request))
            .await
            .into_response();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let options: Value = serde_json::from_slice(&bytes).unwrap();
        let actual: Vec<i64> = options["pubKeyCredParams"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| {
                assert_eq!(entry["type"], "public-key");
                entry["alg"].as_i64().unwrap()
            })
            .collect();
        let expected = if enabled {
            vec![-65538, -50, -65537, -35, -257, -7]
        } else {
            vec![-65538, -50, -35, -257, -7]
        };
        assert_eq!(actual, expected);
    }
}

#[tokio::test]
async fn real_registration_and_assertion_fixtures_enforce_server_policy() {
    for enabled in [false, true] {
        for family in [
            "mldsa87",
            "mldsa65",
            "es384",
            "rsa3072",
            "rsa2048",
            "slhdsa128s",
        ] {
            let state = state(enabled);
            let registration = fixture(family, "registration");
            let challenge = json!({
                "challenge": registration["expectedChallenge"],
                "prfSalt": URL_SAFE_NO_PAD.encode([0u8; 32]),
            })
            .to_string();
            state
                .challenge_store
                .store("fixture-user", &challenge, Duration::from_secs(300))
                .unwrap();
            let request: FinishRegistrationRequest = serde_json::from_value(json!({
                "userId": "fixture-user", "credential": registration["credential"],
                "experimentalSlhDsa": true,
            }))
            .unwrap();
            let response = handlers::finish_registration(State(state.clone()), Json(request))
                .await
                .into_response();
            let allowed = family != "slhdsa128s" || enabled;
            let expected = if allowed {
                StatusCode::OK
            } else {
                StatusCode::BAD_REQUEST
            };
            assert_eq!(
                response.status(),
                expected,
                "{family} registration with enabled={enabled}"
            );

            let assertion = fixture(family, "authentication");
            if !allowed {
                assert!(state
                    .credential_store
                    .get_by_user("fixture-user")
                    .unwrap()
                    .is_empty());
            }
            let assertion_id = URL_SAFE_NO_PAD
                .decode(assertion["credential"]["id"].as_str().unwrap())
                .unwrap();
            if state.credential_store.get(&assertion_id).is_err() {
                // Simulate an already-stored private credential. Authentication
                // still needs trusted opt-in; a client field cannot provide it.
                // Historical ML-DSA fixture files use different registration
                // and assertion IDs, so seed their assertion records as well.
                state
                    .credential_store
                    .store(StoredCredential {
                        credential_id: URL_SAFE_NO_PAD
                            .decode(assertion["credential"]["id"].as_str().unwrap())
                            .unwrap(),
                        public_key_cose: URL_SAFE_NO_PAD
                            .decode(assertion["storedPublicKeyCose"].as_str().unwrap())
                            .unwrap(),
                        sign_count: 0,
                        user_id: "fixture-user".into(),
                        prf_salt: None,
                        prf_supported: false,
                        legacy_credential_format: None,
                    })
                    .unwrap();
            }
            state
                .challenge_store
                .store(
                    "fixture-user",
                    assertion["expectedChallenge"].as_str().unwrap(),
                    Duration::from_secs(300),
                )
                .unwrap();
            let request: FinishAuthenticationRequest = serde_json::from_value(json!({
                "userId": "fixture-user", "credential": assertion["credential"], "experimentalSlhDsa": true,
            })).unwrap();
            let response = handlers::finish_authentication(State(state.clone()), Json(request))
                .await
                .into_response();
            assert_eq!(
                response.status(),
                expected,
                "{family} assertion with enabled={enabled}"
            );
            let id = URL_SAFE_NO_PAD
                .decode(assertion["credential"]["id"].as_str().unwrap())
                .unwrap();
            let stored = state.credential_store.get(&id).unwrap();
            assert_eq!(stored.sign_count, if allowed { 1 } else { 0 });
        }
    }
}
