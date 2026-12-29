//! Registering an owner key through the HTTP routes, with stand-ins for Google and Apple.

#![allow(clippy::unwrap_used)]

mod stand_in;

use axum::http::StatusCode;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ed25519_dalek::{Signer as _, SigningKey};
use rdio_protocol::{
    endorsed_key_proof_payload, owner_endorsement_signing_payload, OwnerAttestation,
    OwnerKeyEndorsement, Timestamp,
};
use serde_json::{json, Value};
use stand_in::{Fixture, EMAIL, PASSWORD, VERIFIER};

const OWNER_KEY: &str = "/v1/account/owner-key";
const ENDORSE: &str = "/v1/account/owner-key/endorse";
const SIGN_IN: &str = "/v1/account/owner-key/sign-in";
const DELETION: &str = "/v1/account/deletion";
const DELETION_SIGN_IN: &str = "/v1/account/deletion/sign-in";

fn key(seed: u8) -> String {
    let key = SigningKey::from_bytes(&[seed; 32]).verifying_key();
    B64.encode(key.to_bytes())
}

fn with_password(key: &str, password: &str) -> Value {
    let proof = json!({ "kind": "password", "password": password });
    json!({ "owner_pubkey_b64": key, "proof": proof })
}

fn sign_in(code: &str) -> Value {
    json!({ "kind": "sign_in", "code": code, "code_verifier": VERIFIER })
}

fn token(session: &Value) -> &str {
    session["access_token"].as_str().unwrap()
}

async fn register(relay: &Fixture, session: &Value, request: Value) -> (StatusCode, Value) {
    relay.post_as(token(session), OWNER_KEY, request).await
}

#[tokio::test]
async fn a_session_alone_registers_nothing() {
    let relay = Fixture::start().await;
    let session = relay.sign_up().await;
    let (status, body) = register(&relay, &session, with_password(&key(1), "wrong")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["code"], "wrong_password");
    let without_proof = json!({ "owner_pubkey_b64": key(1) });
    let (status, _) = register(&relay, &session, without_proof).await;
    assert!(status.is_client_error());
    let (status, _) = relay
        .post(OWNER_KEY, with_password(&key(1), PASSWORD))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Nothing was stored, so the owner can still be first.
    let (status, _) = register(&relay, &session, with_password(&key(2), PASSWORD)).await;
    assert_eq!(status, StatusCode::CREATED);
}

#[tokio::test]
async fn only_the_first_key_needs_no_other_one() {
    let relay = Fixture::start().await;
    let session = relay.sign_up().await;
    let first = || with_password(&key(1), PASSWORD);
    assert_eq!(
        register(&relay, &session, first()).await.0,
        StatusCode::CREATED
    );
    // As if the answer had been lost.
    assert_eq!(register(&relay, &session, first()).await.0, StatusCode::OK);
    let (status, body) = register(&relay, &session, with_password(&key(2), PASSWORD)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["code"], "owner_key_exists");
}

#[tokio::test(flavor = "multi_thread")]
async fn two_devices_at_once_cannot_both_be_first() {
    let relay = Fixture::start().await;
    let session = relay.sign_up().await;
    let attempts = (1..=6).map(|n| register(&relay, &session, with_password(&key(n), PASSWORD)));
    let answers = futures_util::future::join_all(attempts).await;
    let created = answers
        .iter()
        .filter(|(status, _)| *status == StatusCode::CREATED);
    assert_eq!(created.count(), 1);
}

#[tokio::test]
async fn a_key_that_cannot_be_one_is_refused() {
    let relay = Fixture::start().await;
    let session = relay.sign_up().await;
    let mut neutral = [0; 32];
    neutral[0] = 1;
    for broken in [
        String::new(),
        "?".into(),
        "AAAA".into(),
        B64.encode(neutral),
    ] {
        let (status, _) = register(&relay, &session, with_password(&broken, PASSWORD)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{broken}");
    }
}

#[tokio::test]
async fn a_sign_in_counts_only_for_what_it_was_started_for() {
    let relay = Fixture::start().await;
    let code = relay.code_for("google", "42", EMAIL).await;
    let (_, session) = relay.finish(&code, None).await;
    let prove = |path: &'static str| {
        let (relay, session) = (&relay, &session);
        async move {
            let attempt = relay.begin_with(token(session), path, "google").await;
            relay.sign_in_at("google", attempt, "42", EMAIL).await
        }
    };
    let request = |code: &str| json!({ "owner_pubkey_b64": key(1), "proof": sign_in(code) });

    let for_deletion = prove(DELETION_SIGN_IN).await;
    let (status, body) = register(&relay, &session, request(&for_deletion)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["code"], "sign_in_expired");

    let for_key = prove(SIGN_IN).await;
    let deletion = json!({ "proof": sign_in(&for_key) });
    let (status, _) = relay.post_as(token(&session), DELETION, deletion).await;
    assert_eq!(status, StatusCode::CONFLICT);

    let for_key = prove(SIGN_IN).await;
    let (status, _) = register(&relay, &session, request(&for_key)).await;
    assert_eq!(status, StatusCode::CREATED);
}

fn signed_endorsement(
    workspace_id: &str,
    endorser: &SigningKey,
    new_key: &SigningKey,
    revoked: bool,
) -> OwnerKeyEndorsement {
    let endorser_pub = B64.encode(endorser.verifying_key().to_bytes());
    let new_pub = B64.encode(new_key.verifying_key().to_bytes());
    let signed_at = Timestamp::now();
    let proof_payload = endorsed_key_proof_payload(workspace_id, "phone-1", &new_pub);
    let endorse_payload = owner_endorsement_signing_payload(
        workspace_id,
        "phone-1",
        &new_pub,
        "iPhone Face ID",
        revoked,
        &signed_at.to_rfc3339(),
    );
    OwnerKeyEndorsement {
        workspace_id: workspace_id.into(),
        device_id: "phone-1".into(),
        owner_pubkey_b64: new_pub,
        label: "iPhone Face ID".into(),
        revoked,
        key_proof_b64: B64.encode(new_key.sign(&proof_payload).to_bytes()),
        attestation: OwnerAttestation {
            owner_pubkey_b64: endorser_pub,
            fingerprint: "owner-test".into(),
            signed_at,
            auth_method: "touch_id".into(),
            signature_b64: B64.encode(endorser.sign(&endorse_payload).to_bytes()),
        },
    }
}

#[tokio::test]
async fn a_first_owner_key_can_endorse_a_second_and_forgeries_are_refused() {
    let relay = Fixture::start().await;
    let session = relay.sign_up().await;
    let (status, ws) = relay
        .post_as(token(&session), "/v1/workspaces", json!({ "name": "Home" }))
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let workspace_id = ws["workspace_id"].as_str().unwrap();

    let first = SigningKey::from_bytes(&[1; 32]);
    let second = SigningKey::from_bytes(&[2; 32]);
    let stranger = SigningKey::from_bytes(&[3; 32]);
    let first_pub = B64.encode(first.verifying_key().to_bytes());
    let second_pub = B64.encode(second.verifying_key().to_bytes());

    let (status, _) = register(&relay, &session, with_password(&first_pub, PASSWORD)).await;
    assert_eq!(status, StatusCode::CREATED);

    // Self-endorsement, revoked endorsements, and whitespace-padded keys are rejected (400).
    let mut padded = signed_endorsement(workspace_id, &first, &second, false);
    padded.owner_pubkey_b64 = format!(" {second_pub} ");
    for bad in [
        signed_endorsement(workspace_id, &first, &first, false),
        signed_endorsement(workspace_id, &first, &second, true),
        padded,
    ] {
        let (status, _) = relay
            .post_as(token(&session), ENDORSE, serde_json::to_value(bad).unwrap())
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    // Unregistered endorser, wrong proof-of-possession, forged signature, and non-member workspace are refused (403).
    let mut bad_proof = signed_endorsement(workspace_id, &first, &second, false);
    bad_proof.key_proof_b64 = B64.encode([0_u8; 64]);
    let mut bad_sig = signed_endorsement(workspace_id, &first, &second, false);
    bad_sig.attestation.signature_b64 = B64.encode([0_u8; 64]);
    for forbidden in [
        signed_endorsement(workspace_id, &stranger, &second, false),
        bad_proof,
        bad_sig,
        signed_endorsement("other-workspace", &first, &second, false),
    ] {
        let (status, _) = relay
            .post_as(
                token(&session),
                ENDORSE,
                serde_json::to_value(forbidden).unwrap(),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    // Authentic endorsement registers the second key (201), and replaying it is idempotent (200).
    let valid = signed_endorsement(workspace_id, &first, &second, false);
    let (status, _) = relay
        .post_as(
            token(&session),
            ENDORSE,
            serde_json::to_value(&valid).unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = relay
        .post_as(
            token(&session),
            ENDORSE,
            serde_json::to_value(&valid).unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let (status, listed) = relay.get_as(token(&session), OWNER_KEY).await;
    assert_eq!(status, StatusCode::OK);
    let keys: Vec<&str> = listed["owner_pubkeys_b64"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(keys.len(), 2);
    assert!(keys.contains(&first_pub.as_str()));
    assert!(keys.contains(&second_pub.as_str()));
}
