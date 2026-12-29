//! Signing in with Google or Apple, tested through the HTTP routes against a stand-in provider.

#![allow(clippy::unwrap_used)]

mod stand_in;

use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rdio_relay::{
    build_router_behind, AppState, ClientIpSource, RelayDb, SocialSignIn, WorkspaceHub,
};
use serde_json::{json, Value};
use stand_in::{returned, Fixture, EMAIL, PASSWORD};
use tower::ServiceExt;
use uuid::Uuid;

#[tokio::test]
async fn the_same_person_gets_the_same_account_even_with_a_new_email() {
    let fixture = Fixture::start().await;
    for provider in ["google", "apple"] {
        let email = format!("{provider}@example.com");
        let code = fixture.code_for(provider, "42", &email).await;
        let (status, first) = fixture.finish(&code, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(first["email"], email);

        let code = fixture.code_for(provider, "42", "new@example.com").await;
        let (_, second) = fixture.finish(&code, None).await;
        assert_eq!(second["account_id"], first["account_id"]);
        assert_ne!(second["access_token"], first["access_token"]);
    }
}

#[tokio::test]
async fn an_existing_account_is_only_connected_with_its_password() {
    let fixture = Fixture::start().await;
    let account = fixture.sign_up().await;
    let code = fixture.code_for("google", "42", EMAIL).await;

    let (status, body) = fixture.finish(&code, None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["code"], "password_required");
    assert_eq!(body["email"], EMAIL);
    let (status, _) = fixture.finish(&code, Some("wrong-password")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, connected) = fixture.finish(&code, Some(PASSWORD)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(connected["account_id"], account["account_id"]);

    let code = fixture.code_for("google", "42", EMAIL).await;
    let (status, again) = fixture.finish(&code, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(again["account_id"], account["account_id"]);
}

#[tokio::test]
async fn an_account_without_a_password_cannot_be_entered_with_one() {
    let fixture = Fixture::start().await;
    let code = fixture.code_for("google", "42", EMAIL).await;
    assert_eq!(fixture.finish(&code, None).await.0, StatusCode::OK);

    for password in ["", PASSWORD] {
        let request = json!({ "email": EMAIL, "password": password });
        let (status, _) = fixture.post("/v1/auth/login", request).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let code = fixture.code_for("apple", "7", EMAIL).await;
    let (status, body) = fixture.finish(&code, None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["code"], Value::Null);
    let (status, _) = fixture.finish(&code, Some("")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_code_works_once_and_only_for_the_app_that_started() {
    let fixture = Fixture::start().await;
    let code = fixture.code_for("google", "42", EMAIL).await;
    let stolen = json!({ "code": code, "code_verifier": "a guess" });
    let (status, _) = fixture.post("/v1/auth/social/finish", stolen).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    assert_eq!(fixture.finish(&code, None).await.0, StatusCode::OK);
    assert_eq!(
        fixture.finish(&code, None).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn two_requests_with_one_code_connect_the_account_once() {
    let fixture = Fixture::start().await;
    fixture.sign_up().await;
    let code = fixture.code_for("google", "42", EMAIL).await;
    let (first, second) = tokio::join!(
        fixture.finish(&code, Some(PASSWORD)),
        fixture.finish(&code, Some(PASSWORD))
    );
    let mut statuses = [first.0, second.0];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::OK, StatusCode::UNAUTHORIZED]);
}

#[tokio::test]
async fn the_browser_is_never_sent_to_a_system_port() {
    let fixture = Fixture::start().await;
    for port in [0, 80, 1023] {
        let request = json!({
            "provider": "google", "code_challenge": "a".repeat(43), "loopback_port": port,
        });
        let (status, _) = fixture.post("/v1/auth/social/start", request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn answers_that_belong_to_no_sign_in_are_refused() {
    let fixture = Fixture::start().await;
    let unknown = fixture.come_back("google", "code=abc&state=made-up").await;
    assert_eq!(unknown.status(), StatusCode::BAD_REQUEST);

    let (state, nonce) = fixture.begin("google").await;
    let query = format!("code=abc&state={state}");
    let wrong_provider = fixture.come_back("apple", &query).await;
    assert_eq!(wrong_provider.status(), StatusCode::BAD_REQUEST);

    fixture.vouch_for("google", "42", EMAIL, &nonce);
    assert!(returned(&fixture.come_back("google", &query).await).contains_key("code"));
    let replayed = fixture.come_back("google", &query).await;
    assert_eq!(replayed.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn cancelling_and_failing_send_the_person_back_to_the_app() {
    let fixture = Fixture::start().await;
    let (state, _) = fixture.begin("google").await;
    let cancelled = fixture
        .come_back("google", &format!("error=access_denied&state={state}"))
        .await;
    assert_eq!(returned(&cancelled)["error"], "cancelled");

    let (state, _) = fixture.begin("google").await;
    fixture.vouch_for("google", "42", EMAIL, "another sign-in's nonce");
    let failed = fixture
        .come_back("google", &format!("code=abc&state={state}"))
        .await;
    assert_eq!(returned(&failed)["error"], "failed");
}

#[tokio::test]
async fn an_email_the_provider_did_not_verify_creates_nothing() {
    let fixture = Fixture::start().await;
    let (state, nonce) = fixture.begin("google").await;
    fixture.vouch_for("google", "42", EMAIL, &nonce);
    fixture.answers.lock().unwrap().claims["email_verified"] = json!(false);
    let response = fixture
        .come_back("google", &format!("code=abc&state={state}"))
        .await;
    let (status, _) = fixture.finish(&returned(&response)["code"], None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn each_provider_gets_the_proof_it_expects() {
    let fixture = Fixture::start().await;
    fixture.code_for("google", "42", EMAIL).await;
    let google = fixture.answers.lock().unwrap().last_request.clone();
    assert_eq!(google["client_secret"], "secret");
    assert!(google.contains_key("code_verifier"));

    fixture.code_for("apple", "42", EMAIL).await;
    let apple = fixture.answers.lock().unwrap().last_request.clone();
    let claims = apple["client_secret"].split('.').nth(1).unwrap();
    let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(claims).unwrap()).unwrap();
    assert_eq!(claims["iss"], "TEAM");
    assert_eq!(claims["sub"], "our-app");
    assert_eq!(claims["aud"], "https://appleid.apple.com");
}

#[tokio::test]
async fn a_relay_without_providers_offers_none() {
    let path = std::env::temp_dir().join(format!("rdio-social-{}.db", Uuid::now_v7()));
    let state = AppState {
        db: RelayDb::open(&path).unwrap(),
        hub: WorkspaceHub::default(),
        social: SocialSignIn::default(),
    };
    let app = build_router_behind(state, ClientIpSource::TrustedProxy);
    let request = Request::get("/v1/auth/social/providers")
        .body(Body::empty())
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    assert_eq!(&body[..], br#"{"providers":[]}"#);
}
