//! Login limits and session revocation, tested through the HTTP routes.

#![allow(clippy::unwrap_used)]

use axum::{
    body::{to_bytes, Body},
    http::{header, Request, StatusCode},
    response::Response,
    Router,
};
use rdio_relay::{
    build_router_behind, AppState, ClientIpSource, RelayDb, SocialSignIn, WorkspaceHub,
};
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

const EMAIL: &str = "owner@example.com";
const PASSWORD: &str = "correct-horse-battery";
const ATTACKER: &str = "192.0.2.1";
const OWNER: &str = "192.0.2.2";

fn relay() -> Router {
    let path = std::env::temp_dir().join(format!("rdio-account-{}.db", Uuid::now_v7()));
    let state = AppState {
        db: RelayDb::open(&path).unwrap(),
        hub: WorkspaceHub::default(),
        social: SocialSignIn::default(),
    };
    build_router_behind(state, ClientIpSource::TrustedProxy)
}

async fn post_credentials(app: &Router, path: &str, ip: &str, password: &str) -> Response {
    let body = json!({ "email": EMAIL, "password": password }).to_string();
    let request = Request::post(path)
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-forwarded-for", ip)
        .body(Body::from(body))
        .unwrap();
    app.clone().oneshot(request).await.unwrap()
}

async fn with_token(app: &Router, method: &str, path: &str, token: &str) -> StatusCode {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    app.clone().oneshot(request).await.unwrap().status()
}

async fn access_token(response: Response) -> String {
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();
    json["access_token"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn password_guessing_is_blocked_without_locking_out_the_owner() {
    let app = relay();
    let signup = post_credentials(&app, "/v1/auth/signup", OWNER, PASSWORD).await;
    assert_eq!(signup.status(), StatusCode::CREATED);

    for _ in 0..20 {
        let guess = post_credentials(&app, "/v1/auth/login", ATTACKER, "wrong-password").await;
        assert_eq!(guess.status(), StatusCode::UNAUTHORIZED);
    }
    let blocked = post_credentials(&app, "/v1/auth/login", ATTACKER, PASSWORD).await;
    assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(blocked.headers().contains_key(header::RETRY_AFTER));

    let owner = post_credentials(&app, "/v1/auth/login", OWNER, PASSWORD).await;
    assert_eq!(owner.status(), StatusCode::OK);
}

#[tokio::test]
async fn logout_ends_only_the_session_that_asked() {
    let app = relay();
    let first = post_credentials(&app, "/v1/auth/signup", OWNER, PASSWORD).await;
    let first = access_token(first).await;
    let second = post_credentials(&app, "/v1/auth/login", OWNER, PASSWORD).await;
    let second = access_token(second).await;

    assert_eq!(
        with_token(&app, "POST", "/v1/auth/logout", &first).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        with_token(&app, "GET", "/v1/workspaces", &first).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        with_token(&app, "GET", "/v1/workspaces", &second).await,
        StatusCode::OK
    );
}

#[tokio::test]
async fn oversized_credentials_are_rejected() {
    let app = relay();
    let password = "x".repeat(64 * 1024);
    let response = post_credentials(&app, "/v1/auth/login", OWNER, &password).await;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
}
