//! Deleting an account through the HTTP routes, with stand-ins for Google and Apple.

#![allow(clippy::unwrap_used)]

mod stand_in;

use axum::http::StatusCode;
use serde_json::{json, Value};
use stand_in::{Fixture, EMAIL, PASSWORD, VERIFIER};

const DELETION: &str = "/v1/account/deletion";
const SIGN_IN: &str = "/v1/account/deletion/sign-in";

fn password(password: &str) -> Value {
    json!({ "proof": { "kind": "password", "password": password } })
}

fn sign_in(code: &str) -> Value {
    json!({ "proof": { "kind": "sign_in", "code": code, "code_verifier": VERIFIER } })
}

fn token(session: &Value) -> &str {
    session["access_token"].as_str().unwrap()
}

/// Creates an account by signing in, and returns its session.
async fn join(relay: &Fixture, provider: &str, subject: &str, email: &str) -> Value {
    let code = relay.code_for(provider, subject, email).await;
    let (status, session) = relay.finish(&code, None).await;
    assert_eq!(status, StatusCode::OK);
    session
}

/// Signs in again to delete the account of `session`, and returns the one-time code.
async fn prove(relay: &Fixture, session: &Value, provider: &str, subject: &str) -> String {
    let attempt = relay.begin_with(token(session), SIGN_IN, provider).await;
    relay.sign_in_at(provider, attempt, subject, EMAIL).await
}

/// Whether the session still works.
async fn is_signed_in(relay: &Fixture, session: &Value) -> bool {
    let workspace = json!({ "name": "Home" });
    let (status, _) = relay
        .post_as(token(session), "/v1/workspaces", workspace)
        .await;
    status.is_success()
}

#[tokio::test]
async fn a_session_is_not_enough() {
    let relay = Fixture::start().await;
    let session = relay.sign_up().await;
    let (status, body) = relay
        .post_as(token(&session), DELETION, password("wrong-password"))
        .await;
    // A 401 would tell the app that it is signed out.
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["code"], "wrong_password");
    let (status, _) = relay.post_as(token(&session), DELETION, json!({})).await;
    assert!(status.is_client_error());
    let (status, _) = relay.post(DELETION, password(PASSWORD)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(is_signed_in(&relay, &session).await);
}

#[tokio::test]
async fn the_password_deletes_the_account_and_the_email_can_start_over() {
    let relay = Fixture::start().await;
    let old = relay.sign_up().await;
    let login = json!({ "email": EMAIL, "password": PASSWORD });
    let (_, other_device) = relay.post("/v1/auth/login", login.clone()).await;

    let (status, body) = relay
        .post_as(token(&old), DELETION, password(PASSWORD))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({ "apple_still_connected": false }));
    assert!(!is_signed_in(&relay, &old).await);
    assert!(!is_signed_in(&relay, &other_device).await);
    let (status, _) = relay.post("/v1/auth/login", login).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let new = relay.sign_up().await;
    assert_ne!(new["account_id"], old["account_id"]);
    assert!(is_signed_in(&relay, &new).await);
}

#[tokio::test]
async fn wrong_guesses_count_like_failed_logins() {
    let relay = Fixture::start().await;
    let session = relay.sign_up().await;
    let mut last = StatusCode::OK;
    for _ in 0..20 {
        let guess = password("wrong-password");
        last = relay.post_as(token(&session), DELETION, guess).await.0;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
    let login = json!({ "email": EMAIL, "password": PASSWORD });
    let (status, _) = relay.post("/v1/auth/login", login).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn an_account_without_a_password_is_deleted_by_signing_in_again() {
    let relay = Fixture::start().await;
    let session = join(&relay, "google", "42", EMAIL).await;
    for guess in ["", PASSWORD] {
        let (status, body) = relay
            .post_as(token(&session), DELETION, password(guess))
            .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body["code"], "no_password_set");
    }

    let code = prove(&relay, &session, "google", "42").await;
    let (status, body) = relay
        .post_as(token(&session), DELETION, sign_in(&code))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["apple_still_connected"], false);
    assert!(!is_signed_in(&relay, &session).await);

    let again = join(&relay, "google", "42", EMAIL).await;
    assert_ne!(again["account_id"], session["account_id"]);
}

#[tokio::test]
async fn deleting_with_apple_disconnects_it() {
    let relay = Fixture::start().await;
    let session = join(&relay, "apple", "7", EMAIL).await;
    let code = prove(&relay, &session, "apple", "7").await;
    assert_eq!(relay.answers.lock().unwrap().revocations.len(), 0);
    let (status, body) = relay
        .post_as(token(&session), DELETION, sign_in(&code))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["apple_still_connected"], false);
    let revocations = relay.answers.lock().unwrap().revocations.clone();
    assert_eq!(revocations.len(), 1);
    assert_eq!(revocations[0]["token"], "a refresh token");
    assert_eq!(revocations[0]["token_type_hint"], "refresh_token");
    assert_eq!(revocations[0]["client_id"], "our-app");
    assert_eq!(revocations[0]["client_secret"].split('.').count(), 3);
}

#[tokio::test]
async fn nothing_is_deleted_until_apple_has_confirmed() {
    let relay = Fixture::start().await;
    let session = join(&relay, "apple", "7", EMAIL).await;
    let code = prove(&relay, &session, "apple", "7").await;
    relay.answers.lock().unwrap().refuses_to_revoke = true;
    let (status, body) = relay
        .post_as(token(&session), DELETION, sign_in(&code))
        .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(body["code"], "apple_not_disconnected");
    assert!(is_signed_in(&relay, &session).await);

    // The same sign-in works once Apple does.
    relay.answers.lock().unwrap().refuses_to_revoke = false;
    let (status, _) = relay
        .post_as(token(&session), DELETION, sign_in(&code))
        .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn a_password_says_that_apple_is_still_connected() {
    let relay = Fixture::start().await;
    let session = relay.sign_up().await;
    let code = relay.code_for("apple", "7", EMAIL).await;
    assert_eq!(relay.finish(&code, Some(PASSWORD)).await.0, StatusCode::OK);
    let (status, body) = relay
        .post_as(token(&session), DELETION, password(PASSWORD))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["apple_still_connected"], true);
    assert_eq!(relay.answers.lock().unwrap().revocations.len(), 0);
}

#[tokio::test]
async fn somebody_else_signing_in_deletes_nothing() {
    let relay = Fixture::start().await;
    let session = join(&relay, "apple", "7", EMAIL).await;
    join(&relay, "apple", "8", "other@example.com").await;
    let code = prove(&relay, &session, "apple", "8").await;
    let (status, body) = relay
        .post_as(token(&session), DELETION, sign_in(&code))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["code"], "not_the_owner");
    assert_eq!(relay.answers.lock().unwrap().revocations.len(), 0);
    assert!(is_signed_in(&relay, &session).await);
}

#[tokio::test]
async fn a_sign_in_only_works_for_what_it_was_started_for() {
    let relay = Fixture::start().await;
    let session = join(&relay, "google", "42", EMAIL).await;
    let other = join(&relay, "google", "43", "other@example.com").await;

    // An ordinary sign-in, or one that another account started, deletes nothing.
    let ordinary = relay.code_for("google", "42", EMAIL).await;
    let anothers = prove(&relay, &other, "google", "42").await;
    for code in [ordinary, anothers] {
        let (status, body) = relay
            .post_as(token(&session), DELETION, sign_in(&code))
            .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body["code"], "sign_in_expired");
    }

    // One that was meant to delete gives no session.
    let code = prove(&relay, &session, "google", "42").await;
    let (status, _) = relay.finish(&code, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(is_signed_in(&relay, &session).await);
}

#[tokio::test]
async fn only_connected_sign_ins_are_offered() {
    let relay = Fixture::start().await;
    let session = relay.sign_up().await;
    let options = relay.get_as(token(&session), DELETION).await;
    let expected = json!({ "has_password": true, "providers": [] });
    assert_eq!(options, (StatusCode::OK, expected));
    let request = json!({ "provider": "google", "code_challenge": "a".repeat(43) });
    let (status, _) = relay.post_as(token(&session), SIGN_IN, request).await;
    assert_eq!(status, StatusCode::CONFLICT);

    let social = join(&relay, "apple", "7", "apple@example.com").await;
    let options = relay.get_as(token(&social), DELETION).await;
    let expected = json!({ "has_password": false, "providers": ["apple"] });
    assert_eq!(options, (StatusCode::OK, expected));
}

#[tokio::test]
async fn two_requests_at_once_delete_the_account_once() {
    let relay = Fixture::start().await;
    let session = relay.sign_up().await;
    let delete = || relay.post_as(token(&session), DELETION, password(PASSWORD));
    let (first, second) = tokio::join!(delete(), delete());
    let mut statuses = [first.0, second.0];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::OK, StatusCode::UNAUTHORIZED]);
}
