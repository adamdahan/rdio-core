//! A relay with stand-ins for Google and Apple.

#![allow(dead_code, clippy::unwrap_used)]

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use axum::{
    body::{to_bytes, Body},
    extract::State,
    http::{header, Request, StatusCode},
    response::Response,
    routing::post,
    Form, Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use p256::ecdsa::SigningKey;
use rdio_protocol::{SocialProvider, Timestamp};
use rdio_relay::{
    build_router_behind, AppState, ClientIpSource, Credentials, Endpoints, Provider, RelayDb,
    SocialSignIn, WorkspaceHub,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tower::ServiceExt;
use uuid::Uuid;

pub(crate) const EMAIL: &str = "sam@example.com";
pub(crate) const PASSWORD: &str = "correct-horse-battery";
pub(crate) const VERIFIER: &str = "a-verifier-that-never-leaves-the-app";

/// What the stand-in answers next, and the requests it got.
#[derive(Default)]
pub(crate) struct Answers {
    pub(crate) claims: Value,
    pub(crate) last_request: HashMap<String, String>,
    /// Whether it refuses to disconnect people.
    pub(crate) refuses_to_revoke: bool,
    pub(crate) revocations: Vec<HashMap<String, String>>,
}

type Shared = Arc<Mutex<Answers>>;

async fn token(
    State(answers): State<Shared>,
    Form(form): Form<HashMap<String, String>>,
) -> Json<Value> {
    let mut answers = answers.lock().unwrap();
    answers.last_request = form;
    let payload = URL_SAFE_NO_PAD.encode(answers.claims.to_string());
    Json(json!({
        "id_token": format!("e30.{payload}.signature"),
        "access_token": "an access token",
        "refresh_token": "a refresh token",
    }))
}

async fn revoke(
    State(answers): State<Shared>,
    Form(form): Form<HashMap<String, String>>,
) -> StatusCode {
    let mut answers = answers.lock().unwrap();
    answers.revocations.push(form);
    if answers.refuses_to_revoke {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    }
}

pub(crate) struct Fixture {
    pub(crate) app: Router,
    pub(crate) answers: Shared,
}

impl Fixture {
    pub(crate) async fn start() -> Self {
        let answers = Shared::default();
        let server = Router::new()
            .route("/token", post(token))
            .route("/revoke", post(revoke))
            .with_state(answers.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, server).await });
        let provider = |kind, credentials| {
            Provider::new(
                kind,
                "our-app".into(),
                credentials,
                Endpoints {
                    authorize: "https://provider.example/authorize".into(),
                    token: format!("http://{address}/token"),
                    revoke: (kind == SocialProvider::Apple)
                        .then(|| format!("http://{address}/revoke")),
                },
                "https://relay.example.com",
            )
            .unwrap()
        };
        let apple_key = Credentials::AppleKey {
            key: SigningKey::from_slice(&[7; 32]).unwrap(),
            key_id: "KEY".into(),
            team_id: "TEAM".into(),
        };
        let path = std::env::temp_dir().join(format!("rdio-social-{}.db", Uuid::now_v7()));
        let state = AppState {
            db: RelayDb::open(&path).unwrap(),
            hub: WorkspaceHub::default(),
            social: SocialSignIn::new(vec![
                provider(SocialProvider::Google, Credentials::Secret("secret".into())),
                provider(SocialProvider::Apple, apple_key),
            ]),
        };
        Self {
            app: build_router_behind(state, ClientIpSource::TrustedProxy),
            answers,
        }
    }

    pub(crate) async fn send(&self, request: Request<Body>) -> Response {
        self.app.clone().oneshot(request).await.unwrap()
    }

    pub(crate) async fn post(&self, path: &str, body: Value) -> (StatusCode, Value) {
        self.post_as("", path, body).await
    }

    pub(crate) async fn post_as(
        &self,
        token: &str,
        path: &str,
        body: Value,
    ) -> (StatusCode, Value) {
        let request = Request::post(path)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header("x-forwarded-for", "192.0.2.1")
            .body(Body::from(body.to_string()))
            .unwrap();
        read(self.send(request).await).await
    }

    pub(crate) async fn get_as(&self, token: &str, path: &str) -> (StatusCode, Value) {
        let request = Request::get(path)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        read(self.send(request).await).await
    }

    /// Starts a sign-in and returns the `state` and `nonce` sent to the provider.
    pub(crate) async fn begin(&self, provider: &str) -> (String, String) {
        self.begin_with("", "/v1/auth/social/start", provider).await
    }

    pub(crate) async fn begin_with(
        &self,
        token: &str,
        path: &str,
        provider: &str,
    ) -> (String, String) {
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(VERIFIER));
        let request = json!({
            "provider": provider, "code_challenge": challenge, "loopback_port": 4567,
        });
        let (status, body) = self.post_as(token, path, request).await;
        assert_eq!(status, StatusCode::OK);
        let url = reqwest::Url::parse(body["authorize_url"].as_str().unwrap()).unwrap();
        let query: HashMap<_, _> = url.query_pairs().into_owned().collect();
        (query["state"].clone(), query["nonce"].clone())
    }

    pub(crate) fn vouch_for(&self, provider: &str, subject: &str, email: &str, nonce: &str) {
        let issuer = if provider == "google" {
            "https://accounts.google.com"
        } else {
            "https://appleid.apple.com"
        };
        self.answers.lock().unwrap().claims = json!({
            "iss": issuer, "aud": "our-app", "sub": subject, "nonce": nonce,
            "exp": Timestamp::now().timestamp() + 300, "email": email, "email_verified": true,
        });
    }

    /// Returns where the browser is sent.
    pub(crate) async fn come_back(&self, provider: &str, query: &str) -> Response {
        let path = format!("/v1/auth/social/callback/{provider}");
        let request = if provider == "apple" {
            Request::post(path)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(query.to_owned()))
        } else {
            Request::get(format!("{path}?{query}")).body(Body::empty())
        };
        self.send(request.unwrap()).await
    }

    /// Signs in at the provider and returns the one-time code that reaches the app.
    pub(crate) async fn code_for(&self, provider: &str, subject: &str, email: &str) -> String {
        let attempt = self.begin(provider).await;
        self.sign_in_at(provider, attempt, subject, email).await
    }

    /// Finishes at the provider and returns the one-time code that reaches the app.
    pub(crate) async fn sign_in_at(
        &self,
        provider: &str,
        (state, nonce): (String, String),
        subject: &str,
        email: &str,
    ) -> String {
        self.vouch_for(provider, subject, email, &nonce);
        let response = self
            .come_back(provider, &format!("code=abc&state={state}"))
            .await;
        returned(&response)["code"].clone()
    }

    pub(crate) async fn finish(&self, code: &str, password: Option<&str>) -> (StatusCode, Value) {
        let request = json!({ "code": code, "code_verifier": VERIFIER, "password": password });
        self.post("/v1/auth/social/finish", request).await
    }

    pub(crate) async fn sign_up(&self) -> Value {
        let request = json!({ "email": EMAIL, "password": PASSWORD });
        self.post("/v1/auth/signup", request).await.1
    }
}

async fn read(response: Response) -> (StatusCode, Value) {
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap_or_default())
}

pub(crate) fn returned(response: &Response) -> HashMap<String, String> {
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let location = response.headers()[header::LOCATION].to_str().unwrap();
    assert!(location.starts_with("http://127.0.0.1:4567/signed-in?"));
    let url = reqwest::Url::parse(location).unwrap();
    url.query_pairs().into_owned().collect()
}
