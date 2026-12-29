//! Signing in through the browser against a live relay and a stand-in for Google.

#![allow(clippy::unwrap_used, clippy::panic)]

use std::{path::PathBuf, sync::Arc};

use axum::{extract::State, routing::post, Json, Router};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rdio_core::{
    account_deletion::{delete_account, deletion_options, DeleteAccountError},
    browser_sign_in::{BrowserSignIn, BrowserSignInError, VerifiedSignIn},
    sign_in::{open_session, sign_up, SignIn},
    FileKeyVault, RelayClient, SavedSession, SyncError,
};
use rdio_protocol::SocialProvider;
use rdio_relay::{
    build_router, AppState, Credentials, Endpoints, Provider, RelayDb, SocialSignIn, WorkspaceHub,
};
use reqwest::{redirect::Policy, Client, StatusCode, Url};
use serde_json::{json, Value};
use tokio::{net::TcpListener, sync::Mutex};
use uuid::Uuid;

const EMAIL: &str = "sam@example.com";
const PASSWORD: &str = "correct-horse-battery-staple";

type Nonce = Arc<Mutex<String>>;

struct Fixture {
    dir: PathBuf,
    url: String,
    nonce: Nonce,
}

async fn token(State(nonce): State<Nonce>) -> Json<Value> {
    let claims = json!({
        "iss": "https://accounts.google.com", "aud": "our-app", "sub": "42",
        "exp": i64::MAX / 2, "nonce": *nonce.lock().await,
        "email": EMAIL, "email_verified": true,
    });
    let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
    Json(json!({ "id_token": format!("e30.{payload}.signature") }))
}

async fn serve(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    url
}

impl Fixture {
    async fn start(authorize: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("rdio-browser-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let nonce = Nonce::default();
        let google = serve(
            Router::new()
                .route("/token", post(token))
                .with_state(nonce.clone()),
        )
        .await;
        let provider = Provider::new(
            SocialProvider::Google,
            "our-app".into(),
            Credentials::Secret("secret".into()),
            Endpoints {
                authorize: authorize.into(),
                token: format!("{google}/token"),
                revoke: None,
            },
            "https://relay.example.com",
        )
        .unwrap();
        let url = serve(build_router(AppState {
            db: RelayDb::open(&dir.join("relay.db")).unwrap(),
            hub: WorkspaceHub::default(),
            social: SocialSignIn::new(vec![provider]),
        }))
        .await;
        Self { dir, url, nonce }
    }

    async fn begin(&self) -> BrowserSignIn {
        BrowserSignIn::start(&self.url, SocialProvider::Google)
            .await
            .unwrap()
    }

    /// Does what the browser would, and returns the page the person ends up on.
    async fn browse(&self, sign_in: &BrowserSignIn, answer: &str) -> String {
        let page = Url::parse(sign_in.authorize_url()).unwrap();
        let value = |name| page.query_pairs().find(|(n, _)| n == name).unwrap().1;
        *self.nonce.lock().await = value("nonce").into_owned();
        let browser = Client::builder().redirect(Policy::none()).build().unwrap();
        let callback = format!(
            "{}/v1/auth/social/callback/google?{answer}&state={}",
            self.url,
            value("state")
        );
        let response = browser.get(callback).send().await.unwrap();
        let next = response.headers()["location"].to_str().unwrap();
        let response = browser.get(next).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        response.text().await.unwrap()
    }

    async fn verified(&self) -> VerifiedSignIn {
        let sign_in = self.begin().await;
        let page = self.browse(&sign_in, "code=abc").await;
        assert!(page.contains("Go back to rdio."));
        sign_in.wait().await.unwrap()
    }
}

/// The relay as `session` is signed in to it.
fn relay_of(session: &SavedSession) -> RelayClient {
    RelayClient::new(&session.relay_url, Some(session.access_token.clone()))
}

#[tokio::test]
async fn a_new_person_gets_an_account_and_a_workspace() {
    let fixture = Fixture::start("https://provider.example/authorize").await;
    let offered = RelayClient::new(&fixture.url, None)
        .social_providers()
        .await;
    assert_eq!(offered.unwrap(), [SocialProvider::Google]);

    let auth = fixture.verified().await.finish(None).await.unwrap();
    assert_eq!(auth.email, EMAIL);
    let vault = FileKeyVault::new(fixture.dir.join("vault.json"));
    let signed_in = open_session(&vault, &fixture.url, auth, "Studio", "mac")
        .await
        .unwrap();
    let SignIn::Ready(signed_in) = signed_in else {
        panic!("a new workspace needs no pairing");
    };
    assert!(signed_in.is_new_workspace);
    assert_eq!(signed_in.session.workspace_name, "Studio");
}

#[tokio::test]
async fn an_existing_account_is_connected_after_its_password_and_keeps_its_workspace() {
    let fixture = Fixture::start("https://provider.example/authorize").await;
    let vault = FileKeyVault::new(fixture.dir.join("vault.json"));
    let old = sign_up(&vault, &fixture.url, EMAIL, PASSWORD, "Mine", "mac")
        .await
        .unwrap();

    let verified = fixture.verified().await;
    let refused = verified.finish(None).await.unwrap_err();
    assert!(
        matches!(refused, BrowserSignInError::PasswordRequired { ref email } if email == EMAIL)
    );
    let wrong = verified.finish(Some("wrong-password")).await.unwrap_err();
    assert!(matches!(
        wrong,
        BrowserSignInError::Sync(SyncError::RelayStatus { status: 401, .. })
    ));
    let auth = verified.finish(Some(PASSWORD)).await.unwrap();

    let signed_in = open_session(&vault, &fixture.url, auth, "Unused", "mac")
        .await
        .unwrap();
    let SignIn::Ready(signed_in) = signed_in else {
        panic!("this device already has the key");
    };
    assert!(!signed_in.is_new_workspace);
    assert_eq!(signed_in.session.workspace_id, old.session.workspace_id);
}

#[tokio::test]
async fn an_account_without_a_password_is_deleted_by_signing_in_once_more() {
    let fixture = Fixture::start("https://provider.example/authorize").await;
    let auth = fixture.verified().await.finish(None).await.unwrap();
    let vault = FileKeyVault::new(fixture.dir.join("vault.json"));
    open_session(&vault, &fixture.url, auth, "Studio", "mac")
        .await
        .unwrap();
    let session = vault.load_session().unwrap().unwrap();
    let options = deletion_options(&relay_of(&session)).await.unwrap();
    assert!(!options.has_password);
    assert_eq!(options.providers, [SocialProvider::Google]);

    // One that was not started for this proves nothing here.
    let ordinary = fixture.verified().await.into_ownership_proof();
    assert!(matches!(
        delete_account(&relay_of(&session), ordinary).await,
        Err(DeleteAccountError::SignInExpired)
    ));

    let sign_in = BrowserSignIn::start_deletion(&relay_of(&session), SocialProvider::Google)
        .await
        .unwrap();
    fixture.browse(&sign_in, "code=abc").await;
    let proof = sign_in.wait().await.unwrap().into_ownership_proof();
    let gone = delete_account(&relay_of(&session), proof).await.unwrap();
    gone.forget(&session, &vault, &fixture.dir, None).unwrap();
    assert!(vault.load_session().unwrap().is_none());
    assert!(matches!(
        deletion_options(&relay_of(&session)).await,
        Err(DeleteAccountError::SessionEnded)
    ));
}

#[tokio::test]
async fn cancelling_in_the_browser_ends_the_wait() {
    let fixture = Fixture::start("https://provider.example/authorize").await;
    let sign_in = fixture.begin().await;
    let page = fixture.browse(&sign_in, "error=access_denied").await;
    assert!(page.contains("not signed in"));
    assert!(matches!(
        sign_in.wait().await,
        Err(BrowserSignInError::Cancelled)
    ));
}

#[tokio::test]
async fn other_web_pages_cannot_answer_for_the_relay() {
    let fixture = Fixture::start("https://provider.example/authorize").await;
    let sign_in = fixture.begin().await;
    let page = Url::parse(sign_in.authorize_url()).unwrap();
    let state = page.query_pairs().find(|(n, _)| n == "state").unwrap().1;
    *fixture.nonce.lock().await = "wrong".into();
    let browser = Client::builder().redirect(Policy::none()).build().unwrap();
    let callback = format!(
        "{}/v1/auth/social/callback/google?code=abc&state={state}",
        fixture.url
    );
    let response = browser.get(callback).send().await.unwrap();
    let mut address = Url::parse(response.headers()["location"].to_str().unwrap()).unwrap();
    let genuine = address.clone();
    address.set_query(Some("code=forged&state=guess"));
    let forged = browser.get(address).send().await.unwrap();
    assert_eq!(forged.status(), StatusCode::NOT_FOUND);

    browser.get(genuine).send().await.unwrap();
    assert!(matches!(
        sign_in.wait().await,
        Err(BrowserSignInError::Failed)
    ));
}

#[tokio::test]
async fn only_secure_web_pages_are_opened() {
    let fixture = Fixture::start("file:///Applications/Calculator.app").await;
    let refused = BrowserSignIn::start(&fixture.url, SocialProvider::Google).await;
    assert!(matches!(refused, Err(BrowserSignInError::UnsafeAddress)));
}
