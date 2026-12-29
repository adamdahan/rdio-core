//! Apple Push Notification service client.

use std::{
    fmt,
    sync::Mutex,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use futures_util::future::BoxFuture;
use p256::ecdsa::SigningKey;
use reqwest::{Client, StatusCode};
use serde_json::{json, Value};

use crate::{
    jwt,
    push::{PushEnvironment, PushError, PushSender, PushTarget},
};

const DEFAULT_TOPIC: &str = "sh.rdio.ios";
const TIMEOUT: Duration = Duration::from_secs(15);
/// Apple accepts a signed token for an hour, and refuses frequent new ones.
const TOKEN_LIFETIME_SECS: u64 = 50 * 60;
/// Apple keeps trying a phone that is off for this long.
const EXPIRY_SECS: u64 = 24 * 60 * 60;

pub(crate) struct ApnsConfig {
    key: SigningKey,
    key_id: String,
    team_id: String,
    topic: String,
}

impl fmt::Debug for ApnsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApnsConfig(..)")
    }
}

impl ApnsConfig {
    pub(crate) fn from_vars(var: impl Fn(&str) -> Option<String>) -> Result<Option<Self>, String> {
        let var = |name| var(name).filter(|value| !value.trim().is_empty());
        let Some(pem) = var("RDIO_APNS_KEY") else {
            return Ok(None);
        };
        let required = |name| var(name).ok_or(format!("RDIO_APNS_KEY is set but {name} is not"));
        Ok(Some(Self {
            key: jwt::parse_apple_key(&pem).ok_or("RDIO_APNS_KEY is not a valid Apple .p8 key")?,
            key_id: required("RDIO_APNS_KEY_ID")?,
            team_id: required("RDIO_APNS_TEAM_ID")?,
            topic: var("RDIO_APNS_TOPIC").unwrap_or_else(|| DEFAULT_TOPIC.into()),
        }))
    }
}

pub(crate) struct Apns {
    config: ApnsConfig,
    client: Client,
    sandbox: String,
    production: String,
    provider_token: Mutex<Option<(u64, String)>>,
}

impl fmt::Debug for Apns {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Apns(..)")
    }
}

impl Apns {
    pub(crate) fn new(config: ApnsConfig) -> Result<Self, String> {
        Self::with_servers(
            config,
            "https://api.sandbox.push.apple.com",
            "https://api.push.apple.com",
        )
    }

    fn with_servers(config: ApnsConfig, sandbox: &str, production: &str) -> Result<Self, String> {
        let client = Client::builder()
            .http2_prior_knowledge()
            .timeout(TIMEOUT)
            .build()
            .map_err(|e| format!("push client: {e}"))?;
        Ok(Self {
            config,
            client,
            sandbox: sandbox.into(),
            production: production.into(),
            provider_token: Mutex::new(None),
        })
    }

    /// Returns the cached signature that identifies us to Apple, renewing it before it expires.
    fn provider_token(&self, now: u64) -> Result<String, PushError> {
        let mut cached = self
            .provider_token
            .lock()
            .map_err(|_| PushError::Failed("token lock poisoned".into()))?;
        if let Some((issued, token)) = cached.as_ref() {
            if now.saturating_sub(*issued) < TOKEN_LIFETIME_SECS {
                return Ok(token.clone());
            }
        }
        let token = jwt::sign_es256(
            &self.config.key,
            &self.config.key_id,
            &json!({ "iss": self.config.team_id, "iat": now }),
        );
        *cached = Some((now, token.clone()));
        Ok(token)
    }

    async fn deliver(&self, target: &PushTarget) -> Result<(), PushError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| PushError::Failed("clock is before 1970".into()))?
            .as_secs();
        let server = match target.environment {
            PushEnvironment::Sandbox => &self.sandbox,
            PushEnvironment::Production => &self.production,
        };
        let response = self
            .client
            .post(format!("{server}/3/device/{}", target.token))
            .bearer_auth(self.provider_token(now)?)
            .header("apns-topic", &self.config.topic)
            .header("apns-push-type", "alert")
            .header("apns-priority", "10")
            .header("apns-expiration", (now + EXPIRY_SECS).to_string())
            // A newer alert replaces the one already on the phone.
            .header("apns-collapse-id", "messages")
            .json(&alert_payload())
            .send()
            .await
            // The URL holds the phone's token, which must stay out of the logs.
            .map_err(|e| PushError::Failed(e.without_url().to_string()))?;
        let status = response.status();
        if status.is_success() {
            return Ok(());
        }
        let body: Value = response.json().await.unwrap_or_default();
        let reason = body["reason"].as_str().unwrap_or("unknown reason");
        if status == StatusCode::GONE || reason == "BadDeviceToken" {
            return Err(PushError::Unregistered);
        }
        if reason == "ExpiredProviderToken" {
            if let Ok(mut cached) = self.provider_token.lock() {
                *cached = None;
            }
        }
        Err(PushError::Failed(format!("{status}: {reason}")))
    }
}

impl PushSender for Apns {
    fn send<'a>(&'a self, target: &'a PushTarget) -> BoxFuture<'a, Result<(), PushError>> {
        Box::pin(self.deliver(target))
    }
}

/// The same for everyone: it must not reveal anything about the message.
fn alert_payload() -> Value {
    json!({
        "aps": {
            "alert": { "title": "rdio", "body": "You have new messages." },
            "sound": "default",
            "thread-id": "messages",
        }
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::{collections::HashMap, sync::Arc};

    use axum::{
        extract::{Path, State},
        http::HeaderMap,
        routing::post,
        Json, Router,
    };
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use p256::{
        ecdsa::{signature::Verifier, Signature, VerifyingKey},
        pkcs8::{EncodePrivateKey, LineEnding},
    };
    use rand_core::{OsRng, RngCore};

    use super::*;

    type Received = Arc<Mutex<Vec<(String, HeaderMap, Value)>>>;

    fn vars() -> (HashMap<&'static str, String>, VerifyingKey) {
        let mut secret = [0u8; 32];
        OsRng.fill_bytes(&mut secret);
        let key = SigningKey::from_slice(&secret).unwrap();
        let pem = key.to_pkcs8_pem(LineEnding::LF).unwrap().to_string();
        let vars = HashMap::from([
            ("RDIO_APNS_KEY", pem),
            ("RDIO_APNS_KEY_ID", "KEY123".into()),
            ("RDIO_APNS_TEAM_ID", "TEAM123".into()),
        ]);
        (vars, *key.verifying_key())
    }

    fn config(vars: &HashMap<&str, String>) -> Result<Option<ApnsConfig>, String> {
        ApnsConfig::from_vars(|name| vars.get(name).cloned())
    }

    async fn apple(
        State(received): State<Received>,
        Path(token): Path<String>,
        headers: HeaderMap,
        Json(body): Json<Value>,
    ) -> (axum::http::StatusCode, Json<Value>) {
        let (status, reason) = match token.as_str() {
            "gone" => (410, "Unregistered"),
            "bad" => (400, "BadDeviceToken"),
            "busy" => (429, "TooManyRequests"),
            _ => (200, ""),
        };
        received.lock().unwrap().push((token, headers, body));
        let status = axum::http::StatusCode::from_u16(status).unwrap();
        (status, Json(json!({ "reason": reason })))
    }

    async fn client() -> (Apns, Received, VerifyingKey) {
        let received = Received::default();
        let app = Router::new()
            .route("/3/device/{token}", post(apple))
            .with_state(received.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sandbox = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let (vars, key) = vars();
        let config = config(&vars).unwrap().unwrap();
        let apns = Apns::with_servers(config, &sandbox, "http://127.0.0.1:1").unwrap();
        (apns, received, key)
    }

    fn phone(token: &str) -> PushTarget {
        PushTarget::from_row(token.into(), "sandbox")
    }

    #[tokio::test]
    async fn sends_a_signed_alert_that_reveals_nothing() {
        let (apns, received, key) = client().await;
        assert_eq!(apns.send(&phone("abc")).await, Ok(()));

        let received = received.lock().unwrap();
        let (token, headers, body) = &received[0];
        assert_eq!(token, "abc");
        assert_eq!(headers["apns-topic"], "sh.rdio.ios");
        assert_eq!(headers["apns-push-type"], "alert");
        assert_eq!(*body, alert_payload());

        let jwt = headers["authorization"].to_str().unwrap();
        let (unsigned, signature) = jwt
            .strip_prefix("Bearer ")
            .unwrap()
            .rsplit_once('.')
            .unwrap();
        let signature = URL_SAFE_NO_PAD.decode(signature).unwrap();
        let signature = Signature::from_slice(&signature).unwrap();
        key.verify(unsigned.as_bytes(), &signature).unwrap();
        let claims = URL_SAFE_NO_PAD.decode(unsigned.split_once('.').unwrap().1);
        let claims: Value = serde_json::from_slice(&claims.unwrap()).unwrap();
        assert_eq!(claims["iss"], "TEAM123");
    }

    #[tokio::test]
    async fn tells_dead_phones_from_temporary_failures() {
        let (apns, _, _) = client().await;
        assert_eq!(
            apns.send(&phone("gone")).await,
            Err(PushError::Unregistered)
        );
        assert_eq!(apns.send(&phone("bad")).await, Err(PushError::Unregistered));
        let busy = apns.send(&phone("busy")).await;
        assert!(matches!(busy, Err(PushError::Failed(reason)) if reason.contains("TooMany")));
    }

    #[tokio::test]
    async fn errors_never_contain_the_phones_token() {
        let (apns, _, _) = client().await;
        let unreachable = PushTarget::from_row("secret".into(), "production");
        let error = apns.send(&unreachable).await;
        assert!(matches!(error, Err(PushError::Failed(reason)) if !reason.contains("secret")));
    }

    #[tokio::test]
    async fn renews_its_signature_only_when_needed() {
        let (apns, _, _) = client().await;
        let first = apns.provider_token(1_000).unwrap();
        assert_eq!(apns.provider_token(1_000 + 60).unwrap(), first);
        assert_ne!(
            apns.provider_token(1_000 + TOKEN_LIFETIME_SECS).unwrap(),
            first
        );
    }

    #[test]
    fn push_is_off_without_a_key_and_refuses_half_a_configuration() {
        assert!(config(&HashMap::new()).unwrap().is_none());
        let (mut vars, _) = vars();
        let escaped = vars["RDIO_APNS_KEY"].replace('\n', "\\n");
        vars.insert("RDIO_APNS_KEY", escaped);
        assert!(config(&vars).unwrap().is_some());
        vars.remove("RDIO_APNS_TEAM_ID");
        assert!(config(&vars).unwrap_err().contains("RDIO_APNS_TEAM_ID"));
        let nonsense = HashMap::from([("RDIO_APNS_KEY", "nonsense".to_owned())]);
        assert!(config(&nonsense).is_err());
    }
}
