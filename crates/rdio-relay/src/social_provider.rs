//! Asks Google or Apple who somebody is, with the `OpenID` Connect authorization code flow.
//!
//! The ID token comes straight from the provider over TLS, which proves where it came from, so its
//! signature needs no further check (`OpenID` Connect Core, section 3.1.3.7).

use std::{fmt, time::Duration};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use p256::ecdsa::SigningKey;
use rdio_protocol::SocialProvider;
use reqwest::{redirect::Policy, Client, Url};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{account_routes::normalize_email, auth::pkce_challenge, jwt};

const TIMEOUT: Duration = Duration::from_secs(15);
const CLIENT_SECRET_LIFETIME_SECS: i64 = 5 * 60;
/// How far the provider's clock may differ from ours.
const CLOCK_SKEW_SECS: i64 = 60;
const APPLE_ISSUER: &str = "https://appleid.apple.com";

/// Where a provider answers. Tests use their own.
#[derive(Clone, Debug)]
pub struct Endpoints {
    pub authorize: String,
    pub token: String,
    /// Where to end the connection between a person and this app, if the provider asks for that
    /// when they delete their account.
    pub revoke: Option<String>,
}

#[derive(Clone)]
pub enum Credentials {
    Secret(String),
    /// Apple wants a fresh secret, signed with this key, instead of a fixed one.
    AppleKey {
        key: SigningKey,
        key_id: String,
        team_id: String,
    },
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credentials(..)")
    }
}

/// One provider, and how this relay identifies itself there.
#[derive(Clone)]
pub struct Provider {
    kind: SocialProvider,
    client_id: String,
    credentials: Credentials,
    endpoints: Endpoints,
    redirect_uri: String,
    client: Client,
}

impl fmt::Debug for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Provider")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// Values made for one sign-in, which tie the provider's answer to it.
#[derive(Clone)]
pub(crate) struct Challenge {
    pub(crate) state: String,
    pub(crate) nonce: String,
    pub(crate) pkce_verifier: String,
}

/// Who the provider says signed in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Identity {
    pub(crate) provider: SocialProvider,
    /// The provider's permanent ID for this person. Unlike an email, it never changes hands.
    pub(crate) subject: String,
    /// Only present if the provider verified it.
    pub(crate) email: Option<String>,
}

/// Stands for the connection between a person and this app at the provider.
#[derive(Clone)]
pub(crate) struct ConnectionToken {
    value: String,
    hint: &'static str,
}

#[derive(Deserialize)]
struct TokenResponse {
    #[serde(rename = "id_token")]
    id: String,
    #[serde(rename = "refresh_token")]
    refresh: Option<String>,
    #[serde(rename = "access_token")]
    access: Option<String>,
}

impl TokenResponse {
    fn into_connection_token(self) -> Option<ConnectionToken> {
        let token =
            |value: Option<String>, hint| value.map(|value| ConnectionToken { value, hint });
        token(self.refresh, "refresh_token").or(token(self.access, "access_token"))
    }
}

#[derive(Deserialize)]
struct Claims {
    iss: String,
    aud: String,
    sub: String,
    exp: i64,
    nonce: Option<String>,
    email: Option<String>,
    /// Apple may send this as text.
    #[serde(default)]
    email_verified: Value,
}

impl Provider {
    pub fn new(
        kind: SocialProvider,
        client_id: String,
        credentials: Credentials,
        endpoints: Endpoints,
        public_url: &str,
    ) -> Result<Self, String> {
        let client = Client::builder()
            .timeout(TIMEOUT)
            .redirect(Policy::none())
            .build()
            .map_err(|e| format!("sign-in client: {e}"))?;
        Url::parse(&endpoints.authorize).map_err(|e| format!("sign-in address: {e}"))?;
        Ok(Self {
            kind,
            client_id,
            credentials,
            endpoints,
            redirect_uri: format!(
                "{}/v1/auth/social/callback/{}",
                public_url.trim_end_matches('/'),
                kind.as_str()
            ),
            client,
        })
    }

    /// Reads the providers that are configured. Each one is optional, but not half of one.
    pub(crate) fn all_from_vars(var: impl Fn(&str) -> Option<String>) -> Result<Vec<Self>, String> {
        let var = |name: &str| var(name).filter(|value| !value.trim().is_empty());
        let required = |name: &str, because: &str| {
            var(name).ok_or_else(|| format!("{because} is set but {name} is not"))
        };
        let public_url = |because: &str| {
            let url = required("RDIO_PUBLIC_URL", because)?;
            if url.starts_with("https://") {
                Ok(url)
            } else {
                Err("RDIO_PUBLIC_URL must start with https://".to_owned())
            }
        };
        let mut providers = Vec::new();
        if let Some(client_id) = var("RDIO_GOOGLE_CLIENT_ID") {
            let because = "RDIO_GOOGLE_CLIENT_ID";
            providers.push(Self::new(
                SocialProvider::Google,
                client_id,
                Credentials::Secret(required("RDIO_GOOGLE_CLIENT_SECRET", because)?),
                Endpoints {
                    authorize: "https://accounts.google.com/o/oauth2/v2/auth".into(),
                    token: "https://oauth2.googleapis.com/token".into(),
                    revoke: None,
                },
                &public_url(because)?,
            )?);
        }
        if let Some(client_id) = var("RDIO_APPLE_SERVICES_ID") {
            let because = "RDIO_APPLE_SERVICES_ID";
            let key = jwt::parse_apple_key(&required("RDIO_APPLE_KEY", because)?)
                .ok_or("RDIO_APPLE_KEY is not a valid Apple .p8 key")?;
            providers.push(Self::new(
                SocialProvider::Apple,
                client_id,
                Credentials::AppleKey {
                    key,
                    key_id: required("RDIO_APPLE_KEY_ID", because)?,
                    team_id: required("RDIO_APPLE_TEAM_ID", because)?,
                },
                Endpoints {
                    authorize: "https://appleid.apple.com/auth/authorize".into(),
                    token: "https://appleid.apple.com/auth/token".into(),
                    revoke: Some("https://appleid.apple.com/auth/revoke".into()),
                },
                &public_url(because)?,
            )?);
        }
        Ok(providers)
    }

    pub(crate) fn kind(&self) -> SocialProvider {
        self.kind
    }

    /// The page where the person signs in. It asks for their email and nothing else.
    pub(crate) fn authorize_url(&self, challenge: &Challenge) -> Result<String, String> {
        let mut url = Url::parse(&self.endpoints.authorize).map_err(|e| e.to_string())?;
        url.query_pairs_mut()
            .append_pair("client_id", &self.client_id)
            .append_pair("redirect_uri", &self.redirect_uri)
            .append_pair("response_type", "code")
            .append_pair("state", &challenge.state)
            .append_pair("nonce", &challenge.nonce);
        match self.kind {
            SocialProvider::Google => url
                .query_pairs_mut()
                .append_pair("scope", "openid email")
                .append_pair("prompt", "select_account")
                .append_pair("code_challenge", &pkce_challenge(&challenge.pkce_verifier))
                .append_pair("code_challenge_method", "S256"),
            // Apple requires `form_post` when asking for an email, and does not document PKCE.
            SocialProvider::Apple => url
                .query_pairs_mut()
                .append_pair("scope", "email")
                .append_pair("response_mode", "form_post"),
        };
        Ok(url.into())
    }

    /// Trades the provider's code for the person's identity, and a token to disconnect them with.
    pub(crate) async fn identify(
        &self,
        code: &str,
        challenge: &Challenge,
        now: i64,
    ) -> Result<(Identity, Option<ConnectionToken>), String> {
        let secret = self.client_secret(now);
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("client_id", &self.client_id),
            ("client_secret", &secret),
            ("redirect_uri", &self.redirect_uri),
        ];
        if self.kind == SocialProvider::Google {
            form.push(("code_verifier", &challenge.pkce_verifier));
        }
        let response = self
            .client
            .post(&self.endpoints.token)
            .form(&form)
            .send()
            .await
            .map_err(|e| format!("token request: {e}"))?;
        let status = response.status();
        if !status.is_success() {
            return Err(format!("token request was refused with {status}"));
        }
        let token: TokenResponse = response
            .json()
            .await
            .map_err(|e| format!("token response: {e}"))?;
        let identity = self.check_claims(decode_claims(&token.id)?, &challenge.nonce, now)?;
        Ok((identity, token.into_connection_token()))
    }

    /// Ends the person's connection to this app, if this provider asks for that.
    pub(crate) async fn disconnect(
        &self,
        token: Option<&ConnectionToken>,
        now: i64,
    ) -> Result<(), String> {
        let Some(address) = &self.endpoints.revoke else {
            return Ok(());
        };
        let token = token.ok_or("the provider sent no token to revoke")?;
        let response = self
            .client
            .post(address)
            .form(&[
                ("client_id", self.client_id.as_str()),
                ("client_secret", &self.client_secret(now)),
                ("token", &token.value),
                ("token_type_hint", token.hint),
            ])
            .send()
            .await
            .map_err(|e| format!("revoke request: {e}"))?;
        let status = response.status();
        if status.is_success() {
            Ok(())
        } else {
            Err(format!("revoke request was refused with {status}"))
        }
    }

    fn client_secret(&self, now: i64) -> String {
        match &self.credentials {
            Credentials::Secret(secret) => secret.clone(),
            Credentials::AppleKey {
                key,
                key_id,
                team_id,
            } => jwt::sign_es256(
                key,
                key_id,
                &json!({
                    "iss": team_id,
                    "iat": now,
                    "exp": now + CLIENT_SECRET_LIFETIME_SECS,
                    "aud": APPLE_ISSUER,
                    "sub": self.client_id,
                }),
            ),
        }
    }

    fn check_claims(&self, claims: Claims, nonce: &str, now: i64) -> Result<Identity, String> {
        let issuers: &[&str] = match self.kind {
            SocialProvider::Google => &["https://accounts.google.com", "accounts.google.com"],
            SocialProvider::Apple => &[APPLE_ISSUER],
        };
        if !issuers.contains(&claims.iss.as_str()) {
            return Err("ID token has the wrong issuer".into());
        }
        if claims.aud != self.client_id {
            return Err("ID token is for another app".into());
        }
        if claims.exp + CLOCK_SKEW_SECS <= now {
            return Err("ID token has expired".into());
        }
        if claims.nonce.as_deref() != Some(nonce) {
            return Err("ID token is for another sign-in".into());
        }
        if claims.sub.is_empty() {
            return Err("ID token names nobody".into());
        }
        let verified =
            claims.email_verified == json!(true) || claims.email_verified == json!("true");
        Ok(Identity {
            provider: self.kind,
            subject: claims.sub,
            email: claims
                .email
                .filter(|_| verified)
                .and_then(|email| normalize_email(&email)),
        })
    }
}

fn decode_claims(id_token: &str) -> Result<Claims, String> {
    let payload = id_token.split('.').nth(1).ok_or("ID token is malformed")?;
    let bytes = URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| "ID token is malformed")?;
    serde_json::from_slice(&bytes).map_err(|e| format!("ID token claims: {e}"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    const NOW: i64 = 1_800_000_000;

    fn google() -> Provider {
        let vars = HashMap::from([
            ("RDIO_GOOGLE_CLIENT_ID", "our-app"),
            ("RDIO_GOOGLE_CLIENT_SECRET", "secret"),
            ("RDIO_PUBLIC_URL", "https://relay.example.com/"),
        ]);
        Provider::all_from_vars(|name| vars.get(name).map(ToString::to_string))
            .unwrap()
            .remove(0)
    }

    fn claims(changes: &Value) -> Claims {
        let mut claims = json!({
            "iss": "https://accounts.google.com", "aud": "our-app", "sub": "42",
            "exp": NOW + 300, "nonce": "n", "email": "Sam@Example.com", "email_verified": true,
        });
        for (name, value) in changes.as_object().unwrap() {
            claims[name] = value.clone();
        }
        serde_json::from_value(claims).unwrap()
    }

    #[test]
    fn a_good_token_identifies_the_person() {
        let identity = google().check_claims(claims(&json!({})), "n", NOW).unwrap();
        assert_eq!(identity.subject, "42");
        assert_eq!(identity.email.as_deref(), Some("sam@example.com"));
    }

    #[test]
    fn tokens_meant_for_anything_else_are_refused() {
        for change in [
            json!({ "iss": "https://evil.example" }),
            json!({ "aud": "another-app" }),
            json!({ "exp": NOW - 61 }),
            json!({ "nonce": "another" }),
            json!({ "nonce": null }),
            json!({ "sub": "" }),
        ] {
            let result = google().check_claims(claims(&change), "n", NOW);
            assert!(result.is_err(), "accepted {change}");
        }
    }

    #[test]
    fn only_verified_emails_are_used() {
        let email = |verified: Value| {
            let claims = claims(&json!({ "email_verified": verified }));
            google().check_claims(claims, "n", NOW).unwrap().email
        };
        assert!(email(json!("true")).is_some());
        for unverified in [json!(false), json!("false"), json!(null)] {
            assert_eq!(email(unverified), None);
        }
    }

    #[test]
    fn the_sign_in_page_asks_only_for_an_email() {
        let challenge = Challenge {
            state: "s".into(),
            nonce: "n".into(),
            pkce_verifier: "v".into(),
        };
        let url = Url::parse(&google().authorize_url(&challenge).unwrap()).unwrap();
        let query: HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(query["scope"], "openid email");
        assert_eq!(
            query["redirect_uri"],
            "https://relay.example.com/v1/auth/social/callback/google"
        );
        assert_eq!(query["code_challenge"], pkce_challenge("v"));
        assert!(!query
            .values()
            .any(|value| value == "v" || value == "secret"));
    }

    #[test]
    fn a_half_configured_provider_is_an_error() {
        let only = |name: &'static str| {
            Provider::all_from_vars(move |asked| (asked == name).then(|| "x".to_owned()))
        };
        assert!(only("RDIO_GOOGLE_CLIENT_ID").is_err());
        assert!(only("RDIO_APPLE_SERVICES_ID").is_err());
        assert!(only("UNRELATED").unwrap().is_empty());

        let insecure = Provider::all_from_vars(|name| match name {
            "RDIO_PUBLIC_URL" => Some("http://relay.example.com".into()),
            _ if name.starts_with("RDIO_GOOGLE") => Some("x".into()),
            _ => None,
        });
        assert!(insecure.unwrap_err().contains("https"));
    }
}
