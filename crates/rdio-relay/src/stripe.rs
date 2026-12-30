//! Talks to Stripe, which handles payments. Cards never reach the relay, and Stripe is told nothing
//! about a workspace but its ID and how much storage it pays for.

use std::{collections::HashMap, fmt, sync::Arc, time::Duration};

use hmac::{Hmac, Mac};
use reqwest::{redirect::Policy, Client, Method, RequestBuilder};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use tracing::warn;

use crate::billing::Subscription;

const TIMEOUT: Duration = Duration::from_secs(15);
/// What the answers look like depends on this.
const API_VERSION: &str = "2026-12-16.endive";
/// An older message could be one that somebody recorded and sends again.
const MAX_MESSAGE_AGE_SECS: i64 = 5 * 60;

/// How to reach Stripe, and what is for sale there.
#[derive(Clone)]
pub struct StripeSettings {
    pub key: String,
    /// Proves that a message is from Stripe.
    pub webhook_secret: String,
    /// The IDs of the prices for sale, in the order to show them. Each has to renew by itself, and
    /// say in its metadata how much it is for, such as `storage_gb` = `10`.
    pub prices: Vec<String>,
    /// The ID of the settings of Stripe's page to manage a subscription.
    pub portal: String,
    /// The relay's own address, where people come back to.
    pub public_url: String,
    /// Tests use their own.
    pub api_url: String,
}

impl StripeSettings {
    /// Reads the settings. Returns `None` if there is no key, and an error if others are missing.
    pub fn from_env() -> Result<Option<Self>, String> {
        Self::from_vars(|name| std::env::var(name).ok())
    }

    fn from_vars(var: impl Fn(&str) -> Option<String>) -> Result<Option<Self>, String> {
        let var = |name: &str| var(name).filter(|value| !value.trim().is_empty());
        let Some(key) = var("RDIO_STRIPE_KEY") else {
            return Ok(None);
        };
        let required = |name: &str| {
            var(name).ok_or_else(|| format!("RDIO_STRIPE_KEY is set but {name} is not"))
        };
        let is_test = key.starts_with("sk_test_") || key.starts_with("rk_test_");
        if !is_test && var("RDIO_STRIPE_LIVE").as_deref() != Some("true") {
            return Err(
                "RDIO_STRIPE_KEY is not a test key, and RDIO_STRIPE_LIVE is not true".to_owned(),
            );
        }
        let public_url = required("RDIO_PUBLIC_URL")?;
        if !public_url.starts_with("https://") {
            return Err("RDIO_PUBLIC_URL must start with https://".to_owned());
        }
        let prices = required("RDIO_STRIPE_PRICES")?;
        let prices = prices.split(',').map(|id| id.trim().to_owned()).collect();
        Ok(Some(Self {
            key,
            webhook_secret: required("RDIO_STRIPE_WEBHOOK_SECRET")?,
            prices,
            portal: required("RDIO_STRIPE_PORTAL")?,
            public_url,
            api_url: "https://api.stripe.com".to_owned(),
        }))
    }
}

impl fmt::Debug for StripeSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StripeSettings(..)")
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Stripe {
    settings: Arc<StripeSettings>,
    client: Client,
}

#[derive(Deserialize)]
struct List<T> {
    data: Vec<T>,
}

#[derive(Deserialize)]
struct Id {
    id: String,
}

#[derive(Deserialize)]
struct Page {
    url: String,
}

/// A size of storage that can be bought.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Offer {
    pub(crate) id: String,
    pub(crate) storage_bytes: i64,
    /// For each `interval`, in the smallest unit of the currency, such as cents.
    amount: i64,
    currency: String,
    /// Such as `month`.
    interval: String,
}

#[derive(Deserialize)]
struct RawPrice {
    id: String,
    unit_amount: Option<i64>,
    currency: String,
    recurring: Option<Recurring>,
    #[serde(default)]
    metadata: HashMap<String, String>,
}

#[derive(Deserialize)]
struct Recurring {
    interval: String,
}

impl RawPrice {
    fn storage_bytes(&self) -> Option<i64> {
        let gb: i64 = self.metadata.get("storage_gb")?.trim().parse().ok()?;
        (gb > 0).then(|| gb.checked_mul(1_000_000_000)).flatten()
    }

    fn into_offer(self) -> Result<Offer, String> {
        let storage_bytes = self
            .storage_bytes()
            .ok_or_else(|| format!("price {} has no storage_gb in its metadata", self.id))?;
        let (Some(amount), Some(Recurring { interval })) = (self.unit_amount, self.recurring)
        else {
            return Err(format!("price {} does not renew by itself", self.id));
        };
        Ok(Offer {
            id: self.id,
            storage_bytes,
            amount,
            currency: self.currency,
            interval,
        })
    }
}

#[derive(Deserialize)]
struct RawSubscription {
    status: String,
    created: i64,
    cancel_at: Option<i64>,
    #[serde(default)]
    cancel_at_period_end: bool,
    items: List<Item>,
}

#[derive(Deserialize)]
struct Item {
    current_period_end: Option<i64>,
    price: RawPrice,
}

impl From<RawSubscription> for Subscription {
    fn from(raw: RawSubscription) -> Self {
        let item = raw.items.data.into_iter().next();
        let renews_at = item.as_ref().and_then(|item| item.current_period_end);
        let is_paid = Self::is_paid(&raw.status);
        let storage_bytes = item.and_then(|item| item.price.storage_bytes());
        if is_paid && storage_bytes.is_none() {
            warn!("somebody pays for a price without storage_gb in its metadata");
        }
        Self {
            storage_bytes: storage_bytes.filter(|_| is_paid),
            status: raw.status,
            renews_at,
            cancels_at: raw
                .cancel_at
                .or(renews_at.filter(|_| raw.cancel_at_period_end)),
            files_kept_until: None,
        }
    }
}

impl Stripe {
    pub(crate) fn new(settings: StripeSettings) -> Result<Self, String> {
        let client = Client::builder()
            .timeout(TIMEOUT)
            .redirect(Policy::none())
            .build()
            .map_err(|e| format!("Stripe client: {e}"))?;
        Ok(Self {
            settings: Arc::new(settings),
            client,
        })
    }

    /// Creates a customer for the workspace. Asking twice within a day creates one.
    pub(crate) async fn create_customer(&self, workspace: &str) -> Result<String, String> {
        let request = self
            .request(Method::POST, "customers")
            .header("Idempotency-Key", format!("rdio-customer-{workspace}"))
            .form(&[("metadata[workspace_id]", workspace)]);
        send::<Id>(request).await.map(|customer| customer.id)
    }

    /// Also ends the customer's subscriptions at once. A customer that is already gone is fine.
    pub(crate) async fn delete_customer(&self, customer: &str) -> Result<(), String> {
        let request = self.request(Method::DELETE, &format!("customers/{customer}"));
        let response = request.send().await.map_err(unreachable_error)?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(());
        }
        read::<Id>(response).await.map(|_| ())
    }

    /// The customer's subscription that counts, if there ever was one.
    pub(crate) async fn subscription(
        &self,
        customer: &str,
    ) -> Result<Option<Subscription>, String> {
        let request = self.request(Method::GET, "subscriptions").query(&[
            ("customer", customer),
            ("status", "all"),
            ("limit", "100"),
        ]);
        let found = send::<List<RawSubscription>>(request).await?;
        let found = found.data.into_iter().map(|raw| {
            let created = raw.created;
            (Subscription::from(raw), created)
        });
        Ok(found
            .max_by_key(|(subscription, created)| (subscription.importance(), *created))
            .map(|(subscription, _)| subscription))
    }

    /// Opens Stripe's page to subscribe, and closes any that is still open. Otherwise somebody
    /// could pay on both.
    pub(crate) async fn open_checkout(
        &self,
        workspace: &str,
        customer: &str,
        price: &str,
    ) -> Result<String, String> {
        let open = self
            .request(Method::GET, "checkout/sessions")
            .query(&[("customer", customer), ("status", "open")]);
        for page in send::<List<Id>>(open).await?.data {
            let path = format!("checkout/sessions/{}/expire", page.id);
            send::<Id>(self.request(Method::POST, &path)).await?;
        }
        let back = self.return_url();
        let paid = format!("{back}?paid=1");
        let request = self.request(Method::POST, "checkout/sessions").form(&[
            ("mode", "subscription"),
            ("customer", customer),
            ("client_reference_id", workspace),
            ("line_items[0][price]", price),
            ("line_items[0][quantity]", "1"),
            ("subscription_data[metadata][workspace_id]", workspace),
            ("success_url", &paid),
            ("cancel_url", &back),
        ]);
        send::<Page>(request).await.map(|page| page.url)
    }

    /// Opens Stripe's page to change the size or the card, see invoices or cancel.
    pub(crate) async fn open_portal(&self, customer: &str) -> Result<String, String> {
        let request = self
            .request(Method::POST, "billing_portal/sessions")
            .form(&[
                ("customer", customer),
                ("configuration", &self.settings.portal),
                ("return_url", &self.return_url()),
            ]);
        send::<Page>(request).await.map(|page| page.url)
    }

    pub(crate) async fn offers(&self) -> Result<Vec<Offer>, String> {
        let mut offers = Vec::new();
        for id in &self.settings.prices {
            let price: RawPrice = send(self.request(Method::GET, &format!("prices/{id}"))).await?;
            offers.push(price.into_offer()?);
        }
        Ok(offers)
    }

    /// Which customer a message is about, or `None` if about no customer. Fails if the message is
    /// not from Stripe.
    pub(crate) fn customer_in_message(
        &self,
        body: &[u8],
        signature: &str,
        now: i64,
    ) -> Result<Option<String>, &'static str> {
        if !is_from_stripe(&self.settings.webhook_secret, body, signature, now) {
            return Err("not signed by Stripe");
        }
        let message: Value = serde_json::from_slice(body).map_err(|_| "not a Stripe message")?;
        let customer = message.pointer("/data/object/customer");
        Ok(customer.and_then(Value::as_str).map(str::to_owned))
    }

    fn return_url(&self) -> String {
        let public_url = self.settings.public_url.trim_end_matches('/');
        format!("{public_url}/v1/billing/done")
    }

    fn request(&self, method: Method, path: &str) -> RequestBuilder {
        self.client
            .request(method, format!("{}/v1/{path}", self.settings.api_url))
            .bearer_auth(&self.settings.key)
            .header("Stripe-Version", API_VERSION)
    }
}

async fn send<T: for<'de> Deserialize<'de>>(request: RequestBuilder) -> Result<T, String> {
    read(request.send().await.map_err(unreachable_error)?).await
}

async fn read<T: for<'de> Deserialize<'de>>(response: reqwest::Response) -> Result<T, String> {
    let status = response.status();
    if status.is_success() {
        let answer = response.json().await;
        return answer.map_err(|e| format!("Stripe answer: {}", e.without_url()));
    }
    // Only the codes: Stripe's sentences can repeat what was sent.
    let answer: Value = response.json().await.unwrap_or_default();
    let detail = |name: &str| answer["error"][name].as_str().unwrap_or("-").to_owned();
    Err(format!(
        "Stripe answered {status}: {} {} {}",
        detail("type"),
        detail("code"),
        detail("param")
    ))
}

fn unreachable_error(error: reqwest::Error) -> String {
    format!("Stripe request: {}", error.without_url())
}

/// Checks a `Stripe-Signature` header, such as `t=1798765432,v1=5257a8…`. There are several `v1`
/// while the secret is being replaced.
fn is_from_stripe(secret: &str, body: &[u8], header: &str, now: i64) -> bool {
    let fields = || header.split(',').filter_map(|field| field.split_once('='));
    let Some((_, sent_at)) = fields().find(|(name, _)| *name == "t") else {
        return false;
    };
    let is_recent = sent_at
        .parse()
        .is_ok_and(|sent_at: i64| now.abs_diff(sent_at) <= MAX_MESSAGE_AGE_SECS.unsigned_abs());
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(sent_at.as_bytes());
    mac.update(b".");
    mac.update(body);
    is_recent
        && fields()
            .filter(|(name, _)| *name == "v1")
            .filter_map(|(_, signature)| from_hex(signature))
            .any(|signature| mac.clone().verify_slice(&signature).is_ok())
}

fn from_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).ok())
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn only_fresh_messages_with_the_right_signature_are_from_stripe() {
        // From `printf '1000.{}' | openssl dgst -sha256 -hmac whsec_test`.
        let good = "291d03e2e8ca99ce6b2dd4a86974b888822bbc53e44c7c5718da223c4c86d444";
        let is_good = |header: &str, now| is_from_stripe("whsec_test", b"{}", header, now);
        assert!(is_good(&format!("t=1000,v1={good}"), 1000));
        assert!(is_good(&format!("t=1000,v1=00,v1={good},v0=1"), 1300));
        assert!(!is_good(&format!("t=1000,v1={good}"), 1301));
        assert!(!is_good(&format!("t=1001,v1={good}"), 1001));
        assert!(!is_good(&format!("t=1000,v0={good}"), 1000));
        for header in [
            "",
            "t=1000",
            "t=,v1=",
            "t=1000,v1=é1",
            &format!("v1={good}"),
        ] {
            assert!(!is_good(header, 1000), "{header}");
        }
        let header = format!("t=1000,v1={good}");
        assert!(!is_from_stripe("whsec_other", b"{}", &header, 1000));
        assert!(!is_from_stripe("whsec_test", b"{ }", &header, 1000));
    }

    #[test]
    fn a_live_key_needs_a_second_setting() {
        let read = |key: &str, live: Option<&str>, without: &str| {
            StripeSettings::from_vars(|name| match name {
                _ if name == without => None,
                "RDIO_STRIPE_KEY" => Some(key.to_owned()),
                "RDIO_STRIPE_LIVE" => live.map(str::to_owned),
                "RDIO_STRIPE_PRICES" => Some("price_1, price_2".to_owned()),
                "RDIO_PUBLIC_URL" => Some("https://relay.example".to_owned()),
                _ => Some("x".to_owned()),
            })
        };
        let settings = read("sk_test_1", None, "").unwrap().unwrap();
        assert_eq!(settings.prices, ["price_1", "price_2"]);
        assert!(read("rk_test_1", None, "").unwrap().is_some());
        assert!(read("sk_live_1", None, "").is_err());
        assert!(read("sk_live_1", Some("true"), "").unwrap().is_some());
        assert!(read("", None, "").unwrap().is_none());
        assert!(read("sk_test_1", None, "RDIO_STRIPE_WEBHOOK_SECRET").is_err());
    }
}
