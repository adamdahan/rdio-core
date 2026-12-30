//! Paying for more file storage. Payments happen on Stripe's own pages, which the relay opens.

use reqwest::{Method, StatusCode, Url};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{parse_json_response, RelayClient, SyncError};

/// What this account can do about the storage of a workspace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Billing {
    /// The relay sells nothing, or is too old to.
    Unavailable,
    /// Somebody else pays for this workspace.
    NotOwner,
    Plans(StoragePlans),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoragePlans {
    /// Also kept after it ended.
    pub subscription: Option<StorageSubscription>,
    pub offers: Vec<StorageOffer>,
}

/// All times are seconds since 1970.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageSubscription {
    /// In Stripe's words, such as `active` or `past_due`.
    pub status: String,
    /// `None` if it is not paid for now.
    pub storage_bytes: Option<i64>,
    pub renews_at: Option<i64>,
    /// Only if it was cancelled. It works until then.
    pub cancels_at: Option<i64>,
    /// Only after it ended.
    pub files_kept_until: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageOffer {
    pub id: String,
    pub storage_bytes: i64,
    /// For each `interval`, in the smallest unit of the currency, such as cents.
    pub amount: i64,
    pub currency: String,
    /// Such as `month`.
    pub interval: String,
}

#[derive(Deserialize)]
struct Page {
    url: String,
}

impl RelayClient {
    pub async fn billing(&self, workspace_id: &str) -> Result<Billing, SyncError> {
        let resp = self
            .billing_request(Method::GET, workspace_id, "")
            .send()
            .await?;
        match resp.status() {
            StatusCode::NOT_FOUND => Ok(Billing::Unavailable),
            StatusCode::FORBIDDEN => Ok(Billing::NotOwner),
            _ => parse_json_response(resp).await.map(Billing::Plans),
        }
    }

    /// Returns the address of Stripe's page to pay for an offer.
    pub async fn storage_checkout(
        &self,
        workspace_id: &str,
        offer_id: &str,
    ) -> Result<String, SyncError> {
        let req = self
            .billing_request(Method::POST, workspace_id, "/checkout")
            .json(&json!({ "offer": offer_id }));
        stripe_page(parse_json_response(req.send().await?).await?)
    }

    /// Returns the address of Stripe's page to change the size or the card, or to cancel.
    pub async fn billing_portal(&self, workspace_id: &str) -> Result<String, SyncError> {
        let req = self.billing_request(Method::POST, workspace_id, "/portal");
        stripe_page(parse_json_response(req.send().await?).await?)
    }

    fn billing_request(
        &self,
        method: Method,
        workspace_id: &str,
        path: &str,
    ) -> reqwest::RequestBuilder {
        let url = format!(
            "{}/v1/workspaces/{workspace_id}/billing{path}",
            self.base_url
        );
        let req = self.http.request(method, url);
        match self.auth_header() {
            Some(auth) => req.header("Authorization", auth),
            None => req,
        }
    }
}

/// People type their card number there, so a relay must not be able to send them anywhere else.
fn stripe_page(page: Page) -> Result<String, SyncError> {
    let is_stripe = Url::parse(&page.url).is_ok_and(|url| {
        url.scheme() == "https"
            && url
                .host_str()
                .is_some_and(|host| host.ends_with(".stripe.com"))
    });
    if is_stripe {
        Ok(page.url)
    } else {
        Err(SyncError::NotStripe)
    }
}
