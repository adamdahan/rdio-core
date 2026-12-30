//! Buying and managing storage. The relay only has these addresses if Stripe is set up.

#[cfg(test)]
mod tests;

use std::sync::Arc;

use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, Path, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use rdio_protocol::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{Mutex, OnceCell};
use tower_http::{cors::CorsLayer, trace::TraceLayer};
use tracing::{info, warn};

use crate::{
    billing::Subscription,
    routes::{err_json, require_account, AppState},
    stripe::{Offer, Stripe, StripeSettings},
};

const MAX_BODY_BYTES: usize = 512 * 1024;
const DONE_PAGE: &str = include_str!("billing_routes/done.html");

type Rejection = (StatusCode, Json<Value>);

/// Sells storage through Stripe.
#[derive(Clone, Debug)]
pub struct Billing {
    stripe: Stripe,
    offers: Arc<OnceCell<Vec<Offer>>>,
    /// Held while asking Stripe and saving the answer, so that an older answer never replaces a
    /// newer one.
    updating: Arc<Mutex<()>>,
}

#[derive(Clone, Debug)]
struct BillingState {
    app: AppState,
    billing: Billing,
}

impl Billing {
    pub fn new(settings: StripeSettings) -> Result<Self, String> {
        Ok(Self {
            stripe: Stripe::new(settings)?,
            offers: Arc::default(),
            updating: Arc::default(),
        })
    }

    /// Add this to the relay's router.
    pub fn router(&self, app: AppState) -> Router {
        Router::new()
            .route("/v1/workspaces/{workspace_id}/billing", get(plan))
            .route(
                "/v1/workspaces/{workspace_id}/billing/checkout",
                post(checkout),
            )
            .route("/v1/workspaces/{workspace_id}/billing/portal", post(portal))
            .route("/v1/billing/webhook", post(webhook))
            .route("/v1/billing/done", get(|| async { Html(DONE_PAGE) }))
            .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
            .layer(CorsLayer::permissive())
            .layer(TraceLayer::new_for_http())
            .with_state(BillingState {
                app,
                billing: self.clone(),
            })
    }

    /// Ends the payments of workspaces that were deleted. What fails is tried again next time.
    pub async fn stop_abandoned(&self, db: &crate::RelayDb) -> Result<(), String> {
        for customer in db.abandoned_customers().await? {
            self.stripe.delete_customer(&customer).await?;
            db.forget_customer(&customer).await?;
            info!("ended the payments of a deleted workspace");
        }
        Ok(())
    }

    /// Asks Stripe once. What is for sale only changes with the relay's settings.
    async fn offers(&self) -> Result<&[Offer], Rejection> {
        let offers = self.offers.get_or_try_init(|| self.stripe.offers()).await;
        offers.map(Vec::as_slice).map_err(|e| stripe_failed(&e))
    }

    async fn update(
        &self,
        db: &crate::RelayDb,
        customer: &str,
    ) -> Result<Option<Subscription>, String> {
        let _one_at_a_time = self.updating.lock().await;
        let found = self.stripe.subscription(customer).await?;
        db.save_subscription(customer, found.as_ref()).await?;
        Ok(found)
    }
}

#[derive(Serialize)]
struct BillingAnswer<'a> {
    subscription: Option<Subscription>,
    offers: &'a [Offer],
}

/// What the workspace has, and what it could buy. Guests and members do not see it.
async fn plan(
    State(state): State<BillingState>,
    headers: HeaderMap,
    Path(workspace): Path<String>,
) -> Result<Response, Rejection> {
    require_owner(&state, &headers, &workspace).await?;
    let subscription = state.app.db.subscription(&workspace).await;
    let answer = BillingAnswer {
        subscription: subscription.map_err(|e| failed(&e))?,
        offers: state.billing.offers().await?,
    };
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(answer)).into_response())
}

#[derive(Deserialize)]
struct CheckoutRequest {
    /// The ID of an offer.
    offer: String,
}

async fn checkout(
    State(state): State<BillingState>,
    headers: HeaderMap,
    Path(workspace): Path<String>,
    Json(request): Json<CheckoutRequest>,
) -> Result<Json<Value>, Rejection> {
    require_owner(&state, &headers, &workspace).await?;
    let offers = state.billing.offers().await?;
    if !offers.iter().any(|offer| offer.id == request.offer) {
        return Err(err_json(StatusCode::BAD_REQUEST, "this is not for sale"));
    }
    let (db, stripe) = (&state.app.db, &state.billing.stripe);
    let known = db.stripe_customer(&workspace).await;
    let customer = if let Some(customer) = known.map_err(|e| failed(&e))? {
        customer
    } else {
        let created = stripe.create_customer(&workspace).await;
        let created = created.map_err(|e| stripe_failed(&e))?;
        db.add_stripe_customer(&workspace, &created)
            .await
            .map_err(|e| failed(&e))?;
        created
    };
    // Asked again, because the message about a payment may still be on its way.
    let current = state.billing.update(db, &customer).await;
    let current = current.map_err(|e| stripe_failed(&e))?;
    if current.is_some_and(|subscription| !subscription.has_ended()) {
        return Err(err_json(
            StatusCode::CONFLICT,
            "this workspace already has a subscription",
        ));
    }
    let url = stripe
        .open_checkout(&workspace, &customer, &request.offer)
        .await
        .map_err(|e| stripe_failed(&e))?;
    Ok(Json(json!({ "url": url })))
}

async fn portal(
    State(state): State<BillingState>,
    headers: HeaderMap,
    Path(workspace): Path<String>,
) -> Result<Json<Value>, Rejection> {
    require_owner(&state, &headers, &workspace).await?;
    let customer = state.app.db.stripe_customer(&workspace).await;
    let customer = customer
        .map_err(|e| failed(&e))?
        .ok_or_else(|| err_json(StatusCode::NOT_FOUND, "nothing was bought yet"))?;
    let url = state.billing.stripe.open_portal(&customer).await;
    let url = url.map_err(|e| stripe_failed(&e))?;
    Ok(Json(json!({ "url": url })))
}

/// Stripe calls this when something changed. The message only says whose subscription to ask for:
/// messages can come twice, late or in the wrong order. Stripe sends it again after an error.
async fn webhook(
    State(state): State<BillingState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, Rejection> {
    let signature = headers
        .get("stripe-signature")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    let now = Timestamp::now().timestamp();
    let customer = state
        .billing
        .stripe
        .customer_in_message(&body, signature, now)
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, e))?;
    let Some(customer) = customer else {
        return Ok(StatusCode::NO_CONTENT);
    };
    let db = &state.app.db;
    let is_known = db.is_stripe_customer(&customer).await;
    if is_known.map_err(|e| failed(&e))? {
        let updated = state.billing.update(db, &customer).await;
        updated.map_err(|e| stripe_failed(&e))?;
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn require_owner(
    state: &BillingState,
    headers: &HeaderMap,
    workspace: &str,
) -> Result<(), Rejection> {
    let account = require_account(&state.app, headers).await?;
    let owner = state.app.db.workspace_owner(workspace).await;
    if owner.map_err(|e| failed(&e))?.as_ref() == Some(&account) {
        Ok(())
    } else {
        Err(err_json(
            StatusCode::FORBIDDEN,
            "only the owner of a workspace can see its billing",
        ))
    }
}

fn failed(error: &str) -> Rejection {
    warn!(%error, "billing failed");
    err_json(StatusCode::INTERNAL_SERVER_ERROR, "billing failed")
}

fn stripe_failed(error: &str) -> Rejection {
    warn!(%error, "asking Stripe failed");
    err_json(StatusCode::BAD_GATEWAY, "payments are not available now")
}
