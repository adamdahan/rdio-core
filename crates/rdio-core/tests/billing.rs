//! Paying for storage, as the apps meet it: over real connections to a made-up relay.

#![allow(clippy::unwrap_used)]

mod common;

use axum::{
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use common::serve;
use rdio_core::{Billing, RelayClient, SyncError};
use serde_json::{json, Value};

async fn relay(router: Router) -> RelayClient {
    RelayClient::new(serve(router).await, Some("token".into()))
}

#[tokio::test]
async fn the_owner_sees_the_plan_and_what_is_for_sale() {
    let answer = json!({
        "subscription": {
            "status": "active", "storage_bytes": 10_000_000_000_i64, "renews_at": 2_000_000_000,
            "cancels_at": null, "files_kept_until": null,
        },
        "offers": [{
            "id": "price_10", "storage_bytes": 10_000_000_000_i64, "amount": 999,
            "currency": "usd", "interval": "month",
        }],
    });
    let sent = answer.clone();
    let path = "/v1/workspaces/ws/billing";
    let relay = relay(Router::new().route(path, get(|| async { Json(sent) }))).await;
    let mut expected = answer;
    expected["state"] = "plans".into();
    let billing = relay.billing("ws").await.unwrap();
    assert_eq!(serde_json::to_value(billing).unwrap(), expected);
}

#[tokio::test]
async fn others_and_older_relays_have_no_plans() {
    let path = "/v1/workspaces/theirs/billing";
    let relay = relay(Router::new().route(path, get(|| async { StatusCode::FORBIDDEN }))).await;
    assert_eq!(relay.billing("theirs").await.unwrap(), Billing::NotOwner);
    assert_eq!(relay.billing("ws").await.unwrap(), Billing::Unavailable);
}

#[tokio::test]
async fn only_pages_of_stripe_are_opened() {
    let good = "https://checkout.stripe.com/c/pay/cs_test_1#fid=a%2Fb";
    let relay =
        relay(
            Router::new()
                .route(
                    "/v1/workspaces/ws/billing/checkout",
                    post(|Json(order): Json<Value>| async move {
                        Json(json!({ "url": order["offer"] }))
                    }),
                )
                .route(
                    "/v1/workspaces/ws/billing/portal",
                    post(|| async { Json(json!({ "url": "https://billing.stripe.com/p/1" })) }),
                ),
        )
        .await;
    assert_eq!(relay.storage_checkout("ws", good).await.unwrap(), good);
    assert_eq!(
        relay.billing_portal("ws").await.unwrap(),
        "https://billing.stripe.com/p/1"
    );
    for bad in [
        "http://checkout.stripe.com/c",
        "https://checkout-stripe.com/c",
        "https://stripe.com.example/c",
        "https://checkout.stripe.com@example.com/c",
        "file:///Applications",
        "--args",
    ] {
        let opened = relay.storage_checkout("ws", bad).await;
        assert!(matches!(opened, Err(SyncError::NotStripe)), "{bad}");
    }
}
