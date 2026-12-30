//! The relay with a stand-in for Stripe.

#![allow(clippy::unwrap_used)]

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use axum::{
    body::Body,
    extract::{Path, Query, State},
    http::{header, Request, StatusCode},
    routing::{get, post},
    Form, Json, Router,
};
use hmac::{Hmac, Mac};
use rdio_protocol::Timestamp;
use serde_json::{json, Value};
use sha2::Sha256;
use tower::ServiceExt as _;

use super::{Billing, StripeSettings};
use crate::{
    blob_routes::tests::Fixture, build_router, routes::AppState, SocialSignIn, WorkspaceHub,
};

const SECRET: &str = "whsec_test";
const GB: i64 = 1_000_000_000;
/// What the fixture's workspace may store without paying.
const FREE: i64 = 1_000;

#[derive(Default)]
struct Account {
    subscriptions: Vec<Value>,
    checkouts: Vec<HashMap<String, String>>,
    open_checkouts: Vec<String>,
    expired: Vec<String>,
    deleted: Vec<String>,
    is_down: bool,
}

type Shared = Arc<Mutex<Account>>;

async fn stand_in(account: Shared) -> String {
    let app = Router::new()
        .route(
            "/v1/customers",
            post(|| async { Json(json!({ "id": "cus_1" })) }),
        )
        .route(
            "/v1/customers/{id}",
            axum::routing::delete(|State(account): State<Shared>, Path(id)| async move {
                let mut account = account.lock().unwrap();
                if account.is_down {
                    return Err(StatusCode::INTERNAL_SERVER_ERROR);
                }
                account.deleted.push(id);
                Ok(Json(json!({ "id": "cus_1", "deleted": true })))
            }),
        )
        .route(
            "/v1/prices/{id}",
            get(|Path(id): Path<String>| async move { Json(price(&id)) }),
        )
        .route(
            "/v1/subscriptions",
            get(|State(account): State<Shared>, Query(query)| async move {
                let query: HashMap<String, String> = query;
                assert_eq!(query["status"], "all");
                let account = account.lock().unwrap();
                if account.is_down {
                    return Err(StatusCode::INTERNAL_SERVER_ERROR);
                }
                Ok(Json(json!({ "data": account.subscriptions })))
            }),
        )
        .route(
            "/v1/checkout/sessions",
            get(|State(account): State<Shared>| async move {
                let open = account.lock().unwrap().open_checkouts.clone();
                let open: Vec<_> = open.iter().map(|id| json!({ "id": id })).collect();
                Json(json!({ "data": open }))
            })
            .post(|State(account): State<Shared>, Form(form)| async move {
                account.lock().unwrap().checkouts.push(form);
                Json(json!({ "url": "https://checkout.stripe.test/1" }))
            }),
        )
        .route(
            "/v1/checkout/sessions/{id}/expire",
            post(
                |State(account): State<Shared>, Path(id): Path<String>| async move {
                    account.lock().unwrap().expired.push(id.clone());
                    Json(json!({ "id": id }))
                },
            ),
        )
        .route(
            "/v1/billing_portal/sessions",
            post(|Form(form): Form<HashMap<String, String>>| async move {
                assert_eq!(form["configuration"], "bpc_1");
                Json(json!({ "url": "https://billing.stripe.test/1" }))
            }),
        )
        .with_state(account);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

struct Shop {
    fixture: Fixture,
    stripe: Shared,
    billing: Billing,
    app: Router,
}

impl Shop {
    async fn open() -> Self {
        let fixture = Fixture::new().await;
        let stripe = Shared::default();
        let billing = Billing::new(StripeSettings {
            key: "sk_test_1".into(),
            webhook_secret: SECRET.into(),
            prices: vec!["price_10".into(), "price_200".into()],
            portal: "bpc_1".into(),
            public_url: "https://relay.example/".into(),
            api_url: stand_in(stripe.clone()).await,
        })
        .unwrap();
        // Postgres keeps what an earlier test left.
        fixture.db.execute("DELETE FROM workspace_billing").await;
        let state = AppState {
            db: fixture.db.clone(),
            hub: WorkspaceHub::default(),
            social: SocialSignIn::default(),
        };
        let app = build_router(state.clone()).merge(billing.router(state));
        Self {
            fixture,
            stripe,
            billing,
            app,
        }
    }

    async fn send(&self, request: Request<Body>) -> (StatusCode, Value) {
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX);
        let body = serde_json::from_slice(&body.await.unwrap()).unwrap_or_default();
        (status, body)
    }

    async fn ask(&self, token: &str, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        let url = format!("/v1/workspaces/{}/billing{path}", self.fixture.workspace);
        let request = Request::builder()
            .method(if path.is_empty() { "GET" } else { "POST" })
            .uri(url)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(body.map_or_else(Body::empty, |body| Body::from(body.to_string())))
            .unwrap();
        self.send(request).await
    }

    async fn plan(&self) -> Value {
        let (status, plan) = self.ask(&self.fixture.owner, "", None).await;
        assert_eq!(status, StatusCode::OK);
        plan
    }

    async fn buy(&self, offer: &str) -> (StatusCode, Value) {
        let order = json!({ "offer": offer });
        self.ask(&self.fixture.owner, "/checkout", Some(order))
            .await
    }

    async fn storage_limit(&self) -> i64 {
        let storage = self.fixture.db.storage(&self.fixture.workspace).await;
        storage.unwrap().limit_bytes
    }

    async fn tell(&self, secret: &str, customer: &str) -> StatusCode {
        let body = json!({ "data": { "object": { "customer": customer } } }).to_string();
        let now = Timestamp::now().timestamp();
        let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(format!("{now}.{body}").as_bytes());
        let request = Request::post("/v1/billing/webhook")
            .header(
                "stripe-signature",
                format!("t={now},v1={:x}", mac.finalize().into_bytes()),
            )
            .body(Body::from(body))
            .unwrap();
        self.send(request).await.0
    }

    fn set(&self, subscriptions: Vec<Value>) {
        self.stripe.lock().unwrap().subscriptions = subscriptions;
    }
}

/// The one that is for 10 GB is called `price_10`.
fn price(id: &str) -> Value {
    let gb = id.trim_start_matches("price_");
    json!({
        "id": id, "unit_amount": 999, "currency": "usd", "recurring": { "interval": "month" },
        "metadata": { "storage_gb": gb },
    })
}

fn subscription(status: &str, created: i64) -> Value {
    json!({
        "status": status, "created": created, "cancel_at": null, "cancel_at_period_end": false,
        "items": { "data": [{
            "quantity": 1, "current_period_end": 2_000_000_000, "price": price("price_10"),
        }] },
    })
}

#[tokio::test]
async fn a_workspace_gets_storage_when_stripe_says_that_it_is_paid() {
    let shop = Shop::open().await;
    let free = shop.plan().await;
    assert_eq!(free["subscription"], json!(null));
    assert_eq!(
        free["offers"][0],
        json!({
            "id": "price_10", "storage_bytes": 10 * GB, "amount": 999, "currency": "usd",
            "interval": "month",
        })
    );
    assert_eq!(free["offers"][1]["storage_bytes"], 200 * GB);

    let (status, page) = shop.buy("price_10").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["url"], "https://checkout.stripe.test/1");
    let order = shop.stripe.lock().unwrap().checkouts[0].clone();
    assert_eq!(order["line_items[0][price]"], "price_10");
    assert_eq!(order["line_items[0][quantity]"], "1");
    assert_eq!(order["customer"], "cus_1");
    assert_eq!(
        order["success_url"],
        "https://relay.example/v1/billing/done?paid=1"
    );
    // Coming back from the page proves nothing, and neither does a message from somebody else.
    shop.set(vec![subscription("active", 1)]);
    let forged = shop.tell("whsec_other", "cus_1").await;
    assert_eq!(forged, StatusCode::BAD_REQUEST);
    assert_eq!(shop.storage_limit().await, FREE);

    assert_eq!(shop.tell(SECRET, "cus_1").await, StatusCode::NO_CONTENT);
    assert_eq!(shop.storage_limit().await, 10 * GB);
    assert_eq!(
        shop.plan().await["subscription"],
        json!({
            "status": "active", "storage_bytes": 10 * GB, "renews_at": 2_000_000_000,
            "cancels_at": null, "files_kept_until": null,
        })
    );
    assert_eq!(shop.buy("price_200").await.0, StatusCode::CONFLICT);
    let (status, page) = shop.ask(&shop.fixture.owner, "/portal", None).await;
    assert_eq!(
        (status, &page["url"]),
        (StatusCode::OK, &json!("https://billing.stripe.test/1"))
    );
}

#[tokio::test]
async fn storage_follows_failed_payments_and_cancellation() {
    let shop = Shop::open().await;
    shop.buy("price_10").await;
    let mut cancelled = subscription("active", 2);
    cancelled["cancel_at_period_end"] = true.into();
    let mut unknown = subscription("active", 2);
    unknown["items"]["data"][0]["price"]["metadata"] = json!({});
    for (now, limit, ends) in [
        (subscription("past_due", 2), 10 * GB, json!(null)),
        (cancelled, 10 * GB, json!(2_000_000_000)),
        (unknown, FREE, json!(null)),
        (subscription("unpaid", 2), FREE, json!(null)),
        (subscription("canceled", 2), FREE, json!(null)),
    ] {
        shop.set(vec![subscription("canceled", 3), now]);
        assert_eq!(shop.tell(SECRET, "cus_1").await, StatusCode::NO_CONTENT);
        assert_eq!(shop.storage_limit().await, limit);
        assert_eq!(shop.plan().await["subscription"]["cancels_at"], ends);
    }
    // It is over, so it can be bought again. An older page to pay on is closed.
    shop.stripe.lock().unwrap().open_checkouts = vec!["cs_old".into()];
    assert_eq!(shop.buy("price_10").await.0, StatusCode::OK);
    assert_eq!(shop.stripe.lock().unwrap().expired, ["cs_old"]);
}

#[tokio::test]
async fn files_stay_while_they_are_paid_for_and_a_month_longer() {
    let shop = Shop::open().await;
    let (db, workspace) = (&shop.fixture.db, &shop.fixture.workspace);
    shop.fixture.upload(&shop.fixture.owner, 500).await;
    let old = Timestamp::now() - time::Duration::days(100);
    db.set_blobs_created_at(workspace, old).await.unwrap();
    let files_left = || async {
        db.purge_expired().await.unwrap();
        db.storage(workspace).await.unwrap().used_bytes
    };

    shop.buy("price_10").await;
    shop.set(vec![subscription("active", 1)]);
    shop.tell(SECRET, "cus_1").await;
    assert_eq!(files_left().await, 500);

    shop.set(vec![subscription("canceled", 1)]);
    shop.tell(SECRET, "cus_1").await;
    let kept_until = shop.plan().await["subscription"]["files_kept_until"].clone();
    let days = (kept_until.as_i64().unwrap() - Timestamp::now().timestamp()) / 86_400;
    assert!((29..=30).contains(&days), "{days}");
    assert_eq!(files_left().await, 500);
    // More messages from Stripe do not make it longer.
    db.execute("UPDATE workspace_billing SET files_kept_until = 1000")
        .await;
    shop.tell(SECRET, "cus_1").await;
    let kept_until = shop.plan().await["subscription"]["files_kept_until"].clone();
    assert_eq!(kept_until, 1000);
    assert_eq!(files_left().await, 0);
}

#[tokio::test]
async fn stripe_sends_a_message_again_if_it_could_not_be_handled() {
    let shop = Shop::open().await;
    shop.buy("price_10").await;
    shop.set(vec![subscription("active", 1)]);
    shop.stripe.lock().unwrap().is_down = true;
    assert_eq!(shop.tell(SECRET, "cus_1").await, StatusCode::BAD_GATEWAY);
    assert_eq!(shop.tell(SECRET, "cus_other").await, StatusCode::NO_CONTENT);
    shop.stripe.lock().unwrap().is_down = false;
    assert_eq!(shop.tell(SECRET, "cus_1").await, StatusCode::NO_CONTENT);
    assert_eq!(shop.storage_limit().await, 10 * GB);
}

#[tokio::test]
async fn only_the_owner_sees_and_buys_storage() {
    let shop = Shop::open().await;
    let order = json!({ "offer": "price_10" });
    for token in [&shop.fixture.guest, &shop.fixture.stranger] {
        for (path, body) in [
            ("", None),
            ("/checkout", Some(order.clone())),
            ("/portal", None),
        ] {
            assert_eq!(shop.ask(token, path, body).await.0, StatusCode::FORBIDDEN);
        }
    }
    assert_eq!(
        shop.ask("wrong", "", None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(shop.buy("price_free").await.0, StatusCode::BAD_REQUEST);
    let (status, _) = shop.ask(&shop.fixture.owner, "/portal", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(shop.stripe.lock().unwrap().checkouts.len(), 0);
}

#[tokio::test]
async fn nobody_pays_for_a_deleted_workspace() {
    let shop = Shop::open().await;
    shop.buy("price_10").await;
    let db = &shop.fixture.db;
    shop.billing.stop_abandoned(db).await.unwrap();
    assert_eq!(shop.stripe.lock().unwrap().deleted, [""; 0]);

    let workspace = &shop.fixture.workspace;
    db.execute(&format!(
        "DELETE FROM workspaces WHERE workspace_id = '{workspace}'"
    ))
    .await;
    shop.stripe.lock().unwrap().is_down = true;
    shop.billing.stop_abandoned(db).await.unwrap_err();
    shop.stripe.lock().unwrap().is_down = false;
    shop.billing.stop_abandoned(db).await.unwrap();
    assert_eq!(shop.stripe.lock().unwrap().deleted, ["cus_1"]);
    assert_eq!(db.abandoned_customers().await.unwrap(), [""; 0]);
}
