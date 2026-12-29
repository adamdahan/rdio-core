//! Uses the Postgres server in `RDIO_TEST_POSTGRES_URL` if set, and SQLite otherwise.

#![allow(clippy::unwrap_used)]

use std::sync::Arc;

use axum::{body::Body, http::Request};
use rdio_protocol::{RegisterDeviceRequest, Timestamp};
use time::Duration;
use uuid::Uuid;

use super::*;
use crate::{
    blob_routes::tests::{Fixture, Reply},
    RelayDb,
};

const NEW: &str = "new-mac";

async fn ask(relay: &Fixture, device: &str) -> StatusCode {
    let request = json!({
        "device_id": device, "label": "New Mac", "ed25519_public_b64": "e",
        "x25519_public_b64": "x", "signature_b64": "s",
    });
    relay
        .post(&relay.owner, "pairing/requests", &request)
        .await
        .status
}

fn bundle(device: &str) -> Value {
    json!({
        "key_epoch": 0, "approver_device_id": "mac", "requester_device_id": device,
        "ephemeral_x25519_public_b64": "e", "nonce_b64": "n", "ciphertext_b64": "c",
        "signature_b64": "s",
    })
}

async fn approve(relay: &Fixture, token: &str) -> StatusCode {
    relay
        .post(token, "pairing/bundles", &bundle(NEW))
        .await
        .status
}

async fn decline(relay: &Fixture, token: &str) -> Reply {
    relay
        .post(
            token,
            &format!("pairing/requests/{NEW}/decline"),
            &json!({}),
        )
        .await
}

async fn cancel(relay: &Fixture, token: &str) -> StatusCode {
    let request = Request::delete(relay.url(&format!("pairing/requests/{NEW}")));
    relay.send(token, request, Body::empty()).await.status
}

async fn listed(relay: &Fixture) -> Vec<String> {
    let reply = relay.get(&relay.owner, "pairing/requests").await.json();
    let requests: Vec<RelayPairingRequest> =
        serde_json::from_value(reply["requests"].clone()).unwrap();
    requests.into_iter().map(|r| r.device_id).collect()
}

/// What the new device is told, as a status code and the state if it must ask again.
async fn answer(relay: &Fixture) -> (u16, Value) {
    let reply = relay
        .get(&relay.owner, &format!("pairing/bundles/{NEW}"))
        .await;
    (reply.status.as_u16(), reply.json()["state"].clone())
}

async fn last_seen(relay: &Fixture, minutes_ago: i64) {
    let at = Timestamp::now() - Duration::minutes(minutes_ago);
    relay
        .db
        .set_pairing_request_seen(&relay.workspace, NEW, at)
        .await;
}

async fn registered(db: &RelayDb, workspace: &str) -> Vec<String> {
    let devices = db.list_devices(workspace).await.unwrap();
    devices.into_iter().map(|device| device.device_id).collect()
}

async fn register(relay: &Fixture, device: &str) {
    let request = json!({
        "device_id": device, "label": device, "ed25519_public_b64": "e", "x25519_public_b64": "x",
    });
    let reply = relay.post(&relay.owner, "devices", &request).await;
    assert_eq!(reply.status, StatusCode::CREATED);
}

#[tokio::test]
async fn a_declined_device_is_told_and_nobody_is_asked_again() {
    let relay = Fixture::new().await;
    assert_eq!(ask(&relay, NEW).await, StatusCode::CREATED);
    assert_eq!(answer(&relay).await, (404, Value::Null));
    assert_eq!(listed(&relay).await, [NEW]);

    let declined = decline(&relay, &relay.owner).await;
    assert_eq!(declined.status, StatusCode::OK);
    assert_eq!(declined.json(), json!({ "state": "declined" }));
    assert_eq!(answer(&relay).await, (410, json!("declined")));
    assert_eq!(listed(&relay).await, [""; 0]);

    assert_eq!(approve(&relay, &relay.owner).await, StatusCode::GONE);
    assert_eq!(answer(&relay).await, (410, json!("declined")));
}

#[tokio::test]
async fn a_declined_or_expired_device_can_ask_again_and_be_approved() {
    let relay = Fixture::new().await;
    ask(&relay, NEW).await;
    decline(&relay, &relay.owner).await;
    ask(&relay, NEW).await;
    assert_eq!(listed(&relay).await, [NEW]);
    assert_eq!(answer(&relay).await, (404, Value::Null));

    last_seen(&relay, 16).await;
    assert_eq!(answer(&relay).await, (410, json!("expired")));
    ask(&relay, NEW).await;
    assert_eq!(approve(&relay, &relay.owner).await, StatusCode::CREATED);
    assert_eq!(answer(&relay).await.0, 200);
}

#[tokio::test]
async fn an_expired_request_is_over_for_everyone() {
    let relay = Fixture::new().await;
    ask(&relay, NEW).await;
    last_seen(&relay, 16).await;
    assert_eq!(listed(&relay).await, [""; 0]);
    assert_eq!(approve(&relay, &relay.owner).await, StatusCode::GONE);
    let declined = decline(&relay, &relay.owner).await;
    assert_eq!(declined.json(), json!({ "state": "expired" }));
    // Asking for the answer does not bring it back.
    assert_eq!(answer(&relay).await, (410, json!("expired")));
    assert_eq!(answer(&relay).await, (410, json!("expired")));
}

#[tokio::test]
async fn a_device_that_keeps_waiting_does_not_expire() {
    let relay = Fixture::new().await;
    ask(&relay, NEW).await;
    for _ in 0..3 {
        last_seen(&relay, 14).await;
        assert_eq!(answer(&relay).await, (404, Value::Null));
        relay.db.purge_expired_pairing_requests().await.unwrap();
        assert_eq!(listed(&relay).await, [NEW]);
    }
    // Once it stops, the relay forgets the request.
    last_seen(&relay, 16).await;
    relay.db.purge_expired_pairing_requests().await.unwrap();
    assert_eq!(cancel(&relay, &relay.owner).await, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn cancelling_removes_the_request() {
    let relay = Fixture::new().await;
    ask(&relay, NEW).await;
    ask(&relay, "another").await;
    assert_eq!(cancel(&relay, &relay.owner).await, StatusCode::NO_CONTENT);
    assert_eq!(listed(&relay).await, ["another"]);
    assert_eq!(approve(&relay, &relay.owner).await, StatusCode::GONE);
    assert_eq!(cancel(&relay, &relay.owner).await, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn only_full_members_decline_and_only_the_requester_cancels() {
    let relay = Fixture::new().await;
    ask(&relay, NEW).await;
    for token in [&relay.guest, &relay.stranger] {
        assert_eq!(decline(&relay, token).await.status, StatusCode::FORBIDDEN);
        assert_eq!(cancel(&relay, token).await, StatusCode::FORBIDDEN);
        assert_eq!(approve(&relay, token).await, StatusCode::FORBIDDEN);
    }
    assert_eq!(cancel(&relay, "nobody").await, StatusCode::UNAUTHORIZED);
    // No other account can be a full member yet, so this asks the database.
    let cancelled = relay
        .db
        .cancel_pairing_request(&relay.workspace, "another account", NEW)
        .await;
    assert_eq!(cancelled, Ok(false));
    assert_eq!(listed(&relay).await, [NEW]);
}

#[tokio::test]
async fn an_approval_cannot_be_taken_back() {
    let relay = Fixture::new().await;
    assert_eq!(approve(&relay, &relay.owner).await, StatusCode::GONE);
    ask(&relay, NEW).await;
    assert_eq!(approve(&relay, &relay.owner).await, StatusCode::CREATED);
    assert_eq!(listed(&relay).await, [""; 0]);

    let late = decline(&relay, &relay.owner).await;
    assert_eq!(late.json(), json!({ "state": "approved" }));
    assert_eq!(cancel(&relay, &relay.owner).await, StatusCode::NOT_FOUND);
    relay.db.purge_expired_pairing_requests().await.unwrap();
    assert_eq!(answer(&relay).await.0, 200);

    // Asking once more and being declined does not remove what was approved before.
    ask(&relay, NEW).await;
    let again = decline(&relay, &relay.owner).await;
    assert_eq!(again.json(), json!({ "state": "approved" }));
    assert_eq!(answer(&relay).await.0, 200);
    assert_eq!(listed(&relay).await, [""; 0]);
}

#[tokio::test(flavor = "multi_thread")]
async fn racing_answers_have_one_outcome() {
    let relay = Arc::new(Fixture::new().await);
    for round in 0..30 {
        let device = format!("racer-{round}");
        assert_eq!(ask(&relay, &device).await, StatusCode::CREATED);
        let approvals = (0..3).map(|_| {
            let (relay, body) = (relay.clone(), bundle(&device));
            tokio::spawn(async move {
                relay
                    .post(&relay.owner, "pairing/bundles", &body)
                    .await
                    .status
            })
        });
        let approvals: Vec<_> = approvals.collect();
        let (racing, path) = (relay.clone(), format!("pairing/requests/{device}/decline"));
        let declined = tokio::spawn(async move {
            racing.post(&racing.owner, &path, &json!({})).await.json()["state"].clone()
        });
        let mut approved = 0;
        for approval in approvals {
            approved += usize::from(approval.await.unwrap() == StatusCode::CREATED);
        }
        let expected = if approved == 0 {
            "declined"
        } else {
            "approved"
        };
        assert!(approved <= 1, "{approved} approvals");
        assert_eq!(declined.await.unwrap(), expected);
        let state = relay.db.pairing_answer(&relay.workspace, &device).await;
        assert_eq!(json!(state.unwrap().state()), expected);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_waiting_device_is_never_told_that_an_approved_request_ended() {
    let relay = Arc::new(Fixture::new().await);
    for round in 0..30 {
        let device = format!("waiting-{round}");
        ask(&relay, &device).await;
        let (waiting, own) = (relay.clone(), device.clone());
        let poll = tokio::spawn(async move {
            loop {
                let answer = waiting.db.pairing_answer(&waiting.workspace, &own).await;
                match answer.unwrap() {
                    PairingAnswer::Waiting => {}
                    ended => return ended.state(),
                }
            }
        });
        let reply = relay
            .post(&relay.owner, "pairing/bundles", &bundle(&device))
            .await;
        assert_eq!(reply.status, StatusCode::CREATED);
        assert_eq!(json!(poll.await.unwrap()), "approved");
    }
}

/// Apps offer every listed device as one that could approve them, unless it is asking itself.
#[tokio::test]
async fn a_device_without_the_key_is_not_listed_even_after_its_request_ended() {
    let relay = Fixture::new().await;
    register(&relay, "mac").await;
    let devices = || registered(&relay.db, &relay.workspace);
    let before = devices().await;
    register(&relay, NEW).await;
    ask(&relay, NEW).await;
    assert_eq!(devices().await, before);
    decline(&relay, &relay.owner).await;
    assert_eq!(devices().await, before);
    cancel(&relay, &relay.owner).await;
    assert_eq!(devices().await, before);

    ask(&relay, NEW).await;
    approve(&relay, &relay.owner).await;
    assert!(devices().await.contains(&NEW.to_owned()));
    // It has been given the key, so asking again changes nothing.
    ask(&relay, NEW).await;
    assert!(devices().await.contains(&NEW.to_owned()));
}

#[tokio::test]
async fn requests_from_before_the_upgrade_still_work() {
    let id = Uuid::now_v7();
    let path = std::env::temp_dir().join(format!("rdio-pairing-upgrade-{id}.db"));
    let postgres = std::env::var("RDIO_TEST_POSTGRES_URL").ok();
    let open = || async {
        match &postgres {
            Some(url) => RelayDb::connect_postgres(url).await.unwrap(),
            None => RelayDb::open(&path).unwrap(),
        }
    };
    let db = open().await;
    let account = db
        .create_account(&format!("{id}@example.com"), "hash", &id.to_string())
        .await
        .unwrap();
    let workspace = db.create_workspace(&account, "Home").await.unwrap();
    let workspace = workspace.workspace_id;
    for device in ["mac", "phone"] {
        let device = RegisterDeviceRequest {
            device_id: device.into(),
            label: device.into(),
            ed25519_public_b64: "e".into(),
            x25519_public_b64: "x".into(),
            kind: rdio_protocol::DeviceKind::Unknown,
            keys_signature_b64: None,
        };
        db.register_device(&workspace, &account, &device)
            .await
            .unwrap();
    }
    let request = SubmitPairingRequest {
        device_id: "phone".into(),
        label: "phone".into(),
        ed25519_public_b64: "e".into(),
        x25519_public_b64: "x".into(),
        signature_b64: "s".into(),
    };
    db.save_pairing_request(&workspace, &account, &request)
        .await
        .unwrap();

    let new_columns = [
        ("pairing_requests", "account_id"),
        ("pairing_requests", "is_declined"),
        ("pairing_requests", "last_seen_at"),
        ("devices", "lacks_key"),
    ];
    let undo =
        new_columns.map(|(table, column)| format!("ALTER TABLE {table} DROP COLUMN {column}"));
    if let Some(url) = &postgres {
        let pool = sqlx::PgPool::connect(url).await.unwrap();
        for statement in undo {
            sqlx::query(&statement).execute(&pool).await.unwrap();
        }
    } else {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(&undo.join(";")).unwrap();
    }
    let db = open().await;

    assert_eq!(registered(&db, &workspace).await, ["mac"]);
    let requests = db.list_pairing_requests(&workspace).await.unwrap();
    assert_eq!(requests.len(), 1);
    let answer = db.pairing_answer(&workspace, "phone").await.unwrap();
    assert!(matches!(answer, PairingAnswer::Waiting), "{answer:?}");
    let bundle = serde_json::from_value(bundle("phone")).unwrap();
    db.approve_pairing_request(&workspace, &bundle)
        .await
        .unwrap();
    assert_eq!(registered(&db, &workspace).await, ["mac", "phone"]);
}
