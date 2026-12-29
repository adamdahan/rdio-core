//! Uses the Postgres server in `RDIO_TEST_POSTGRES_URL` if set, and `SQLite` otherwise. Every test
//! has a database of its own, since the totals cover all accounts in it.

#![allow(clippy::unwrap_used)]

use axum::{
    body::{to_bytes, Body, Bytes},
    http::{header, Method, Request, StatusCode},
    response::Response,
};
use serde_json::{json, Value};
use tower::ServiceExt as _;
use uuid::Uuid;

use super::*;
use crate::{
    blob_routes::tests::Fixture, build_router, metrics_router, AppState, MetricsToken, RelayDb,
    SocialSignIn, WorkspaceHub,
};

const TOKEN: &str = "a-made-up-token-for-the-tests-only";

async fn own_database() -> RelayDb {
    let name = format!("rdio_activity_{}", Uuid::now_v7().simple());
    let Ok(url) = std::env::var("RDIO_TEST_POSTGRES_URL") else {
        return RelayDb::open(&std::env::temp_dir().join(format!("{name}.db"))).unwrap();
    };
    let server = RelayDb::connect_postgres(&url).await.unwrap();
    server.execute(&format!("CREATE DATABASE {name}")).await;
    let (server, _) = url.rsplit_once('/').unwrap();
    RelayDb::connect_postgres(&format!("{server}/{name}"))
        .await
        .unwrap()
}

/// A relay that has been counting for a long time.
async fn relay() -> Fixture {
    let db = own_database().await;
    db.execute("UPDATE activity_start SET day = '2020-01-01'")
        .await;
    let relay = Fixture::on(db).await;
    // The guest's device is registered with the invite.
    let mac = json!({
        "device_id": "mac", "label": "mac", "ed25519_public_b64": "e", "x25519_public_b64": "x",
    });
    let mac = relay.post(&relay.owner, "devices", &mac).await;
    assert!(mac.status.is_success());
    relay
}

async fn send(relay: &Fixture, token: &str, device: &str, id: Uuid) -> StatusCode {
    let message = json!({
        "protocol_version": 1, "workspace_id": relay.workspace, "channel_id": "shared",
        "message_id": id, "sender_device_id": device, "key_epoch": 0,
        "nonce_b64": "n", "ciphertext_b64": "c", "signature_b64": "s",
    });
    relay.post(token, "envelopes", &message).await.status
}

fn tomorrow() -> Timestamp {
    Timestamp::now() + Duration::days(1)
}

/// The counts of the day on which the test runs, as seen on the next day.
async fn counts(relay: &Fixture) -> Option<(i64, i64, i64)> {
    let today = Timestamp::now().format_ymd();
    let period = Period::parse(&today, &today).unwrap();
    let days = relay.db.daily_activity(&period, tomorrow()).await.unwrap();
    days.first()
        .map(|day| (day.accounts, day.workspaces, day.messages))
}

/// After the day has been added up.
async fn add_up(relay: &Fixture) {
    let later = Timestamp::now() + Duration::days(2);
    relay.db.add_up_activity(later).await.unwrap();
}

#[tokio::test]
async fn every_stored_message_counts_once() {
    let relay = relay().await;
    assert_eq!(counts(&relay).await, Some((0, 0, 0)));
    let id = Uuid::now_v7();
    assert_eq!(
        send(&relay, &relay.owner, "mac", id).await,
        StatusCode::CREATED
    );
    assert_eq!(
        send(&relay, &relay.owner, "mac", id).await,
        StatusCode::CONFLICT
    );
    send(&relay, &relay.owner, "mac", Uuid::now_v7()).await;
    send(&relay, &relay.guest, "phone", Uuid::now_v7()).await;
    let refused = send(&relay, &relay.stranger, "mac", Uuid::now_v7()).await;
    assert_eq!(refused, StatusCode::FORBIDDEN);
    assert_eq!(counts(&relay).await, Some((2, 1, 3)));
}

#[tokio::test(flavor = "multi_thread")]
async fn messages_at_the_same_time_all_count() {
    let relay = relay().await;
    let sending = (0..20).map(|n| {
        let relay = &relay;
        let (token, device) = if n % 2 == 0 {
            (&relay.owner, "mac")
        } else {
            (&relay.guest, "phone")
        };
        async move { send(relay, token, device, Uuid::now_v7()).await }
    });
    let sent = futures_util::future::join_all(sending).await;
    assert!(sent.iter().all(|status| *status == StatusCode::CREATED));
    assert_eq!(counts(&relay).await, Some((2, 1, 20)));
}

#[tokio::test]
async fn adding_up_keeps_the_totals_and_forgets_who_was_active() {
    let relay = relay().await;
    send(&relay, &relay.owner, "mac", Uuid::now_v7()).await;
    send(&relay, &relay.guest, "phone", Uuid::now_v7()).await;
    let has_list = || async {
        let mentioned = relay.db.columns_with(&relay.workspace).await.unwrap();
        mentioned.contains(&"active_workspaces.workspace_id".to_owned())
    };
    relay.db.add_up_activity(Timestamp::now()).await.unwrap();
    assert!(has_list().await, "today is not over");

    add_up(&relay).await;
    assert!(!has_list().await);
    assert_eq!(counts(&relay).await, Some((2, 1, 2)));
    let today = Timestamp::now().format_ymd();
    let days = relay.db.columns_with(&today).await.unwrap();
    assert_eq!(days, ["activity_days.day"]);

    // Doing it again changes nothing.
    add_up(&relay).await;
    assert_eq!(counts(&relay).await, Some((2, 1, 2)));
}

#[tokio::test]
async fn days_missed_while_the_relay_was_off_are_added_up_too() {
    let relay = relay().await;
    let accounts = "(SELECT MIN(account_id) FROM accounts)";
    let workspace = &relay.workspace;
    for (day, messages) in [("2026-01-02", 5), ("2026-01-03", 7)] {
        relay
            .db
            .execute(&format!(
                "INSERT INTO active_accounts VALUES ('{day}', {accounts});
                 INSERT INTO active_workspaces VALUES ('{day}', '{workspace}', {messages});"
            ))
            .await;
    }
    relay.db.add_up_activity(Timestamp::now()).await.unwrap();
    for day in ["2026-01-02", "2026-01-03"] {
        let found = relay.db.columns_with(day).await.unwrap();
        assert_eq!(found, ["activity_days.day"]);
    }
    let period = Period::parse("2026-01-02", "2026-01-03").unwrap();
    let days = relay.db.daily_activity(&period, Timestamp::now()).await;
    let counts: Vec<_> = days
        .unwrap()
        .iter()
        .map(|day| (day.accounts, day.workspaces, day.messages))
        .collect();
    assert_eq!(counts, [(1, 1, 5), (1, 1, 7)]);
}

#[tokio::test]
async fn deleting_an_account_on_the_same_day_takes_it_off_the_list() {
    let relay = relay().await;
    send(&relay, &relay.owner, "mac", Uuid::now_v7()).await;
    send(&relay, &relay.guest, "phone", Uuid::now_v7()).await;
    let session = crate::auth::hash_token(&relay.guest);
    let guest = relay.db.session_account(&session).await.unwrap().unwrap();
    let listed = relay.db.columns_with(&guest).await.unwrap();
    assert!(listed.contains(&"active_accounts.account_id".to_owned()));

    relay.db.delete_account(&guest).await.unwrap().unwrap();
    assert_eq!(
        relay.db.columns_with(&guest).await.unwrap(),
        Vec::<String>::new()
    );
    // Its messages stay in the workspace of somebody else, and in the count.
    assert_eq!(counts(&relay).await, Some((1, 1, 2)));
}

#[tokio::test]
async fn a_message_goes_through_even_if_it_cannot_be_counted() {
    let relay = relay().await;
    relay.db.execute("DROP TABLE active_accounts").await;
    let sent = send(&relay, &relay.owner, "mac", Uuid::now_v7()).await;
    assert_eq!(sent, StatusCode::CREATED);
    let stored = relay.db.list_envelopes(&relay.workspace, None, 0, 10).await;
    assert_eq!(stored.unwrap().len(), 1);
}

#[test]
fn a_day_is_added_up_an_hour_after_it_ends() {
    let at = |time| last_settled_day(Timestamp::parse_rfc3339(time).unwrap());
    assert_eq!(at("2026-03-10T00:59:59Z"), "2026-03-08");
    assert_eq!(at("2026-03-10T01:00:00Z"), "2026-03-09");
}

#[test]
fn only_complete_days_are_listed() {
    let now = Timestamp::parse_rfc3339("2026-03-05T12:00:00Z").unwrap();
    let period = Period::parse("2026-02-27", "2026-03-09").unwrap();
    let rows = vec![
        ("2026-03-01".into(), 1, 1, 5),
        ("2026-03-03".into(), 2, 1, 9),
        ("2026-03-05".into(), 1, 1, 1),
    ];
    let days = period.complete_days(Some("2026-03-01"), rows, now);
    let listed: Vec<_> = days
        .iter()
        .map(|day| (day.date.as_str(), day.messages))
        .collect();
    assert_eq!(
        listed,
        [("2026-03-02", 0), ("2026-03-03", 9), ("2026-03-04", 0)]
    );
    assert_eq!(period.complete_days(None, Vec::new(), now), Vec::new());
}

#[test]
fn only_real_periods_are_accepted() {
    assert!(Period::parse("2026-01-01", "2026-01-01").is_some());
    assert!(Period::parse("2026-01-01", "2027-01-01").is_some());
    for (from, through) in [
        ("2026-01-02", "2026-01-01"),
        ("2026-01-01", "2027-01-02"),
        ("2026-02-30", "2026-03-01"),
        ("2026-1-1", "2026-01-02"),
        ("", ""),
    ] {
        assert!(Period::parse(from, through).is_none(), "{from} {through}");
    }
}

/// The whole relay, as `main` puts it together.
async fn ask(db: &RelayDb, method: Method, token: &str, path: &str) -> Response {
    let state = AppState {
        db: db.clone(),
        hub: WorkspaceHub::default(),
        social: SocialSignIn::default(),
    };
    let metrics = metrics_router(db.clone(), MetricsToken::new(TOKEN).unwrap());
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let app = build_router(state).merge(metrics);
    app.oneshot(request).await.unwrap()
}

async fn body(response: Response) -> Bytes {
    to_bytes(response.into_body(), usize::MAX).await.unwrap()
}

#[tokio::test]
async fn the_portal_gets_totals_only() {
    let relay = relay().await;
    relay
        .db
        .execute("INSERT INTO activity_days VALUES ('2026-01-02', 12, 4, 345)")
        .await;
    let path = "/v1/metrics/daily?from=2026-01-02&through=2026-01-03";
    let answer = ask(&relay.db, Method::GET, TOKEN, path).await;
    assert_eq!(answer.status(), StatusCode::OK);
    let answer: Value = serde_json::from_slice(&body(answer).await).unwrap();
    assert_eq!(
        answer,
        json!({ "days": [
            { "date": "2026-01-02", "accounts": 12, "workspaces": 4, "messages": 345 },
            { "date": "2026-01-03", "accounts": 0, "workspaces": 0, "messages": 0 },
        ] })
    );
    for query in ["", "?from=2026-01-02", "?from=x&through=y"] {
        let path = format!("/v1/metrics/daily{query}");
        let answer = ask(&relay.db, Method::GET, TOKEN, &path).await;
        assert_eq!(answer.status(), StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn without_the_token_the_address_looks_unknown() {
    let relay = relay().await;
    let query = "from=2026-01-02&through=2026-01-03";
    for method in [Method::GET, Method::HEAD, Method::POST, Method::OPTIONS] {
        for token in ["", "wrong", &relay.owner] {
            let [real, unknown] = ["daily", "nothing"].map(|name| {
                let path = format!("/v1/metrics/{name}?{query}");
                let (db, method) = (&relay.db, method.clone());
                async move { ask(db, method, token, &path).await }
            });
            let (real, unknown) = (real.await, unknown.await);
            assert_eq!(real.status(), unknown.status(), "{method}");
            assert_eq!(real.headers(), unknown.headers(), "{method}");
            assert_eq!(body(real).await, body(unknown).await, "{method}");
        }
    }
}

#[test]
fn a_short_token_is_refused_and_a_token_is_never_printed() {
    assert!(MetricsToken::new("too-short").is_err());
    let token = MetricsToken::new(TOKEN).unwrap();
    assert_eq!(format!("{token:?}"), "MetricsToken(..)");
}
