//! Connections that are already open must close when their session ends.
//!
//! Uses the Postgres server in `RDIO_TEST_POSTGRES_URL` if set, and SQLite otherwise.

#![allow(clippy::unwrap_used)]

use std::time::Duration;

use axum::{
    body::{to_bytes, Body, BodyDataStream},
    http::{header, Method, Request, StatusCode},
    response::Response,
    Router,
};
use futures_util::{SinkExt, StreamExt};
use rdio_relay::{
    build_router_behind, AppState, ClientIpSource, RelayDb, SocialSignIn, WorkspaceHub,
};
use serde_json::{json, Value};
use tokio::{net::TcpStream, time::timeout};
use tokio_tungstenite::{
    connect_async, tungstenite::protocol::frame::coding::CloseCode, tungstenite::Message,
    MaybeTlsStream, WebSocketStream,
};
use tower::ServiceExt;
use uuid::Uuid;

const SOON: Duration = Duration::from_secs(5);

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// A relay with one workspace, whose owner is signed in on two devices.
struct Relay {
    app: Router,
    address: String,
    workspace: String,
    phone: String,
    laptop: String,
}

impl Relay {
    async fn start() -> Self {
        let id = Uuid::now_v7();
        let db = match std::env::var("RDIO_TEST_POSTGRES_URL") {
            Ok(url) => RelayDb::connect_postgres(&url).await.unwrap(),
            Err(_) => {
                RelayDb::open(&std::env::temp_dir().join(format!("rdio-live-{id}.db"))).unwrap()
            }
        };
        let state = AppState {
            db,
            hub: WorkspaceHub::default(),
            social: SocialSignIn::default(),
        };
        let app = build_router_behind(state, ClientIpSource::TrustedProxy);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let server = app.clone();
        tokio::spawn(async move { axum::serve(listener, server).await.unwrap() });

        let account =
            json!({ "email": format!("{id}@example.com"), "password": "correct-horse-battery" });
        let phone = call(&app, "/v1/auth/signup", "", &account).await;
        let laptop = call(&app, "/v1/auth/login", "", &account).await;
        let phone = body(phone).await["access_token"]
            .as_str()
            .unwrap()
            .to_owned();
        let laptop = body(laptop).await["access_token"]
            .as_str()
            .unwrap()
            .to_owned();
        let created = call(&app, "/v1/workspaces", &phone, &json!({ "name": "home" })).await;
        let workspace = body(created).await["workspace_id"]
            .as_str()
            .unwrap()
            .to_owned();
        Self {
            app,
            address,
            workspace,
            phone,
            laptop,
        }
    }

    async fn socket(&self, token: &str) -> Socket {
        let (address, workspace) = (&self.address, &self.workspace);
        let url = format!("ws://{address}/v1/workspaces/{workspace}/ws?token={token}");
        connect_async(url).await.unwrap().0
    }

    /// Connects somebody who joined a channel by invite.
    async fn guest_socket(&self) -> Socket {
        let account = json!({
            "email": format!("{}@example.com", Uuid::now_v7()), "password": "correct-horse-battery",
        });
        let guest = body(call(&self.app, "/v1/auth/signup", "", &account).await).await;
        let token = guest["access_token"].as_str().unwrap();
        let invites = format!("/v1/workspaces/{}/channels/shared/invites", self.workspace);
        let invite = json!({
            "inviter_device_id": "mac", "inviter_label": "mac", "inviter_ed25519_public_b64": "e",
            "inviter_x25519_public_b64": "x", "wakeup_policy": "approve_first", "max_turns": 10,
        });
        let invite = body(call(&self.app, &invites, &self.phone, &invite).await).await;
        let path = format!("/v1/invites/{}", invite["invite_code"].as_str().unwrap());
        let acceptance = json!({
            "device_id": "guest", "label": "guest", "ed25519_public_b64": "e",
            "x25519_public_b64": "x", "enrollment_nonce": "a".repeat(16),
            "enrollment_expires_at": rdio_protocol::Timestamp::now() + time::Duration::hours(1),
            "enrollment_signature_b64": "s",
        });
        let accepted = call(&self.app, &format!("{path}/accept"), token, &acceptance).await;
        assert_eq!(accepted.status(), StatusCode::OK);
        let grant = json!({
            "workspace_id": self.workspace, "channel_id": "shared", "key_epoch": 0,
            "grantor_device_id": "mac", "recipient_device_id": "guest",
            "ephemeral_x25519_public_b64": "e", "nonce_b64": "n", "ciphertext_b64": "c",
            "signature_b64": "s",
        });
        let granted = call(&self.app, &format!("{path}/grant"), &self.phone, &grant).await;
        assert_eq!(granted.status(), StatusCode::OK);
        self.socket(token).await
    }

    async fn events(&self, token: &str) -> BodyDataStream {
        let path = format!("/v1/workspaces/{}/stream", self.workspace);
        let response = send(&self.app, Method::GET, &path, token, Body::empty()).await;
        assert_eq!(response.status(), StatusCode::OK);
        response.into_body().into_data_stream()
    }

    async fn log_out(&self, token: &str) {
        let response = call(&self.app, "/v1/auth/logout", token, &json!({})).await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
    }

    fn message(&self) -> Value {
        json!({
            "protocol_version": 1, "workspace_id": self.workspace, "channel_id": "general",
            "message_id": Uuid::now_v7().to_string(), "sender_device_id": "device",
            "key_epoch": 0, "nonce_b64": "AAAA", "ciphertext_b64": "BBBB", "signature_b64": "CCCC",
        })
    }

    async fn publish(&self, token: &str) {
        let path = format!("/v1/workspaces/{}/envelopes", self.workspace);
        let response = call(&self.app, &path, token, &self.message()).await;
        assert!(response.status().is_success());
    }
}

async fn send(app: &Router, method: Method, path: &str, token: &str, body: Body) -> Response {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("x-forwarded-for", "192.0.2.1")
        .body(body)
        .unwrap();
    app.clone().oneshot(request).await.unwrap()
}

async fn call(app: &Router, path: &str, token: &str, json: &Value) -> Response {
    send(app, Method::POST, path, token, Body::from(json.to_string())).await
}

async fn body(response: Response) -> Value {
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

async fn next(socket: &mut Socket) -> Message {
    timeout(SOON, socket.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn logging_out_closes_that_sessions_socket_only() {
    let relay = Relay::start().await;
    let mut phone = relay.socket(&relay.phone).await;
    let mut laptop = relay.socket(&relay.laptop).await;

    relay.publish(&relay.laptop).await;
    assert!(next(&mut phone).await.is_text());
    assert!(next(&mut laptop).await.is_text());

    relay.log_out(&relay.phone).await;
    relay.publish(&relay.laptop).await;
    let closed = next(&mut phone).await;
    assert!(
        matches!(&closed, Message::Close(Some(frame)) if frame.code == CloseCode::Policy),
        "expected a close, got {closed:?}"
    );
    assert!(next(&mut laptop).await.is_text());
}

#[tokio::test]
async fn a_signed_out_socket_cannot_publish() {
    let relay = Relay::start().await;
    let mut phone = relay.socket(&relay.phone).await;
    let mut laptop = relay.socket(&relay.laptop).await;
    relay.log_out(&relay.phone).await;

    let mut frame = relay.message();
    frame["op"] = json!("publish");
    let _ = phone.send(Message::text(frame.to_string())).await;
    assert!(next(&mut phone).await.is_close());

    let quiet = timeout(Duration::from_millis(300), laptop.next()).await;
    assert!(quiet.is_err(), "the message was delivered: {quiet:?}");
}

#[tokio::test]
async fn logging_out_ends_that_sessions_event_stream() {
    let relay = Relay::start().await;
    let mut phone = relay.events(&relay.phone).await;
    let mut laptop = relay.events(&relay.laptop).await;

    relay.publish(&relay.laptop).await;
    assert!(timeout(SOON, phone.next()).await.unwrap().is_some());
    assert!(timeout(SOON, laptop.next()).await.unwrap().is_some());

    relay.log_out(&relay.phone).await;
    relay.publish(&relay.laptop).await;
    assert!(timeout(SOON, phone.next()).await.unwrap().is_none());
    assert!(timeout(SOON, laptop.next()).await.unwrap().is_some());
}

#[tokio::test]
async fn only_a_signed_in_phone_can_subscribe_to_alerts() {
    let relay = Relay::start().await;
    let path = "/v1/push/subscription";
    let phone = |push_token: &str| {
        json!({ "push_token": push_token, "environment": "sandbox", "device_id": "phone" })
            .to_string()
    };
    let valid = "ab".repeat(32);
    for (token, push_token, expected) in [
        ("nobody", valid.as_str(), StatusCode::UNAUTHORIZED),
        (&relay.phone, "../../x", StatusCode::BAD_REQUEST),
        (&relay.phone, &valid, StatusCode::NO_CONTENT),
        // Registering again, as the app does at every launch, must keep working.
        (&relay.phone, &valid, StatusCode::NO_CONTENT),
    ] {
        let body = Body::from(phone(push_token));
        let response = send(&relay.app, Method::PUT, path, token, body).await;
        assert_eq!(response.status(), expected);
    }
    let response = send(
        &relay.app,
        Method::DELETE,
        path,
        &relay.phone,
        Body::empty(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn deleting_a_message_the_relay_already_purged_still_reaches_other_devices() {
    let relay = Relay::start().await;
    let mut laptop = relay.socket(&relay.laptop).await;
    let path = format!(
        "/v1/workspaces/{}/channels/general/messages/purged-earlier",
        relay.workspace
    );
    let response = send(
        &relay.app,
        Method::DELETE,
        &path,
        &relay.phone,
        Body::empty(),
    )
    .await;
    assert_eq!(body(response).await["deleted_from_relay"], json!(false));

    let event = next(&mut laptop).await.into_text().unwrap();
    assert!(event.contains("purged-earlier"), "{event}");
}

#[tokio::test]
async fn a_message_leaves_the_relay_once_every_device_confirmed_it_over_http() {
    let relay = Relay::start().await;
    let workspace = format!("/v1/workspaces/{}", relay.workspace);
    for device in ["phone", "mac"] {
        let keys = json!({
            "device_id": device, "label": device,
            "ed25519_public_b64": "AAAA", "x25519_public_b64": "BBBB",
        });
        let path = format!("{workspace}/devices");
        let response = call(&relay.app, &path, &relay.phone, &keys).await;
        assert_eq!(response.status(), StatusCode::CREATED);
    }
    relay.publish(&relay.phone).await;
    let list = format!("{workspace}/envelopes?after_seq=0");
    let waiting = || async {
        let response = send(&relay.app, Method::GET, &list, &relay.phone, Body::empty()).await;
        body(response).await["envelopes"]
            .as_array()
            .unwrap()
            .clone()
    };
    let seq_id = waiting().await[0]["seq_id"].as_i64().unwrap();

    let stranger = json!({
        "email": format!("{}@example.com", Uuid::now_v7()), "password": "correct-horse-battery",
    });
    let stranger = body(call(&relay.app, "/v1/auth/signup", "", &stranger).await).await;
    let stranger = stranger["access_token"].as_str().unwrap();
    for (token, device, number, expected, left) in [
        ("nobody", "phone", seq_id, StatusCode::UNAUTHORIZED, 1),
        (stranger, "phone", seq_id, StatusCode::FORBIDDEN, 1),
        (&relay.phone, "unknown", seq_id, StatusCode::FORBIDDEN, 1),
        (&relay.phone, "phone", 0, StatusCode::BAD_REQUEST, 1),
        (&relay.phone, "phone", seq_id, StatusCode::NO_CONTENT, 1),
        (&relay.phone, "mac", seq_id, StatusCode::NO_CONTENT, 0),
    ] {
        let path = format!("{workspace}/devices/{device}/receipts");
        let response = call(&relay.app, &path, token, &json!({ "seq_id": number })).await;
        assert_eq!(response.status(), expected, "{device} {number}");
        assert_eq!(waiting().await.len(), left, "{device} {number}");
    }
}

#[tokio::test]
async fn a_returning_device_gets_everything_it_missed_before_anything_new() {
    let relay = Relay::start().await;
    // More than the relay reads from its database at once.
    for _ in 0..205 {
        relay.publish(&relay.phone).await;
    }
    let (address, workspace) = (&relay.address, &relay.workspace);
    let url = format!(
        "ws://{address}/v1/workspaces/{workspace}/ws?token={}&after_seq=0",
        relay.laptop
    );
    let mut laptop = connect_async(url).await.unwrap().0;
    let mut received = Vec::new();
    while received.len() < 206 {
        if received.len() == 200 {
            relay.publish(&relay.phone).await;
        }
        let text = next(&mut laptop).await.into_text().unwrap();
        let event: Value = serde_json::from_str(&text).unwrap();
        received.push(event["event"]["seq_id"].as_i64().unwrap());
    }
    // The new message can arrive twice, once from storage and once live, but never early.
    let path = format!(
        "/v1/workspaces/{workspace}/envelopes?after_seq={}",
        received[199]
    );
    let rest = send(&relay.app, Method::GET, &path, &relay.phone, Body::empty()).await;
    let rest = body(rest).await["envelopes"].as_array().unwrap().clone();
    let rest: Vec<i64> = rest.iter().map(|e| e["seq_id"].as_i64().unwrap()).collect();
    assert_eq!(rest.len(), 6);
    assert_eq!(received[200..], rest);
}

#[tokio::test]
async fn deletions_are_listed_in_pages_and_only_once_per_message() {
    let relay = Relay::start().await;
    let workspace = format!("/v1/workspaces/{}", relay.workspace);
    let delete = |message: String| {
        let path = format!("{workspace}/channels/general/messages/{message}");
        let relay = &relay;
        async move {
            let nothing = Body::empty();
            send(&relay.app, Method::DELETE, &path, &relay.phone, nothing)
                .await
                .status()
        }
    };
    for number in 0..205 {
        assert_eq!(delete(format!("m{number}")).await, StatusCode::OK);
    }
    assert_eq!(delete("m0".into()).await, StatusCode::OK);
    assert_eq!(delete("x".repeat(129)).await, StatusCode::BAD_REQUEST);

    let page = |after: i64| {
        let path = format!("{workspace}/deletions?after_id={after}");
        let relay = &relay;
        async move {
            let nothing = Body::empty();
            let page = send(&relay.app, Method::GET, &path, &relay.laptop, nothing).await;
            body(page).await["deletions"].as_array().unwrap().clone()
        }
    };
    let first = page(0).await;
    let rest = page(first[199]["deletion_id"].as_i64().unwrap()).await;
    assert_eq!((first.len(), rest.len()), (200, 5));
    assert_eq!(first[0]["message_id"], "m0");
    assert_eq!(rest[4]["message_id"], "m204");
}

#[tokio::test]
async fn publishing_twice_over_a_websocket_confirms_the_same_message() {
    let relay = Relay::start().await;
    let device = json!({
        "device_id": "device", "label": "Phone",
        "ed25519_public_b64": "e", "x25519_public_b64": "x",
    });
    let path = format!("/v1/workspaces/{}/devices", relay.workspace);
    let registered = call(&relay.app, &path, &relay.phone, &device).await;
    assert!(registered.status().is_success());

    let mut socket = relay.socket(&relay.phone).await;
    let mut publish = relay.message();
    publish["op"] = "publish".into();
    let mut confirmed = Vec::new();
    for _ in 0..2 {
        let frame = Message::Text(publish.to_string().into());
        socket.send(frame).await.unwrap();
        while let Ok(Some(Ok(frame))) = timeout(SOON, socket.next()).await {
            let frame: Value = serde_json::from_str(frame.to_text().unwrap()).unwrap();
            assert_ne!(frame["op"], "error", "{frame}");
            if frame["op"] == "ack" {
                confirmed.push(frame["seq_id"].as_i64().unwrap());
                break;
            }
        }
    }
    assert_eq!(confirmed.len(), 2);
    assert_eq!(confirmed[0], confirmed[1]);
}

#[tokio::test]
async fn deleting_the_account_closes_every_connection_at_once() {
    let relay = Relay::start().await;
    let mut guest = relay.guest_socket().await;
    let mut phone = relay.socket(&relay.phone).await;
    let mut laptop = relay.socket(&relay.laptop).await;

    let proof = json!({ "proof": { "kind": "password", "password": "correct-horse-battery" } });
    let deleted = call(&relay.app, "/v1/account/deletion", &relay.phone, &proof).await;
    assert_eq!(deleted.status(), StatusCode::OK);
    // The guest's own session goes on, but the workspace is gone.
    for socket in [&mut phone, &mut laptop, &mut guest] {
        let closed = next(socket).await;
        assert!(
            matches!(&closed, Message::Close(Some(frame)) if frame.code == CloseCode::Policy),
            "expected a close, got {closed:?}"
        );
    }
    let address = format!(
        "ws://{}/v1/workspaces/{}/ws?token={}",
        relay.address, relay.workspace, relay.phone
    );
    let refused = connect_async(address).await.unwrap_err();
    assert!(matches!(
        refused,
        tokio_tungstenite::tungstenite::Error::Http(answer)
            if answer.status() == StatusCode::UNAUTHORIZED
    ));
}
