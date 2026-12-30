//! Lets a signed-in phone turn its alerts on and off, and lets its notification extension fetch
//! encrypted envelopes using the short-lived opaque ticket sent in the push alert.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr},
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{post, put},
    Extension, Json, Router,
};
use serde::Deserialize;
use serde_json::json;

use crate::{
    auth,
    client_ip::ClientIp,
    push::{PushEnvironment, PushTarget},
    routes::{bearer_token_hash, err_json, require_account, AppState},
};

type Rejection = (StatusCode, Json<serde_json::Value>);

/// 32 random bytes encoded with `URL_SAFE_NO_PAD`.
const TICKET_LEN: usize = 43;
const MAX_TICKET_BODY_BYTES: usize = 4 * 1024;
const TICKET_WINDOW: Duration = Duration::from_secs(60);
const MAX_TICKET_REQUESTS_PER_CLIENT: u32 = 60;
const TICKET_SWEEP_THRESHOLD: usize = 10_000;

#[derive(Debug, Deserialize)]
struct FetchPushTicketRequest {
    ticket: String,
}

#[derive(Debug, Deserialize)]
struct PushSubscriptionRequest {
    /// Hex, as issued by Apple.
    push_token: String,
    environment: PushEnvironment,
    /// Messages sent from this device do not alert it.
    device_id: String,
}

#[derive(Clone, Debug, Default)]
struct TicketLimiter {
    windows: Arc<Mutex<HashMap<IpAddr, (Instant, u32)>>>,
}

impl TicketLimiter {
    fn check(&self, client: IpAddr, now: Instant) -> Result<(), Duration> {
        let key = client_bucket(client);
        let mut windows = self.windows.lock().unwrap_or_else(PoisonError::into_inner);
        if windows.len() >= TICKET_SWEEP_THRESHOLD {
            windows
                .retain(|_, (started, _)| now.saturating_duration_since(*started) < TICKET_WINDOW);
        }
        let entry = windows.entry(key).or_insert((now, 0));
        if now.saturating_duration_since(entry.0) >= TICKET_WINDOW {
            *entry = (now, 0);
        }
        if entry.1 >= MAX_TICKET_REQUESTS_PER_CLIENT {
            let elapsed = now.saturating_duration_since(entry.0);
            return Err(TICKET_WINDOW.saturating_sub(elapsed));
        }
        entry.1 += 1;
        Ok(())
    }
}

/// IPv6 clients usually control a whole /64, so all its addresses share one bucket.
fn client_bucket(ip: IpAddr) -> IpAddr {
    let ip = ip.to_canonical();
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => {
            let [a, b, c, d, ..] = v6.segments();
            IpAddr::V6(Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0))
        }
    }
}

pub(crate) fn router() -> Router<AppState> {
    let ticket_route = Router::new()
        .route("/v1/push/tickets", post(fetch_ticket))
        .layer(DefaultBodyLimit::max(MAX_TICKET_BODY_BYTES))
        .layer(Extension(TicketLimiter::default()));
    Router::new()
        .route("/v1/push/subscription", put(subscribe).delete(unsubscribe))
        .merge(ticket_route)
}

async fn fetch_ticket(
    State(state): State<AppState>,
    Extension(limiter): Extension<TicketLimiter>,
    ClientIp(client): ClientIp,
    body: Bytes,
) -> Response {
    if let Err(retry_after) = limiter.check(client, Instant::now()) {
        let secs = retry_after.as_secs().max(1).to_string();
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, secs)],
            Json(json!({ "error": "too many requests" })),
        )
            .into_response();
    }
    let Ok(req) = serde_json::from_slice::<FetchPushTicketRequest>(&body) else {
        return ticket_not_found();
    };
    if !is_push_ticket(&req.ticket) {
        return ticket_not_found();
    }
    let ticket_hash = auth::hash_token(&req.ticket);
    match state.db.push_ticket_envelopes(&ticket_hash).await {
        Ok(Some(envelopes)) => (
            StatusCode::OK,
            [(header::CACHE_CONTROL, "no-store")],
            Json(json!({ "envelopes": envelopes })),
        )
            .into_response(),
        Ok(None) => ticket_not_found(),
        Err(_) => err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "push ticket lookup failed",
        )
        .into_response(),
    }
}

/// Unknown, expired, unsubscribed, and removed tickets all get the exact same 404.
fn ticket_not_found() -> Response {
    err_json(StatusCode::NOT_FOUND, "not found").into_response()
}

fn is_push_ticket(ticket: &str) -> bool {
    ticket.len() == TICKET_LEN
        && ticket
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

async fn subscribe(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<PushSubscriptionRequest>,
) -> Result<StatusCode, Rejection> {
    require_account(&state, &headers).await?;
    if !is_push_token(&req.push_token) {
        return Err(err_json(StatusCode::BAD_REQUEST, "invalid push_token"));
    }
    if req.device_id.is_empty()
        || req.device_id.len() > 128
        || req.device_id.chars().any(char::is_control)
    {
        return Err(err_json(StatusCode::BAD_REQUEST, "invalid device_id"));
    }
    let target = PushTarget {
        token: req.push_token.to_ascii_lowercase(),
        environment: req.environment,
    };
    state
        .db
        .save_push_subscription(&bearer_token_hash(&headers, None)?, &req.device_id, &target)
        .await
        .map_err(|_| {
            err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "push subscription failed",
            )
        })?;
    Ok(StatusCode::NO_CONTENT)
}

async fn unsubscribe(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<StatusCode, Rejection> {
    require_account(&state, &headers).await?;
    state
        .db
        .delete_push_subscription(&bearer_token_hash(&headers, None)?)
        .await
        .map_err(|_| {
            err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "push subscription failed",
            )
        })?;
    Ok(StatusCode::NO_CONTENT)
}

/// The token becomes part of a URL path, so nothing but hex may pass. Apple does not promise a
/// fixed length.
fn is_push_token(token: &str) -> bool {
    (64..=200).contains(&token.len()) && token.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::{
        net::{IpAddr, SocketAddr},
        sync::{Arc, Mutex},
        time::{Duration, Instant},
    };

    use axum::{
        body::Body,
        extract::ConnectInfo,
        http::{header, Request, StatusCode},
    };
    use futures_util::future::BoxFuture;
    use rdio_protocol::{PublishEnvelopeRequest, Timestamp, WireEnvelope};
    use serde_json::Value;
    use tower::ServiceExt;

    use super::{is_push_ticket, is_push_token, TicketLimiter, MAX_TICKET_REQUESTS_PER_CLIENT};
    use crate::{
        auth, build_router,
        push::{PushError, PushNotifier, PushSender, PushTarget},
        routes::AppState,
        social::SocialSignIn,
        RelayDb, WorkspaceHub,
    };

    #[derive(Debug, Default)]
    struct CapturePush {
        sent: Mutex<Vec<(String, String)>>,
    }

    impl PushSender for CapturePush {
        fn send<'a>(
            &'a self,
            target: &'a PushTarget,
            ticket: &'a str,
        ) -> BoxFuture<'a, Result<(), PushError>> {
            self.sent
                .lock()
                .unwrap()
                .push((target.token.clone(), ticket.to_owned()));
            Box::pin(async { Ok(()) })
        }
    }

    struct TestRelay {
        db: RelayDb,
        hub: WorkspaceHub,
        app: axum::Router,
        account_id: String,
        workspace_id: String,
        session_hash: String,
        push_token: String,
        capture: Arc<CapturePush>,
    }

    async fn setup_relay() -> TestRelay {
        let id = uuid::Uuid::now_v7().to_string();
        let db = match std::env::var("RDIO_TEST_POSTGRES_URL") {
            Ok(url) => RelayDb::connect_postgres(&url).await.unwrap(),
            Err(_) => {
                RelayDb::open(&std::env::temp_dir().join(format!("rdio-ticket-{id}.db"))).unwrap()
            }
        };
        let (_, session_hash) = auth::generate_session_token();
        let account_id = db
            .create_account(&format!("{id}@example.com"), "hash", &session_hash)
            .await
            .unwrap();
        let workspace_id = db
            .create_workspace(&account_id, "home")
            .await
            .unwrap()
            .workspace_id;
        let capture = Arc::new(CapturePush::default());
        let push = PushNotifier::start(db.clone(), capture.clone());
        let hub = WorkspaceHub::default().with_push(push);
        let app = build_router(AppState {
            db: db.clone(),
            hub: hub.clone(),
            social: SocialSignIn::default(),
        });
        let push_token = format!("{:0>64}", id.replace('-', ""));
        TestRelay {
            db,
            hub,
            app,
            account_id,
            workspace_id,
            session_hash,
            push_token,
            capture,
        }
    }

    impl TestRelay {
        async fn subscribe(&self, device_id: &str) {
            let target = PushTarget::from_row(self.push_token.clone(), "sandbox");
            self.db
                .save_push_subscription(&self.session_hash, device_id, &target)
                .await
                .unwrap();
        }

        async fn publish(
            &self,
            channel: &str,
            from_device: &str,
            message_id: &str,
        ) -> WireEnvelope {
            let env = self
                .db
                .insert_envelope(
                    &PublishEnvelopeRequest {
                        protocol_version: 1,
                        workspace_id: self.workspace_id.clone(),
                        channel_id: channel.into(),
                        message_id: message_id.into(),
                        sender_device_id: from_device.into(),
                        key_epoch: 0,
                        nonce_b64: "AAAA".into(),
                        ciphertext_b64: "BBBB".into(),
                        signature_b64: "CCCC".into(),
                    },
                    &self.account_id,
                )
                .await
                .unwrap();
            self.hub.publish(
                &self.workspace_id,
                rdio_protocol::RelayEvent::Envelope(Box::new(env.clone())),
            );
            env
        }

        async fn get_ticket(
            &self,
            ticket: &str,
            ip: &str,
        ) -> (StatusCode, header::HeaderMap, Value) {
            let addr: SocketAddr = format!("{ip}:5000").parse().unwrap();
            let payload = serde_json::json!({ "ticket": ticket }).to_string();
            let req = Request::builder()
                .method("POST")
                .uri("/v1/push/tickets")
                .header(header::CONTENT_TYPE, "application/json")
                .extension(ConnectInfo(addr))
                .body(Body::from(payload))
                .unwrap();
            let res = self.app.clone().oneshot(req).await.unwrap();
            let status = res.status();
            let headers = res.headers().clone();
            let bytes = axum::body::to_bytes(res.into_body(), 1024 * 1024)
                .await
                .unwrap();
            let body: Value = serde_json::from_slice(&bytes).unwrap();
            (status, headers, body)
        }
    }

    async fn wait_for_ticket(capture: &CapturePush, count: usize) -> String {
        for _ in 0..100 {
            if let Some((_, ticket)) = capture.sent.lock().unwrap().get(count - 1).cloned() {
                return ticket;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        unreachable!("timed out waiting for push ticket #{count}");
    }

    #[test]
    fn push_tokens_are_plain_hex() {
        assert!(is_push_token(&"aB3".repeat(22)));
        assert!(!is_push_token("ab"));
        assert!(!is_push_token(&"a".repeat(201)));
        assert!(!is_push_token(&format!("{}/../x", "a".repeat(64))));
    }

    #[test]
    fn push_tickets_are_256_bit_base64url() {
        let ticket = auth::random_secret();
        assert!(is_push_ticket(&ticket));
        assert!(!is_push_ticket("short"));
        assert!(!is_push_ticket(&format!("{}=", &ticket[..42])));
        assert!(!is_push_ticket(&format!("{}/", &ticket[..42])));
    }

    #[tokio::test]
    async fn ticket_returns_newest_20_since_last_alert_without_auth() {
        let relay = setup_relay().await;
        // Pre-subscription message must not appear in future push tickets.
        relay.publish("general", "laptop", "pre-sub").await;
        relay.subscribe("phone").await;

        // 25 messages from laptop + 1 from the phone itself.
        for i in 0..25 {
            relay
                .publish("general", "laptop", &format!("msg-{i:02}"))
                .await;
        }
        relay.publish("general", "phone", "self-msg").await;

        let ticket = wait_for_ticket(&relay.capture, 1).await;
        assert!(is_push_ticket(&ticket));

        // Raw ticket is never stored as key; looking up by raw string fails while hash succeeds.
        assert_eq!(relay.db.push_ticket_envelopes(&ticket).await.unwrap(), None);

        let (status, headers, body) = relay.get_ticket(&ticket, "198.51.100.1").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
        let envelopes: Vec<WireEnvelope> =
            serde_json::from_value(body["envelopes"].clone()).unwrap();
        assert_eq!(envelopes.len(), 20);
        assert!(envelopes.iter().all(|e| e.message_id != "pre-sub"));
        assert!(envelopes.iter().all(|e| e.sender_device_id != "phone"));
        let ids: Vec<&str> = envelopes.iter().map(|e| e.message_id.as_str()).collect();
        let expected: Vec<String> = (5..25).map(|i| format!("msg-{i:02}")).collect();
        assert_eq!(ids, expected);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn ticket_enforces_channel_scope_and_advances_cursor_between_alerts() {
        let relay = setup_relay().await;
        // Create a guest scoped strictly to #shared.
        let guest_id = uuid::Uuid::now_v7().to_string();
        let (_, guest_session) = auth::generate_session_token();
        let guest_account = relay
            .db
            .create_account(&format!("{guest_id}@example.com"), "hash", &guest_session)
            .await
            .unwrap();
        let invite = relay
            .db
            .create_channel_invite(
                &relay.workspace_id,
                "shared",
                &rdio_protocol::CreateChannelInviteRequest {
                    inviter_device_id: "laptop".into(),
                    inviter_label: "Laptop".into(),
                    inviter_ed25519_public_b64: "ed".into(),
                    inviter_x25519_public_b64: "x".into(),
                    wakeup_policy: "on_mention".into(),
                    max_turns: 3,
                },
            )
            .await
            .unwrap();
        relay
            .db
            .accept_channel_invite(
                &invite.invite_code,
                &guest_account,
                &rdio_protocol::AcceptChannelInviteRequest {
                    device_id: "guest-phone".into(),
                    label: "Guest".into(),
                    ed25519_public_b64: "ged".into(),
                    x25519_public_b64: "gx".into(),
                    enrollment_nonce: "n".into(),
                    enrollment_expires_at: Timestamp::now().add_secs(3600).to_rfc3339(),
                    enrollment_signature_b64: "sig".into(),
                },
            )
            .await
            .unwrap();
        relay
            .db
            .grant_channel_invite(
                &invite.invite_code,
                &rdio_protocol::RelayChannelKeyGrant {
                    workspace_id: relay.workspace_id.clone(),
                    channel_id: "shared".into(),
                    key_epoch: 0,
                    grantor_device_id: "laptop".into(),
                    recipient_device_id: "guest-phone".into(),
                    ephemeral_x25519_public_b64: "x".into(),
                    nonce_b64: "n".into(),
                    ciphertext_b64: "k".into(),
                    signature_b64: "s".into(),
                },
            )
            .await
            .unwrap();
        let guest_push_token = format!("{:0>64}", guest_id.replace('-', ""));
        relay
            .db
            .save_push_subscription(
                &guest_session,
                "guest-phone",
                &PushTarget::from_row(guest_push_token.clone(), "sandbox"),
            )
            .await
            .unwrap();

        relay.publish("private", "laptop", "secret-msg").await;
        relay.publish("shared", "laptop", "allowed-1").await;

        let t1 = auth::random_secret();
        let issued = relay
            .db
            .issue_push_ticket(
                &guest_push_token,
                &auth::hash_token(&t1),
                Timestamp::now().timestamp() + 3600,
            )
            .await
            .unwrap()
            .unwrap();
        relay
            .db
            .advance_push_alert_cursor(&issued.session_token_hash, issued.up_to_seq_id)
            .await
            .unwrap();

        let (status, _, body) = relay.get_ticket(&t1, "198.51.100.2").await;
        assert_eq!(status, StatusCode::OK);
        let envelopes: Vec<WireEnvelope> =
            serde_json::from_value(body["envelopes"].clone()).unwrap();
        assert_eq!(envelopes.len(), 1);
        assert_eq!(envelopes[0].message_id, "allowed-1");

        // Second alert only returns envelopes after the first alert's cursor.
        relay.publish("shared", "laptop", "allowed-2").await;
        let t2 = auth::random_secret();
        relay
            .db
            .issue_push_ticket(
                &guest_push_token,
                &auth::hash_token(&t2),
                Timestamp::now().timestamp() + 3600,
            )
            .await
            .unwrap()
            .unwrap();
        let (status, _, body) = relay.get_ticket(&t2, "198.51.100.2").await;
        assert_eq!(status, StatusCode::OK);
        let envelopes: Vec<WireEnvelope> =
            serde_json::from_value(body["envelopes"].clone()).unwrap();
        assert_eq!(envelopes.len(), 1);
        assert_eq!(envelopes[0].message_id, "allowed-2");
    }

    #[tokio::test]
    async fn unknown_expired_unsubscribed_and_removed_tickets_all_return_same_404() {
        let relay = setup_relay().await;
        relay.subscribe("phone").await;
        relay.publish("general", "laptop", "m1").await;

        let (unknown_status, _, unknown_body) = relay
            .get_ticket(&auth::random_secret(), "198.51.100.3")
            .await;
        assert_eq!(unknown_status, StatusCode::NOT_FOUND);

        let (malformed_status, _, malformed_body) =
            relay.get_ticket("not-a-valid-ticket", "198.51.100.3").await;
        assert_eq!(malformed_status, StatusCode::NOT_FOUND);
        assert_eq!(malformed_body, unknown_body);

        // Expired ticket returns identical 404.
        let expired = auth::random_secret();
        relay
            .db
            .issue_push_ticket(
                &relay.push_token,
                &auth::hash_token(&expired),
                Timestamp::now().timestamp() - 1,
            )
            .await
            .unwrap()
            .unwrap();
        let (exp_status, _, exp_body) = relay.get_ticket(&expired, "198.51.100.3").await;
        assert_eq!(exp_status, StatusCode::NOT_FOUND);
        assert_eq!(exp_body, unknown_body);

        // Unsubscribing immediately invalidates an active ticket.
        let active = auth::random_secret();
        relay
            .db
            .issue_push_ticket(
                &relay.push_token,
                &auth::hash_token(&active),
                Timestamp::now().timestamp() + 3600,
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            relay.get_ticket(&active, "198.51.100.3").await.0,
            StatusCode::OK
        );
        relay
            .db
            .delete_push_subscription(&relay.session_hash)
            .await
            .unwrap();
        let (unsub_status, _, unsub_body) = relay.get_ticket(&active, "198.51.100.3").await;
        assert_eq!(unsub_status, StatusCode::NOT_FOUND);
        assert_eq!(unsub_body, unknown_body);

        // Signing out (deleting session) also invalidates active tickets.
        relay.subscribe("phone").await;
        let signed_out = auth::random_secret();
        relay
            .db
            .issue_push_ticket(
                &relay.push_token,
                &auth::hash_token(&signed_out),
                Timestamp::now().timestamp() + 3600,
            )
            .await
            .unwrap()
            .unwrap();
        relay.db.delete_session(&relay.session_hash).await.unwrap();
        let (so_status, _, so_body) = relay.get_ticket(&signed_out, "198.51.100.3").await;
        assert_eq!(so_status, StatusCode::NOT_FOUND);
        assert_eq!(so_body, unknown_body);

        // Removing the phone device (APNs Unregistered or device removal) returns the same 404.
        let (_, new_session) = auth::generate_session_token();
        relay
            .db
            .create_session(&relay.account_id, &new_session)
            .await
            .unwrap();
        let target = PushTarget::from_row(relay.push_token.clone(), "sandbox");
        relay
            .db
            .save_push_subscription(&new_session, "phone", &target)
            .await
            .unwrap();
        let unregistered = auth::random_secret();
        relay
            .db
            .issue_push_ticket(
                &relay.push_token,
                &auth::hash_token(&unregistered),
                Timestamp::now().timestamp() + 3600,
            )
            .await
            .unwrap()
            .unwrap();
        relay.db.delete_push_token(&relay.push_token).await.unwrap();
        let (unreg_status, _, unreg_body) = relay.get_ticket(&unregistered, "198.51.100.3").await;
        assert_eq!(unreg_status, StatusCode::NOT_FOUND);
        assert_eq!(unreg_body, unknown_body);
    }

    #[tokio::test]
    async fn ticket_route_rate_limits_per_client_ip() {
        let relay = setup_relay().await;
        let missing = auth::random_secret();
        for _ in 0..MAX_TICKET_REQUESTS_PER_CLIENT {
            let (status, _, _) = relay.get_ticket(&missing, "203.0.113.10").await;
            assert_eq!(status, StatusCode::NOT_FOUND);
        }
        let (limited_status, headers, _) = relay.get_ticket(&missing, "203.0.113.10").await;
        assert_eq!(limited_status, StatusCode::TOO_MANY_REQUESTS);
        assert!(headers.contains_key(header::RETRY_AFTER));

        // Another client IP is not blocked.
        let (other_status, _, _) = relay.get_ticket(&missing, "203.0.113.11").await;
        assert_eq!(other_status, StatusCode::NOT_FOUND);
    }

    #[test]
    fn ipv6_addresses_in_same_slash_64_share_ticket_rate_limit() {
        let limiter = TicketLimiter::default();
        let now = Instant::now();
        let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2::ffff".parse().unwrap();
        for _ in 0..MAX_TICKET_REQUESTS_PER_CLIENT {
            assert!(limiter.check(a, now).is_ok());
        }
        assert!(limiter.check(b, now).is_err());
    }
}
