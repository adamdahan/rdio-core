//! Why the relay did not store a message, and what it tells the sender.

use axum::{http::StatusCode, Json};
use rdio_protocol::{WireEnvelope, ALREADY_SENT, KEY_REPLACED, MESSAGES_FULL, MESSAGE_DELETED};
use serde_json::{json, Value};

use crate::{
    device_removal::DEVICE_WAS_REMOVED,
    routes::{err_json, ACCOUNT_DELETED},
};

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PublishError {
    /// The same account and device sent this message before, to the same channel.
    AlreadySent(Box<WireEnvelope>),
    /// A message with this ID was deleted from this channel.
    Deleted,
    /// Another message has this ID. The sender is not told anything about it.
    IdTaken,
    AccountDeleted,
    DeviceRemoved,
    /// It was not sealed with the workspace's current key.
    KeyReplaced,
    /// The workspace's messages take up all the room they may.
    Full,
    Database(String),
}

impl From<String> for PublishError {
    fn from(error: String) -> Self {
        Self::Database(error)
    }
}

impl PublishError {
    pub(crate) fn message(&self) -> &'static str {
        match self {
            Self::AlreadySent(_) => "you already sent this message",
            Self::Deleted => "this message was deleted",
            Self::IdTaken => "duplicate or invalid envelope",
            Self::AccountDeleted => ACCOUNT_DELETED,
            Self::DeviceRemoved => DEVICE_WAS_REMOVED,
            Self::KeyReplaced => "this message was not encrypted with the workspace's current key",
            Self::Full => "this workspace has no room for more messages",
            Self::Database(_) => "publish failed",
        }
    }

    pub(crate) fn into_rejection(self) -> (StatusCode, Json<Value>) {
        let message = self.message();
        match self {
            Self::AlreadySent(envelope) => (
                StatusCode::CONFLICT,
                Json(json!({ "error": message, "code": ALREADY_SENT, "envelope": envelope })),
            ),
            Self::Deleted => (
                StatusCode::GONE,
                Json(json!({ "error": message, "code": MESSAGE_DELETED })),
            ),
            Self::IdTaken => err_json(StatusCode::CONFLICT, message),
            Self::AccountDeleted => err_json(StatusCode::UNAUTHORIZED, message),
            Self::DeviceRemoved => err_json(StatusCode::FORBIDDEN, message),
            Self::KeyReplaced => (
                StatusCode::PRECONDITION_FAILED,
                Json(json!({ "error": message, "code": KEY_REPLACED })),
            ),
            Self::Full => (
                StatusCode::INSUFFICIENT_STORAGE,
                Json(json!({ "error": message, "code": MESSAGES_FULL })),
            ),
            Self::Database(_) => err_json(StatusCode::INTERNAL_SERVER_ERROR, message),
        }
    }
}

/// Uses the Postgres server in `RDIO_TEST_POSTGRES_URL` if set, and `SQLite` otherwise.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use axum::{body::Body, http::Request};
    use rdio_protocol::RelayEvent;
    use uuid::Uuid;

    use super::*;
    use crate::blob_routes::tests::{Fixture, Reply};

    /// The owner has registered "mac" and "mini". "phone" belongs to a guest of one channel.
    async fn relay() -> Fixture {
        let relay = Fixture::new().await;
        for device in ["mac", "mini"] {
            let device = json!({
                "device_id": device, "label": device,
                "ed25519_public_b64": "e", "x25519_public_b64": "x",
            });
            let reply = relay.post(&relay.owner, "devices", &device).await;
            assert!(reply.status.is_success());
        }
        relay
    }

    /// Every attempt is encrypted again, so `sealed` differs between them.
    fn message(relay: &Fixture, id: &str, device: &str, channel: &str, sealed: &str) -> Value {
        json!({
            "protocol_version": 1, "workspace_id": relay.workspace, "channel_id": channel,
            "message_id": id, "sender_device_id": device, "key_epoch": 0,
            "nonce_b64": sealed, "ciphertext_b64": sealed, "signature_b64": sealed,
        })
    }

    async fn publish(relay: &Fixture, token: &str, message: &Value) -> Reply {
        relay.post(token, "envelopes", message).await
    }

    async fn stored(relay: &Fixture) -> Vec<Value> {
        let list = relay.get(&relay.owner, "envelopes").await.json();
        list["envelopes"].as_array().unwrap().clone()
    }

    /// The answer for an ID that is in use, which must not say anything else.
    fn assert_only_refused(reply: &Reply) {
        assert_eq!(reply.status, StatusCode::CONFLICT);
        assert_eq!(
            reply.json(),
            json!({ "error": "duplicate or invalid envelope" })
        );
    }

    #[tokio::test]
    async fn messages_cannot_fill_the_database() {
        let relay = relay().await;
        let long = "x".repeat(1_000_000);
        let send = |id: usize| {
            let mut message = message(&relay, &id.to_string(), "mac", "shared", "s");
            message["ciphertext_b64"] = long.clone().into();
            let relay = &relay;
            async move { publish(relay, &relay.owner, &message).await }
        };
        for id in 0..24 {
            assert_eq!(send(id).await.status, StatusCode::CREATED);
        }
        for measured_again in [false, true] {
            if measured_again {
                relay.db.measure_messages_again();
            }
            let refused = send(24).await;
            assert_eq!(refused.status, StatusCode::INSUFFICIENT_STORAGE);
            assert_eq!(refused.json()["code"], MESSAGES_FULL);
            // It is stored already, so its sender need not try again.
            assert_eq!(send(3).await.json()["code"], ALREADY_SENT);
        }
        // A short one still fits, and files have their own room.
        let short = message(&relay, "short", "mac", "shared", "s");
        let short = publish(&relay, &relay.owner, &short).await;
        assert_eq!(short.status, StatusCode::CREATED);
        let file = relay.upload(&relay.owner, 900).await;
        assert_eq!(file.status, StatusCode::CREATED);

        let delete = "DELETE FROM envelopes WHERE message_id = '5'";
        relay.db.execute(delete).await;
        relay.db.measure_messages_again();
        assert_eq!(send(24).await.status, StatusCode::CREATED);
    }

    #[tokio::test]
    async fn sending_again_returns_the_stored_message_and_tells_nobody_else() {
        let relay = relay().await;
        let id = Uuid::now_v7().to_string();
        let mut events = relay.hub.subscribe(&relay.workspace);
        let first = message(&relay, &id, "mac", "shared", "first");
        let first = publish(&relay, &relay.owner, &first).await;
        assert_eq!(first.status, StatusCode::CREATED);

        let mut again = message(&relay, &id, "mac", "shared", "again");
        again["key_epoch"] = 1.into();
        let again = publish(&relay, &relay.owner, &again).await;
        assert_eq!(again.status, StatusCode::CONFLICT);
        assert_eq!(again.json()["code"], ALREADY_SENT);
        assert_eq!(again.json()["envelope"], first.json());
        assert_eq!(stored(&relay).await, [first.json()]);
        assert!(matches!(events.try_recv(), Ok(RelayEvent::Envelope(_))));
        assert!(events.try_recv().is_err());
    }

    #[tokio::test]
    async fn nobody_else_learns_about_a_message_or_replaces_it() {
        let relay = relay().await;
        let id = Uuid::now_v7().to_string();
        let original = message(&relay, &id, "mac", "shared", "original");
        let original = publish(&relay, &relay.owner, &original).await.json();
        for (token, device, channel) in [
            (&relay.guest, "phone", "shared"),
            (&relay.guest, "mac", "shared"),
            (&relay.owner, "mini", "shared"),
            (&relay.owner, "phone", "shared"),
            (&relay.owner, "mac", "general"),
            (&relay.owner, "unregistered", "shared"),
        ] {
            let other = message(&relay, &id, device, channel, "other");
            assert_only_refused(&publish(&relay, token, &other).await);
        }
        let outsider = message(&relay, &id, "mac", "shared", "other");
        let outsider = publish(&relay, &relay.stranger, &outsider).await;
        assert_eq!(outsider.status, StatusCode::FORBIDDEN);
        assert_eq!(stored(&relay).await, [original]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn attempts_at_the_same_time_store_one_message() {
        let relay = relay().await;
        let id = Uuid::now_v7().to_string();
        let attempts = (0..12).map(|n| {
            let message = message(&relay, &id, "mac", "shared", &format!("attempt-{n}"));
            let relay = &relay;
            async move { publish(relay, &relay.owner, &message).await }
        });
        let replies = futures_util::future::join_all(attempts).await;
        let stored = stored(&relay).await;
        assert_eq!(stored.len(), 1);
        let (created, repeated): (Vec<_>, Vec<_>) = replies
            .iter()
            .partition(|reply| reply.status == StatusCode::CREATED);
        assert_eq!((created.len(), repeated.len()), (1, 11));
        assert_eq!(created[0].json(), stored[0]);
        for reply in repeated {
            assert_eq!(reply.json()["envelope"], stored[0]);
        }
    }

    #[tokio::test]
    async fn only_the_current_key_counts_once_it_was_replaced() {
        let relay = relay().await;
        let sealed_with = |epoch: u32| {
            let id = Uuid::now_v7().to_string();
            let mut message = message(&relay, &id, "mac", "shared", "sealed");
            message["key_epoch"] = epoch.into();
            message
        };
        let before = sealed_with(0);
        let first = publish(&relay, &relay.owner, &before).await;
        assert_eq!(first.status, StatusCode::CREATED);
        relay.db.set_key_epoch(&relay.workspace, 1).await.unwrap();

        for epoch in [0, 2] {
            let refused = publish(&relay, &relay.owner, &sealed_with(epoch)).await;
            assert_eq!(refused.status, StatusCode::PRECONDITION_FAILED);
            assert_eq!(refused.json()["code"], KEY_REPLACED);
        }
        // Whoever missed the answer to an earlier message still learns that it arrived.
        let again = publish(&relay, &relay.owner, &before).await;
        assert_eq!(again.json()["envelope"], first.json());
        let new = publish(&relay, &relay.owner, &sealed_with(1)).await;
        assert_eq!(new.status, StatusCode::CREATED);
        assert_eq!(stored(&relay).await, [first.json(), new.json()]);
    }

    #[tokio::test]
    async fn a_deleted_message_does_not_come_back() {
        let relay = relay().await;
        let id = Uuid::now_v7().to_string();
        let sent = message(&relay, &id, "mac", "shared", "first");
        publish(&relay, &relay.owner, &sent).await;
        let path = relay.url(&format!("channels/shared/messages/{id}"));
        let deleted = relay
            .send(&relay.owner, Request::delete(path), Body::empty())
            .await;
        assert_eq!(deleted.status, StatusCode::OK);

        let again = publish(&relay, &relay.owner, &sent).await;
        assert_eq!(again.status, StatusCode::GONE);
        assert_eq!(again.json()["code"], MESSAGE_DELETED);
        assert_eq!(stored(&relay).await.len(), 0);
        // Somebody who deleted an ID in one channel cannot block it in another.
        let elsewhere = message(&relay, &id, "mac", "general", "other");
        let elsewhere = publish(&relay, &relay.owner, &elsewhere).await;
        assert_eq!(elsewhere.status, StatusCode::CREATED);
    }
}
