//! Trying to send a message again, over real connections to a relay.

#![allow(clippy::unwrap_used)]

mod common;

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    body::{Body, Bytes},
    extract::Request,
    http::StatusCode,
    middleware::{from_fn, Next},
    response::{IntoResponse as _, Response},
};
use common::{is_publish, Mac};
use rdio_core::{RdioEngine, SyncError};
use rdio_crypto::{DeviceIdentity, WorkspaceRootKey};
use rdio_protocol::{DecryptedMessage, PlaintextMessagePayload};
use uuid::Uuid;

/// What happens to a message on its way to the relay or to the answer on its way back.
#[derive(Clone, Copy)]
enum Fault {
    /// The relay stores the message, but the connection breaks before its answer arrives.
    LoseAnswer,
    NeverArrives,
    ArrivesLate,
    /// Relays from before `already_sent` answer like this.
    LeaveOutCode,
}

async fn pass_on(fault: Option<Fault>, request: Request, next: Next) -> Response {
    match fault {
        None => next.run(request).await,
        Some(Fault::LoseAnswer) => {
            let status = next.run(request).await.status();
            let cut = futures_util::stream::iter([Err::<Bytes, _>(std::io::Error::other("lost"))]);
            (status, Body::from_stream(cut)).into_response()
        }
        Some(Fault::NeverArrives) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        Some(Fault::ArrivesLate) => {
            tokio::time::sleep(Duration::from_millis(500)).await;
            next.run(request).await
        }
        Some(Fault::LeaveOutCode) => {
            let status = next.run(request).await.status();
            (status, r#"{"error":"duplicate or invalid envelope"}"#).into_response()
        }
    }
}

/// A Mac that sends one message with a file. Each fault meets one attempt, in order.
struct Sender {
    mac: Mac,
    id: Uuid,
}

impl Sender {
    async fn with(faults: &[Fault]) -> Self {
        let faults = Arc::new(Mutex::new(VecDeque::from(faults.to_vec())));
        let proxy = from_fn(move |request: Request, next: Next| {
            let fault = is_publish(&request)
                .then(|| faults.lock().unwrap().pop_front())
                .flatten();
            pass_on(fault, request, next)
        });
        Self {
            mac: Mac::behind(|relay| relay.layer(proxy)).await,
            id: Uuid::now_v7(),
        }
    }

    async fn attempt(&self) -> Result<DecryptedMessage, SyncError> {
        self.attempt_with(&self.mac.engine).await
    }

    async fn attempt_with(&self, engine: &RdioEngine) -> Result<DecryptedMessage, SyncError> {
        let payload = PlaintextMessagePayload::chat("owner", "Hello");
        let file = ("a.bin".into(), "text/plain".into(), vec![7; 1_000]);
        self.mac
            .relay
            .send_encrypted_payload_as(engine, "general", self.id, payload, vec![file])
            .await
    }

    async fn fetch_new_messages(&self) {
        let engine = &self.mac.engine;
        self.mac.relay.catch_up_workspace(engine).await.unwrap();
    }

    fn on_this_mac(&self) -> Vec<DecryptedMessage> {
        let store = self.mac.engine.store();
        store.list_messages(Some("general"), 0, 10).unwrap()
    }

    /// The relay and this Mac have the message once, and its file once.
    async fn assert_sent_once(&self, sent: &DecryptedMessage) {
        assert_eq!(sent.message_id, self.id.to_string());
        assert_eq!(self.mac.stored().await, 1);
        let used = self.mac.used().await;
        assert!((1_000..2_000).contains(&used), "{used}");
        self.fetch_new_messages().await;
        let saved = self.on_this_mac();
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].seq_id, sent.seq_id);
        let file = self.mac.relay.download_and_decrypt_attachment(
            self.mac.engine.workspace_id(),
            &saved[0].payload.attachments[0],
        );
        assert_eq!(file.await.unwrap(), [7; 1_000]);
    }
}

#[tokio::test]
async fn a_lost_answer_does_not_lead_to_a_second_message() {
    let sender = Sender::with(&[Fault::LoseAnswer]).await;
    sender.attempt().await.unwrap_err();
    let sent = sender.attempt().await.unwrap();
    sender.assert_sent_once(&sent).await;
}

#[tokio::test]
async fn a_message_that_came_back_meanwhile_is_not_sent_again() {
    let sender = Sender::with(&[Fault::LoseAnswer, Fault::NeverArrives]).await;
    sender.attempt().await.unwrap_err();
    sender.fetch_new_messages().await;
    // Would fail if it asked the relay.
    let sent = sender.attempt().await.unwrap();
    sender.assert_sent_once(&sent).await;
}

#[tokio::test]
async fn a_message_that_never_arrived_is_sent() {
    let sender = Sender::with(&[Fault::NeverArrives]).await;
    sender.attempt().await.unwrap_err();
    assert_eq!(sender.mac.stored().await, 0);
    let sent = sender.attempt().await.unwrap();
    assert_eq!(sent.message_id, sender.id.to_string());
    assert_eq!(sender.mac.stored().await, 1);
    assert_eq!(sender.on_this_mac().len(), 1);
}

#[tokio::test]
async fn an_attempt_that_arrives_after_the_next_one_changes_nothing() {
    let sender = Sender::with(&[Fault::ArrivesLate]).await;
    let (first, second) = tokio::join!(sender.attempt(), sender.attempt());
    let sent = first.unwrap();
    assert_eq!(second.unwrap().seq_id, sent.seq_id);
    sender.assert_sent_once(&sent).await;
}

#[tokio::test]
async fn the_key_may_change_between_attempts() {
    for (fault, epoch) in [(Fault::LoseAnswer, 0), (Fault::NeverArrives, 1)] {
        let sender = Sender::with(&[fault]).await;
        sender.attempt().await.unwrap_err();
        let old = &sender.mac.engine;
        let (signing, agreement) = old.identity().export_secret_bytes();
        let changed = RdioEngine::new(
            old.workspace_id(),
            0,
            DeviceIdentity::from_raw_bytes(signing, agreement),
            old.workspace_key(),
            old.store().clone(),
            "Mac",
        )
        .unwrap();
        changed
            .replace_workspace_key(1, WorkspaceRootKey::generate(), 200)
            .unwrap();
        sender.mac.set_relay_epoch(1);
        if epoch == 1 {
            let error = sender.attempt().await.unwrap_err();
            assert!(matches!(error, SyncError::KeyReplaced), "{error}");
        }
        let sent = sender.attempt_with(&changed).await.unwrap();
        assert_eq!(sent.key_epoch, epoch);
        assert_eq!(sent.payload.body, "Hello");
        assert_eq!(sender.mac.stored().await, 1);
    }
}

#[tokio::test]
async fn a_message_deleted_meanwhile_does_not_come_back() {
    let sender = Sender::with(&[Fault::LoseAnswer]).await;
    sender.attempt().await.unwrap_err();
    let used = sender.mac.used().await;
    let workspace = sender.mac.engine.workspace_id();
    let id = sender.id.to_string();
    let deletion = sender.mac.relay.delete_message(workspace, "general", &id);
    assert!(deletion.await.unwrap());

    let error = sender.attempt().await.unwrap_err();
    assert!(matches!(error, SyncError::MessageDeleted), "{error}");
    assert_eq!(sender.mac.stored().await, 0);
    // The second attempt leaves no file behind.
    assert_eq!(sender.mac.used().await, used);
}

#[tokio::test]
async fn an_older_relay_neither_loses_the_message_nor_confirms_it_wrongly() {
    let sender = Sender::with(&[Fault::LoseAnswer, Fault::LeaveOutCode]).await;
    sender.attempt().await.unwrap_err();
    let error = sender.attempt().await.unwrap_err();
    assert!(matches!(error, SyncError::MessageIdTaken), "{error}");
    assert_eq!(sender.on_this_mac().len(), 0);

    sender.fetch_new_messages().await;
    let sent = sender.attempt().await.unwrap();
    assert_eq!(sent.message_id, sender.id.to_string());
    assert_eq!(sender.mac.stored().await, 1);
    assert_eq!(sender.on_this_mac().len(), 1);
}
