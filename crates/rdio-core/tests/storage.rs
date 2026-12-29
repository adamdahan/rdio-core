//! File storage limits, as the apps meet them: over real connections to a relay.

#![allow(clippy::unwrap_used)]

mod common;

use std::sync::{Arc, Mutex};

use axum::{
    body::{Body, Bytes},
    extract::Request,
    http::StatusCode,
    middleware::{from_fn, Next},
    response::{IntoResponse as _, Response},
    routing::{get, post},
    Json, Router,
};
use common::{is_publish, serve, Mac};
use rdio_core::{RelayClient, SyncError};
use rdio_protocol::{DeleteBlobsRequest, PlaintextAttachmentRef, PlaintextMessagePayload};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpStream,
};

#[tokio::test]
async fn a_large_file_that_does_not_fit_is_explained_and_messages_still_work() {
    let mac = Mac::new().await;
    mac.set_limit(20_000_000);
    let error = mac.share("general", &[30_000_000]).await.unwrap_err();
    assert_eq!(
        error.to_string(),
        "This workspace is full: 0 B of 20 MB used. \
         Delete some files or wait for older ones to expire."
    );
    mac.share("general", &[]).await.unwrap();
}

/// Some senders only look for an answer once they have sent everything.
#[tokio::test]
async fn a_refusal_reaches_senders_that_finish_sending_first() {
    let mac = Mac::new().await;
    mac.set_limit(1);
    let size = 30_000_000;
    let head = format!(
        "POST /v1/workspaces/{}/blobs HTTP/1.1\r\nHost: relay\r\nConnection: close\r\n\
         Authorization: Bearer {}\r\nContent-Length: {size}\r\n\r\n",
        mac.engine.workspace_id(),
        mac.relay.access_token().unwrap()
    );
    let address = mac.relay.base_url().trim_start_matches("http://");
    let mut connection = TcpStream::connect(address).await.unwrap();
    connection.write_all(head.as_bytes()).await.unwrap();
    connection.write_all(&vec![7; size]).await.unwrap();
    let mut answer = String::new();
    connection.read_to_string(&mut answer).await.unwrap();
    assert!(answer.starts_with("HTTP/1.1 507"), "{answer}");
}

#[tokio::test]
async fn files_of_a_message_that_was_not_sent_do_not_use_space() {
    let mac = Mac::new().await;
    mac.set_limit(10_000);
    let error = mac.share("general", &[6_000, 6_000]).await.unwrap_err();
    assert!(matches!(error, SyncError::StorageFull { .. }), "{error}");
    assert_eq!(mac.used().await, 0);
}

#[tokio::test]
async fn a_refused_message_leaves_no_files_behind() {
    let mac = Mac::new().await;
    let files = vec![("a.bin".into(), "text/plain".into(), vec![7; 1_000])];
    let too_long = "x".repeat(1_000_000);
    let error = mac
        .relay
        .send_encrypted_message(&mac.engine, "general", "owner", &too_long, vec![], files)
        .await
        .unwrap_err();
    assert!(
        matches!(error, SyncError::RelayStatus { status: 400, .. }),
        "{error}"
    );
    assert_eq!((mac.stored().await, mac.used().await), (0, 0));
}

/// The relay stores the message, but its answer does not arrive or does not say so.
#[tokio::test]
async fn files_stay_when_the_message_may_have_been_stored() {
    async fn lost(request: Request, next: Next) -> Response {
        let publishes = is_publish(&request);
        let response = next.run(request).await;
        if !publishes {
            return response;
        }
        let cut_off = futures_util::stream::iter([Err::<Bytes, _>(std::io::Error::other("lost"))]);
        (response.status(), Body::from_stream(cut_off)).into_response()
    }
    async fn unreadable(request: Request, next: Next) -> Response {
        answer_instead(request, next, StatusCode::CREATED).await
    }
    async fn conflict(request: Request, next: Next) -> Response {
        answer_instead(request, next, StatusCode::CONFLICT).await
    }
    async fn bad_gateway(request: Request, next: Next) -> Response {
        answer_instead(request, next, StatusCode::BAD_GATEWAY).await
    }

    for mac in [
        Mac::behind(|relay| relay.layer(from_fn(lost))).await,
        Mac::behind(|relay| relay.layer(from_fn(unreadable))).await,
        Mac::behind(|relay| relay.layer(from_fn(conflict))).await,
        Mac::behind(|relay| relay.layer(from_fn(bad_gateway))).await,
    ] {
        mac.share("general", &[1_000]).await.unwrap_err();
        assert_eq!(mac.stored().await, 1);
        assert!(mac.used().await > 1_000);
    }
}

async fn answer_instead(request: Request, next: Next, status: StatusCode) -> Response {
    let publishes = is_publish(&request);
    let response = next.run(request).await;
    if publishes {
        (status, "not the relay").into_response()
    } else {
        response
    }
}

#[tokio::test]
async fn many_files_are_deleted_in_batches_even_if_one_batch_fails() {
    let batches = Arc::new(Mutex::new(Vec::new()));
    let seen = batches.clone();
    let fail_first = move |Json(request): Json<DeleteBlobsRequest>| {
        let mut batches = seen.lock().unwrap();
        batches.push(request.blob_ids.len());
        let first = batches.len() == 1;
        async move {
            if first {
                StatusCode::BAD_GATEWAY.into_response()
            } else {
                Json(serde_json::json!({ "deleted_blobs": 0 })).into_response()
            }
        }
    };
    let path = "/v1/workspaces/{workspace}/blobs/delete";
    let url = serve(Router::new().route(path, post(fail_first))).await;

    let mac = Mac::new().await;
    let mut shared = mac.share("general", &[1]).await.unwrap();
    let file = shared.payload.attachments[0].clone();
    shared.payload.attachments = (0..1_001)
        .map(|n| PlaintextAttachmentRef {
            blob_id: format!("file-{n}:aad"),
            ..file.clone()
        })
        .collect();
    shared.channel_id = "many".into();
    shared.message_id = "many".into();
    shared.seq_id += 1;
    mac.engine.store().save_message(&shared).unwrap();
    RelayClient::new(url, None)
        .delete_with_files(&mac.engine, "many", None, async { Ok(()) })
        .await
        .unwrap();
    assert_eq!(*batches.lock().unwrap(), [500, 500, 1]);
}

#[tokio::test]
async fn deleting_messages_and_channels_frees_the_space_of_their_files() {
    let mac = Mac::new().await;
    let workspace = mac.engine.workspace_id();
    let first = mac.share("general", &[1_000, 2_000]).await.unwrap();
    let after_first = mac.used().await;
    mac.share("general", &[4_000]).await.unwrap();
    let general = mac.used().await;
    mac.share("other", &[8_000]).await.unwrap();
    let other = mac.used().await - general;

    let id = first.message_id.as_str();
    let deletion = mac.relay.delete_message(workspace, "general", id);
    mac.relay
        .delete_with_files(&mac.engine, "general", Some(id), deletion)
        .await
        .unwrap();
    assert_eq!(mac.used().await, general - after_first + other);

    let deletion = mac.relay.clear_channel(workspace, "general");
    mac.relay
        .delete_with_files(&mac.engine, "general", None, deletion)
        .await
        .unwrap();
    assert_eq!(mac.used().await, other);
}

#[tokio::test]
async fn files_stay_if_the_deletion_fails_or_another_message_names_them() {
    let mac = Mac::new().await;
    let workspace = mac.engine.workspace_id();
    let original = mac.share("general", &[1_000]).await.unwrap();
    let used = mac.used().await;

    let signed_out = RelayClient::new(mac.relay.base_url(), None);
    let deletion = signed_out.clear_channel(workspace, "general");
    let failed = mac
        .relay
        .delete_with_files(&mac.engine, "general", None, deletion)
        .await;
    assert!(failed.is_err());
    assert_eq!(mac.used().await, used);

    let mut forged = PlaintextMessagePayload::chat("guest", "look");
    forged.attachments = original.payload.attachments;
    mac.relay
        .send_encrypted_payload(&mac.engine, "other", forged, vec![])
        .await
        .unwrap();
    let deletion = mac.relay.delete_channel(workspace, "other");
    mac.relay
        .delete_with_files(&mac.engine, "other", None, deletion)
        .await
        .unwrap();
    assert_eq!(mac.used().await, used);
}

#[tokio::test]
async fn an_older_relay_does_not_say_how_much_is_used() {
    let url = serve(Router::new().route("/health", get(|| async { "ok" }))).await;
    let relay = RelayClient::new(url, None);
    assert_eq!(relay.storage_usage("workspace").await.unwrap(), None);
}
