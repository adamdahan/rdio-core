//! Uses the Postgres server in `RDIO_TEST_POSTGRES_URL` if set, and SQLite otherwise.

#![allow(clippy::unwrap_used)]

use std::time::Duration;

use axum::body::to_bytes;
use rdio_protocol::Timestamp;
use rdio_protocol::{
    AcceptChannelInviteRequest, CreateChannelInviteRequest, RelayChannelKeyGrant, RetentionPolicy,
};
use tower::ServiceExt as _;
use uuid::Uuid;

use super::*;
use crate::{
    build_router,
    storage::{
        CreateWorkspaceError, DEFAULT_LIMIT_BYTES, MAX_OWNED_WORKSPACES, NEW_WORKSPACE_LIMIT_BYTES,
    },
    SocialSignIn, WorkspaceHub,
};

const LIMIT: i64 = 1_000;

/// A workspace with room for [`LIMIT`] bytes. Its owner, a guest of one channel, and a stranger are
/// signed in.
pub(crate) struct Fixture {
    app: Router,
    pub(crate) db: RelayDb,
    pub(crate) hub: WorkspaceHub,
    pub(crate) workspace: String,
    pub(crate) owner: String,
    pub(crate) guest: String,
    pub(crate) stranger: String,
}

async fn sign_up(db: &RelayDb, name: &str) -> (String, String) {
    let token = format!("{name}-{}", Uuid::now_v7());
    let account = db
        .create_account(
            &format!("{token}@example.com"),
            "hash",
            &crate::auth::hash_token(&token),
        )
        .await
        .unwrap();
    (account, token)
}

async fn invite_guest(db: &RelayDb, workspace: &str, guest: &str) {
    let invite = CreateChannelInviteRequest {
        inviter_device_id: "mac".into(),
        inviter_label: "mac".into(),
        inviter_ed25519_public_b64: "e".into(),
        inviter_x25519_public_b64: "x".into(),
        wakeup_policy: "approve_first".into(),
        max_turns: 10,
    };
    let invite = db.create_channel_invite(workspace, "shared", &invite).await;
    let code = invite.unwrap().invite_code;
    let acceptance = AcceptChannelInviteRequest {
        device_id: "phone".into(),
        label: "phone".into(),
        ed25519_public_b64: "e".into(),
        x25519_public_b64: "x".into(),
        enrollment_nonce: "nonce".into(),
        enrollment_expires_at: (Timestamp::now() + time::Duration::hours(1)).to_rfc3339(),
        enrollment_signature_b64: "s".into(),
    };
    db.accept_channel_invite(&code, guest, &acceptance)
        .await
        .unwrap();
    let grant = RelayChannelKeyGrant {
        workspace_id: workspace.into(),
        channel_id: "shared".into(),
        key_epoch: 0,
        grantor_device_id: "mac".into(),
        recipient_device_id: "phone".into(),
        ephemeral_x25519_public_b64: "e".into(),
        nonce_b64: "n".into(),
        ciphertext_b64: "c".into(),
        signature_b64: "s".into(),
    };
    db.grant_channel_invite(&code, &grant).await.unwrap();
}

impl Fixture {
    pub(crate) async fn new() -> Self {
        let db = if let Ok(url) = std::env::var("RDIO_TEST_POSTGRES_URL") {
            RelayDb::connect_postgres(&url).await.unwrap()
        } else {
            let file = format!("rdio-storage-{}.db", Uuid::now_v7());
            RelayDb::open(&std::env::temp_dir().join(file)).unwrap()
        };
        Self::on(db).await
    }

    pub(crate) async fn on(db: RelayDb) -> Self {
        let (owner_account, owner) = sign_up(&db, "owner").await;
        let (guest_account, guest) = sign_up(&db, "guest").await;
        let (_, stranger) = sign_up(&db, "stranger").await;
        let workspace = db.create_workspace(&owner_account, "Home").await.unwrap();
        let workspace = workspace.workspace_id;
        invite_guest(&db, &workspace, &guest_account).await;
        db.set_storage_limit(&workspace, LIMIT).await.unwrap();
        let hub = WorkspaceHub::default();
        let app = build_router(AppState {
            db: db.clone(),
            hub: hub.clone(),
            social: SocialSignIn::default(),
        });
        Self {
            app,
            db,
            hub,
            workspace,
            owner,
            guest,
            stranger,
        }
    }

    pub(crate) async fn send(
        &self,
        token: &str,
        request: axum::http::request::Builder,
        body: Body,
    ) -> Reply {
        let request = request
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(body)
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        Reply { status, bytes }
    }

    pub(crate) fn url(&self, path: &str) -> String {
        format!("/v1/workspaces/{}/{path}", self.workspace)
    }

    pub(crate) async fn get(&self, token: &str, path: &str) -> Reply {
        self.send(token, Request::get(self.url(path)), Body::empty())
            .await
    }

    pub(crate) async fn post(&self, token: &str, path: &str, body: &Value) -> Reply {
        let request =
            Request::post(self.url(path)).header(header::CONTENT_TYPE, "application/json");
        self.send(token, request, Body::from(body.to_string()))
            .await
    }

    pub(crate) async fn upload(&self, token: &str, size: usize) -> Reply {
        let request = Request::post(self.url("blobs")).header(header::CONTENT_LENGTH, size);
        self.send(token, request, Body::from(vec![7; size])).await
    }

    /// Does not say how large the file is, as with chunked uploads.
    async fn upload_undeclared(&self, token: &str, size: usize) -> Reply {
        let request = Request::post(self.url("blobs"));
        self.send(token, request, Body::from(vec![7; size])).await
    }

    async fn delete(&self, token: &str, blob_ids: &[&str]) -> Reply {
        self.post(token, "blobs/delete", &json!({ "blob_ids": blob_ids }))
            .await
    }

    async fn publish(&self, token: &str) -> StatusCode {
        let message = json!({
            "protocol_version": 1, "workspace_id": self.workspace, "channel_id": "shared",
            "message_id": Uuid::now_v7(), "sender_device_id": "mac", "key_epoch": 0,
            "nonce_b64": "n", "ciphertext_b64": "c", "signature_b64": "s",
        });
        self.post(token, "envelopes", &message).await.status
    }

    async fn usage(&self) -> StorageUsage {
        let reply = self.get(&self.owner, "storage").await;
        assert_eq!(reply.status, StatusCode::OK);
        serde_json::from_slice(&reply.bytes).unwrap()
    }

    async fn used(&self) -> i64 {
        self.usage().await.used_bytes
    }
}

pub(crate) struct Reply {
    pub(crate) status: StatusCode,
    pub(crate) bytes: Bytes,
}

impl Reply {
    pub(crate) fn json(&self) -> Value {
        serde_json::from_slice(&self.bytes).unwrap()
    }

    pub(crate) fn blob_id(&self) -> String {
        assert_eq!(self.status, StatusCode::CREATED);
        self.json()["blob_id"].as_str().unwrap().to_owned()
    }
}

#[tokio::test]
async fn files_may_fill_the_workspace_exactly_and_no_further() {
    let relay = Fixture::new().await;
    let over = relay.upload(&relay.owner, 1_001).await;
    assert_eq!(over.status, StatusCode::INSUFFICIENT_STORAGE);
    relay.upload(&relay.owner, 400).await.blob_id();
    relay.upload(&relay.owner, 600).await.blob_id();

    let refused = relay.upload(&relay.owner, 1).await;
    assert_eq!(refused.status, StatusCode::INSUFFICIENT_STORAGE);
    assert_eq!(
        refused.json(),
        json!({
            "error": "this workspace has no room for this file",
            "code": "storage_full",
            "used_bytes": 1_000,
            "limit_bytes": 1_000,
        })
    );
    assert_eq!(relay.used().await, 1_000);
}

#[tokio::test]
async fn an_upload_that_hides_its_size_is_still_refused() {
    let relay = Fixture::new().await;
    relay.upload_undeclared(&relay.owner, 900).await.blob_id();
    let refused = relay.upload_undeclared(&relay.owner, 101).await;
    assert_eq!(refused.status, StatusCode::INSUFFICIENT_STORAGE);
    // The refused file itself is not reported as used space.
    assert_eq!(refused.json()["used_bytes"], 900);
    assert_eq!(relay.used().await, 900);
    relay.upload_undeclared(&relay.owner, 100).await.blob_id();
}

#[tokio::test(flavor = "multi_thread")]
async fn uploads_at_the_same_time_cannot_exceed_the_limit_together() {
    let relay = Fixture::new().await;
    let account = relay
        .db
        .authenticate_token(&crate::auth::hash_token(&relay.owner))
        .await
        .unwrap()
        .unwrap();
    let full = Err(SaveBlobError::Full(Storage {
        used_bytes: 600,
        limit_bytes: LIMIT,
    }));
    for _ in 0..25 {
        // Straight to the database, past the early check that would hide a race there.
        let uploads = (0..8).map(|_| {
            let (db, workspace, account) =
                (relay.db.clone(), relay.workspace.clone(), account.clone());
            tokio::spawn(async move { db.save_blob(&workspace, &account, &[7; 600]).await })
        });
        let results = futures_util::future::join_all(uploads.collect::<Vec<_>>()).await;
        let (stored, refused): (Vec<_>, Vec<_>) = results
            .into_iter()
            .map(Result::unwrap)
            .partition(Result::is_ok);
        assert_eq!(stored.len(), 1);
        assert!(refused.iter().all(|r| *r == full), "{refused:?}");
        assert_eq!(relay.used().await, 600);
        let stored = stored[0].as_ref().unwrap();
        relay.delete(&relay.owner, &[stored]).await;
    }
}

#[tokio::test]
async fn a_full_workspace_only_refuses_new_files() {
    let relay = Fixture::new().await;
    let blob = relay.upload(&relay.owner, 1_000).await.blob_id();
    let refused = relay.upload(&relay.owner, 1).await;
    assert_eq!(refused.status, StatusCode::INSUFFICIENT_STORAGE);

    assert_eq!(relay.publish(&relay.owner).await, StatusCode::CREATED);
    let messages = relay.get(&relay.owner, "envelopes").await.json();
    assert_eq!(messages["envelopes"].as_array().unwrap().len(), 1);
    let file = relay.get(&relay.owner, &format!("blobs/{blob}")).await;
    assert_eq!((file.status, file.bytes.len()), (StatusCode::OK, 1_000));
}

#[tokio::test]
async fn expired_files_free_their_space() {
    let relay = Fixture::new().await;
    relay.upload(&relay.owner, 1_000).await.blob_id();
    let days_ago = |days| Timestamp::now() - time::Duration::days(days);
    let age = |at: Timestamp| relay.db.set_blobs_created_at(&relay.workspace, at);

    age(days_ago(6)).await.unwrap();
    relay.db.purge_expired().await.unwrap();
    assert_eq!(relay.used().await, 1_000);

    age(days_ago(8)).await.unwrap();
    relay.db.purge_expired().await.unwrap();
    assert_eq!(relay.used().await, 0);
    relay.upload(&relay.owner, 1_000).await.blob_id();
}

#[tokio::test]
async fn kept_files_use_space_until_they_are_deleted() {
    let relay = Fixture::new().await;
    let keep = RetentionPolicy::RetainUntilCleared;
    let policy = relay.db.set_retention_policy(&relay.workspace, keep).await;
    policy.unwrap();
    let blob = relay.upload(&relay.owner, 1_000).await.blob_id();
    let year_ago = Timestamp::now() - time::Duration::days(365);
    let aged = relay.db.set_blobs_created_at(&relay.workspace, year_ago);
    aged.await.unwrap();
    relay.db.purge_expired().await.unwrap();
    assert_eq!(relay.used().await, 1_000);

    let deleted = relay.delete(&relay.owner, &[&blob, "unknown"]).await;
    assert_eq!(deleted.json(), json!({ "deleted_blobs": 1 }));
    assert_eq!(relay.used().await, 0);
    let gone = relay.get(&relay.owner, &format!("blobs/{blob}")).await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
    relay.upload(&relay.owner, 1_000).await.blob_id();
}

#[tokio::test]
async fn guests_share_the_storage_but_only_control_their_own_files() {
    let relay = Fixture::new().await;
    let owners = relay.upload(&relay.owner, 500).await.blob_id();
    let guests = relay.upload(&relay.guest, 300).await.blob_id();
    assert_eq!(relay.used().await, 800);

    let usage = relay.get(&relay.guest, "storage").await;
    assert_eq!(usage.status, StatusCode::FORBIDDEN);
    for refused in [
        relay.upload(&relay.guest, 201).await,
        relay.upload_undeclared(&relay.guest, 201).await,
    ] {
        assert_eq!(refused.status, StatusCode::INSUFFICIENT_STORAGE);
        let body = refused.json();
        assert_eq!(body["code"], "storage_full");
        assert_eq!(body.get("used_bytes"), None);
        assert_eq!(body.get("limit_bytes"), None);
    }

    let deleted = relay.delete(&relay.guest, &[&owners, &guests]).await;
    assert_eq!(deleted.json(), json!({ "deleted_blobs": 1 }));
    assert_eq!(relay.used().await, 500);

    let guests = relay.upload(&relay.guest, 300).await.blob_id();
    let deleted = relay.delete(&relay.owner, &[&guests]).await;
    assert_eq!(deleted.json(), json!({ "deleted_blobs": 1 }));
}

#[tokio::test]
async fn strangers_are_refused_and_other_workspaces_are_separate() {
    let relay = Fixture::new().await;
    let other = Fixture::new().await;
    let blob = relay.upload(&relay.owner, 1_000).await.blob_id();
    for (token, status) in [
        (relay.stranger.as_str(), StatusCode::FORBIDDEN),
        ("unknown", StatusCode::UNAUTHORIZED),
    ] {
        assert_eq!(relay.get(token, "storage").await.status, status);
        assert_eq!(relay.upload(token, 10).await.status, status);
        assert_eq!(relay.delete(token, &[&blob]).await.status, status);
    }

    other.upload(&other.owner, 1_000).await.blob_id();
    let deleted = other.delete(&other.owner, &[&blob]).await;
    assert_eq!(deleted.json(), json!({ "deleted_blobs": 0 }));
    assert_eq!(relay.used().await, 1_000);
}

/// Only members may make the relay read a file that it will not keep.
#[tokio::test]
async fn strangers_are_refused_before_their_file_is_read() {
    let relay = Fixture::new().await;
    for (token, status) in [
        (relay.stranger.as_str(), StatusCode::FORBIDDEN),
        ("unknown", StatusCode::UNAUTHORIZED),
    ] {
        for size in [10, 2_000] {
            let request = Request::post(relay.url("blobs")).header(header::CONTENT_LENGTH, size);
            let never_arrives = futures_util::stream::pending::<Result<Bytes, std::io::Error>>();
            let reply = relay.send(token, request, Body::from_stream(never_arrives));
            let reply = tokio::time::timeout(Duration::from_secs(10), reply).await;
            assert_eq!(reply.unwrap().status, status);
        }
    }
}

#[tokio::test]
async fn one_request_deletes_a_limited_number_of_files() {
    let relay = Fixture::new().await;
    let blob = relay.upload(&relay.owner, 10).await.blob_id();
    let mut ids = vec!["unknown"; MAX_BLOBS_PER_DELETION];
    ids.push(&blob);
    let refused = relay.delete(&relay.owner, &ids).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert_eq!(relay.used().await, 10);
    let deleted = relay.delete(&relay.owner, &ids[1..]).await;
    assert_eq!(deleted.json(), json!({ "deleted_blobs": 1 }));
}

#[tokio::test]
async fn usage_warns_from_80_percent() {
    let relay = Fixture::new().await;
    relay.upload(&relay.owner, 799).await.blob_id();
    let usage = relay.usage().await;
    assert_eq!((usage.used_bytes, usage.limit_bytes), (799, LIMIT));
    assert!(!usage.near_limit);
    relay.upload(&relay.owner, 1).await.blob_id();
    assert!(relay.usage().await.near_limit);
}

#[tokio::test]
async fn transferred_bytes_are_counted_for_this_month() {
    let relay = Fixture::new().await;
    let last_month = relay
        .db
        .add_transfer(&relay.workspace, "2020-01", Transfer::upload(5));
    last_month.await.unwrap();
    let blob = relay.upload(&relay.owner, 300).await.blob_id();
    for _ in 0..2 {
        relay.get(&relay.owner, &format!("blobs/{blob}")).await;
    }
    relay.upload(&relay.owner, 1_001).await;
    relay.delete(&relay.owner, &[&blob]).await;

    // Counted in the background.
    let counted = async {
        loop {
            let usage = relay.usage().await;
            let transfer = (
                usage.uploaded_this_month_bytes,
                usage.downloaded_this_month_bytes,
            );
            if transfer == (300, 600) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let counted = tokio::time::timeout(Duration::from_secs(10), counted).await;
    counted.unwrap();
    assert_eq!(relay.used().await, 0);
}

/// The columns, the index and the table are taken away again, as in a database from before.
#[tokio::test]
async fn an_existing_database_gets_the_default_limit_and_keeps_its_files() {
    const DOWNGRADE: &str = "
        DROP TABLE workspace_transfer;
        DROP INDEX idx_blobs_ws;
        ALTER TABLE workspaces DROP COLUMN storage_limit_bytes;
        ALTER TABLE blobs DROP COLUMN account_id;";
    let id = Uuid::now_v7();
    let path = std::env::temp_dir().join(format!("rdio-storage-upgrade-{id}.db"));
    let postgres = std::env::var("RDIO_TEST_POSTGRES_URL").ok();
    let open = || async {
        match &postgres {
            Some(url) => RelayDb::connect_postgres(url).await.unwrap(),
            None => RelayDb::open(&path).unwrap(),
        }
    };

    let db = open().await;
    let (owner, _) = sign_up(&db, "owner").await;
    let workspace = db.create_workspace(&owner, "Home").await.unwrap();
    let workspace = workspace.workspace_id;
    let blob = db.save_blob(&workspace, &owner, &[7; 300]).await.unwrap();
    drop(db);
    if let Some(url) = &postgres {
        let pool = sqlx::PgPool::connect(url).await.unwrap();
        sqlx::raw_sql(DOWNGRADE).execute(&pool).await.unwrap();
    } else {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(DOWNGRADE).unwrap();
    }

    // Opening twice shows that the migration can run again.
    open().await;
    let db = open().await;
    let storage = Storage {
        used_bytes: 300,
        limit_bytes: DEFAULT_LIMIT_BYTES,
    };
    assert_eq!(db.storage(&workspace).await, Ok(storage));
    let kept = db.get_blob(&workspace, &blob).await.unwrap();
    assert_eq!(kept, Some(vec![7; 300]));
    // Nobody knows who uploaded it, so guests cannot delete it, but members can.
    let ids = [blob];
    let by_guest = db.delete_blobs(&workspace, &ids, Some("guest")).await;
    assert_eq!(by_guest, Ok(0));
    assert_eq!(db.delete_blobs(&workspace, &ids, None).await, Ok(1));
}

#[tokio::test]
async fn a_new_workspace_gets_the_small_limit() {
    let relay = Fixture::new().await;
    let (account, _) = sign_up(&relay.db, "newcomer").await;
    let workspace = relay.db.create_workspace(&account, "New").await.unwrap();
    let storage = relay.db.storage(&workspace.workspace_id).await.unwrap();
    assert_eq!(storage.limit_bytes, NEW_WORKSPACE_LIMIT_BYTES);
}

#[tokio::test(flavor = "multi_thread")]
async fn more_workspaces_are_no_way_to_more_room() {
    let relay = Fixture::new().await;
    let (account, token) = sign_up(&relay.db, "collector").await;
    let attempts = (0..10).map(|_| {
        let (db, account) = (relay.db.clone(), account.clone());
        tokio::spawn(async move { db.create_workspace(&account, "More").await })
    });
    let mut created = 0;
    for attempt in attempts.collect::<Vec<_>>() {
        match attempt.await.unwrap() {
            Ok(_) => created += 1,
            Err(error) => assert_eq!(error, CreateWorkspaceError::TooMany),
        }
    }
    assert_eq!(created, MAX_OWNED_WORKSPACES);
    let request = Request::post("/v1/workspaces").header(header::CONTENT_TYPE, "application/json");
    let body = Body::from(json!({ "name": "One more" }).to_string());
    let refused = relay.send(&token, request, body).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
}
