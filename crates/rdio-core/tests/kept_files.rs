//! Keeping copies of shared files, against a live relay.

#![allow(clippy::unwrap_used)]

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use axum::{http::StatusCode, routing::get, Router};
use rdio_core::{
    build_live_mcp_router, open_file, sign_in::sign_up, FileKeyVault, KeptFiles, KeptFilesLimits,
    KeyVault, LocalMcpState, LocalStore, OpenFileError, OpenWorkspace, RdioEngine, RelayClient,
};
use rdio_crypto::{DeviceIdentity, DevicePublicIdentity, WorkspaceRootKey};
use rdio_protocol::Timestamp;
use rdio_protocol::{
    DecryptedMessage, DeletionRecord, PlaintextAttachmentRef, PlaintextMessagePayload,
};
use rdio_relay::{build_router, AppState, RelayDb, SocialSignIn, WorkspaceHub};
use rusqlite::Connection;
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpListener,
    sync::Notify,
    task::JoinHandle,
};
use uuid::Uuid;

const TEXT: &[u8] = b"quarterly numbers";
/// Encryption adds 16 bytes.
const TEXT_COPY_BYTES: u64 = TEXT.len() as u64 + 16;

/// Long enough for the keeper to have done something that it should not do.
const A_MOMENT: Duration = Duration::from_millis(300);

/// One device sends files, and another one keeps them.
struct Fixture {
    dir: PathBuf,
    address: SocketAddr,
    server: JoinHandle<()>,
    relay: RelayClient,
    sender: RdioEngine,
    reader: RdioEngine,
    files: KeptFiles,
}

impl Fixture {
    async fn start() -> Self {
        Self::with_limits(KeptFilesLimits {
            min_free_bytes: 0,
            ..KeptFilesLimits::default()
        })
        .await
    }

    async fn with_limits(limits: KeptFilesLimits) -> Self {
        let dir = std::env::temp_dir().join(format!("rdio-kept-files-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = serve(&dir, listener);
        let vault = FileKeyVault::new(dir.join("vault.json"));
        let url = format!("http://{address}");
        let account = sign_up(
            &vault,
            &url,
            "owner@example.com",
            "correct-horse-battery-staple",
            "Test",
            "sender",
        )
        .await
        .unwrap();
        let workspace_id = &account.session.workspace_id;
        let identity = vault.load_or_create_identity().unwrap();
        let sender_public = identity.public_identity();
        let sender = engine(&dir, "sender", workspace_id, identity, &account.key);
        let reader = engine(
            &dir,
            "reader",
            workspace_id,
            DeviceIdentity::generate(),
            &account.key,
        );
        trust(&reader, &sender_public);
        Self {
            files: KeptFiles::with_limits(dir.join("files"), limits),
            dir,
            address,
            server,
            relay: account.relay,
            sender,
            reader,
        }
    }

    /// Sends a file and lets the reader receive the message.
    async fn share(&self, bytes: &[u8]) -> DecryptedMessage {
        let attachment = ("notes.txt".into(), "text/plain".into(), bytes.to_vec());
        self.send(Vec::new(), vec![attachment]).await
    }

    /// Sends a message that refers to files without uploading them.
    async fn refer_to(&self, attachments: Vec<PlaintextAttachmentRef>) -> DecryptedMessage {
        self.send(attachments, Vec::new()).await
    }

    async fn send(
        &self,
        refer_to: Vec<PlaintextAttachmentRef>,
        upload: Vec<(String, String, Vec<u8>)>,
    ) -> DecryptedMessage {
        let mut payload = PlaintextMessagePayload::chat("adam", "see attached");
        payload.attachments = refer_to;
        let sent = self
            .relay
            .send_encrypted_payload(&self.sender, "general", payload, upload)
            .await
            .unwrap();
        self.relay.catch_up_workspace(&self.reader).await.unwrap();
        sent
    }

    fn keep(&self) -> Keeper {
        self.keep_from(Some(self.relay.clone()))
    }

    fn keep_from(&self, relay: Option<RelayClient>) -> Keeper {
        let relay = Arc::new(Mutex::new(relay));
        let (engine, current) = (self.reader.clone(), relay.clone());
        let task = tokio::spawn(
            self.files
                .clone()
                .run(move || Some((engine.clone(), current.lock().unwrap().clone()))),
        );
        Keeper { relay, task }
    }

    async fn open(&self, file: &PlaintextAttachmentRef) -> Result<Vec<u8>, OpenFileError> {
        open_file(Some(&self.files), &self.reader, Some(&self.relay), file).await
    }

    /// Complete copies only.
    fn copies(&self) -> Vec<PathBuf> {
        let mut found = Vec::new();
        find_files(&self.dir.join("files"), &mut found);
        found.retain(|path| path.extension().is_some());
        found
    }

    async fn wait_for_copies(&self, count: usize) {
        eventually(|| self.copies().len() == count).await;
    }

    fn relay_db(&self) -> Connection {
        Connection::open(self.dir.join("relay.db")).unwrap()
    }

    /// What the relay does with old files.
    fn expire_files(&self) {
        self.relay_db().execute("DELETE FROM blobs", []).unwrap();
    }

    async fn stop_relay(&mut self) {
        self.server.abort();
        let _ = (&mut self.server).await;
    }

    async fn restart_relay(&mut self) {
        let listener = TcpListener::bind(self.address).await.unwrap();
        self.server = serve(&self.dir, listener);
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Stops when dropped, like the app being closed.
struct Keeper {
    relay: Arc<Mutex<Option<RelayClient>>>,
    task: JoinHandle<()>,
}

impl Keeper {
    fn switch_to(&self, relay: &RelayClient) {
        *self.relay.lock().unwrap() = Some(relay.clone());
    }
}

impl Drop for Keeper {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn serve(dir: &Path, listener: TcpListener) -> JoinHandle<()> {
    let app = build_router(AppState {
        db: RelayDb::open(&dir.join("relay.db")).unwrap(),
        hub: WorkspaceHub::default(),
        social: SocialSignIn::default(),
    });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() })
}

/// A relay that answers every download with `handler`.
async fn fake_relay<H, T>(handler: H) -> RelayClient
where
    H: axum::handler::Handler<T, ()>,
    T: 'static,
{
    let app = Router::new().route("/v1/workspaces/{workspace}/blobs/{blob}", get(handler));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    RelayClient::new(url, None)
}

fn engine(
    dir: &Path,
    name: &str,
    workspace_id: &str,
    identity: DeviceIdentity,
    key: &WorkspaceRootKey,
) -> RdioEngine {
    let store = LocalStore::open(&dir.join(format!("{name}.db"))).unwrap();
    RdioEngine::new(workspace_id, 0, identity, key.clone(), store, name).unwrap()
}

fn trust(engine: &RdioEngine, peer: &DevicePublicIdentity) {
    engine.trust_peer(peer, "sender").unwrap();
}

fn find_files(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).into_iter().flatten() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            find_files(&path, found);
        } else {
            found.push(path);
        }
    }
}

fn noted_deletions(database: &Path) -> i64 {
    Connection::open(database)
        .unwrap()
        .query_row("SELECT COUNT(*) FROM deleted_files", [], |row| row.get(0))
        .unwrap()
}

async fn eventually(mut check: impl FnMut() -> bool) {
    let waiting = async {
        while !check() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), waiting)
        .await
        .unwrap();
}

fn attachment(message: &DecryptedMessage) -> &PlaintextAttachmentRef {
    &message.payload.attachments[0]
}

#[tokio::test]
async fn files_are_kept_and_open_after_the_relay_deleted_them() {
    let f = Fixture::start().await;
    let earlier = f.share(b"sent before the app started").await;
    let _keeper = f.keep();
    f.wait_for_copies(1).await;
    let arriving = f.share(TEXT).await;
    f.wait_for_copies(2).await;

    f.expire_files();
    let opened = f.open(attachment(&earlier)).await.unwrap();
    assert_eq!(opened, b"sent before the app started");
    let offline = open_file(Some(&f.files), &f.reader, None, attachment(&arriving)).await;
    assert_eq!(offline.unwrap(), TEXT);
}

#[tokio::test]
async fn copies_are_encrypted_and_private() {
    let f = Fixture::start().await;
    f.share(TEXT).await;
    let _keeper = f.keep();
    f.wait_for_copies(1).await;
    let copy = &f.copies()[0];
    let bytes = std::fs::read(copy).unwrap();
    assert!(!bytes.windows(TEXT.len()).any(|part| part == TEXT));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(copy), 0o600);
        assert_eq!(mode(copy.parent().unwrap()), 0o700);
        assert_eq!(mode(&f.dir.join("files")), 0o700);
    }
}

#[tokio::test]
async fn mcp_get_file_uses_the_copy() {
    let f = Fixture::start().await;
    let message = f.share(TEXT).await;
    let _keeper = f.keep();
    f.wait_for_copies(1).await;
    f.expire_files();

    let state = LocalMcpState::new(OpenWorkspace {
        engine: f.reader.clone(),
        relay: Some(f.relay.clone()),
        host_label: "reader".into(),
        home_workspace_id: Some(f.reader.workspace_id().to_owned()),
    });
    let without_copies = get_file(state.clone(), message.seq_id).await;
    assert!(
        without_copies.contains("This file has expired"),
        "{without_copies}"
    );
    let with_copies = get_file(state.with_kept_files(f.files.clone()), message.seq_id).await;
    assert!(with_copies.contains("quarterly numbers"), "{with_copies}");
}

async fn get_file(state: LocalMcpState, seq_id: i64) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, build_live_mcp_router(state)).await });
    let call = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "get_file", "arguments": { "seq_id": seq_id } }
    });
    let answer = reqwest::Client::new().post(url).json(&call).send().await;
    let answer: Value = answer.unwrap().json().await.unwrap();
    answer["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn an_expired_file_without_a_copy_says_so() {
    let f = Fixture::start().await;
    let message = f.share(TEXT).await;
    f.expire_files();
    let error = f.open(attachment(&message)).await.unwrap_err();
    assert!(matches!(error, OpenFileError::Expired), "{error}");
}

#[tokio::test]
async fn opening_a_file_keeps_it() {
    let f = Fixture::start().await;
    let message = f.share(TEXT).await;
    assert_eq!(f.open(attachment(&message)).await.unwrap(), TEXT);
    f.expire_files();
    assert_eq!(f.open(attachment(&message)).await.unwrap(), TEXT);
}

#[tokio::test]
async fn continues_after_being_offline() {
    let mut f = Fixture::start().await;
    f.share(TEXT).await;
    f.stop_relay().await;
    let _keeper = f.keep();
    tokio::time::sleep(A_MOMENT).await;
    assert_eq!(f.copies().len(), 0);

    f.restart_relay().await;
    f.files.wake();
    f.wait_for_copies(1).await;
}

#[tokio::test]
async fn an_interrupted_download_is_not_kept_and_starts_again() {
    let f = Fixture::start().await;
    let message = f.share(TEXT).await;

    // Promises the whole file, but hangs up early.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let interruptions = Arc::new(AtomicUsize::new(0));
    let count = interruptions.clone();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let _ = socket.read(&mut [0; 4096]).await;
            let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {TEXT_COPY_BYTES}\r\n\r\n");
            socket.write_all(head.as_bytes()).await.unwrap();
            socket.write_all(b"half").await.unwrap();
            drop(socket);
            count.fetch_add(1, Ordering::SeqCst);
        }
    });
    let keeper = f.keep_from(Some(RelayClient::new(url, None)));
    eventually(|| interruptions.load(Ordering::SeqCst) > 0).await;
    tokio::time::sleep(A_MOMENT).await;
    assert_eq!(f.copies().len(), 0);

    keeper.switch_to(&f.relay);
    f.files.wake();
    f.wait_for_copies(1).await;
    f.expire_files();
    assert_eq!(f.open(attachment(&message)).await.unwrap(), TEXT);
}

#[tokio::test]
async fn a_half_written_copy_from_a_crash_is_replaced() {
    let f = Fixture::start().await;
    let first = f.share(TEXT).await;
    f.open(attachment(&first)).await.unwrap();
    let folder = f.copies()[0].parent().unwrap().to_owned();
    std::fs::write(folder.join("partial"), b"half").unwrap();

    let second = f.share(b"another file").await;
    let _keeper = f.keep();
    eventually(|| f.copies().len() == 2 && !folder.join("partial").exists()).await;
    f.expire_files();
    let opened = f.open(attachment(&second)).await.unwrap();
    assert_eq!(opened, b"another file");
}

#[tokio::test]
async fn a_file_that_the_relay_deleted_is_asked_for_once() {
    let f = Fixture::start().await;
    f.share(TEXT).await;
    let requests = Arc::new(AtomicUsize::new(0));
    let count = requests.clone();
    let relay = fake_relay(move || async move {
        count.fetch_add(1, Ordering::SeqCst);
        (StatusCode::NOT_FOUND, r#"{"error":"blob not found"}"#)
    })
    .await;
    let keeper = f.keep_from(Some(relay.clone()));
    eventually(|| requests.load(Ordering::SeqCst) == 1).await;
    tokio::time::sleep(A_MOMENT).await;
    f.files.wake();
    tokio::time::sleep(A_MOMENT).await;
    drop(keeper);
    let _restarted = f.keep_from(Some(relay));
    tokio::time::sleep(A_MOMENT).await;
    assert_eq!(requests.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn an_outage_that_looks_like_a_missing_file_is_retried() {
    let f = Fixture::start().await;
    f.share(TEXT).await;
    let requests = Arc::new(AtomicUsize::new(0));
    let count = requests.clone();
    let down = fake_relay(move || async move {
        count.fetch_add(1, Ordering::SeqCst);
        (StatusCode::NOT_FOUND, "no such app")
    })
    .await;
    let keeper = f.keep_from(Some(down));
    eventually(|| requests.load(Ordering::SeqCst) == 1).await;
    keeper.switch_to(&f.relay);
    f.files.wake();
    f.wait_for_copies(1).await;
}

#[tokio::test]
async fn a_damaged_copy_is_downloaded_again_or_refused() {
    let f = Fixture::start().await;
    let message = f.share(TEXT).await;
    f.open(attachment(&message)).await.unwrap();
    let copy = f.copies().remove(0);
    let intact = std::fs::read(&copy).unwrap();
    let mut damaged = intact.clone();
    damaged[0] ^= 1;

    std::fs::write(&copy, &damaged).unwrap();
    assert_eq!(f.open(attachment(&message)).await.unwrap(), TEXT);
    assert_eq!(std::fs::read(&copy).unwrap(), intact);

    std::fs::write(&copy, &damaged).unwrap();
    f.expire_files();
    let error = f.open(attachment(&message)).await.unwrap_err();
    assert!(matches!(error, OpenFileError::Expired), "{error}");
    assert!(!copy.exists());
}

#[tokio::test]
async fn wrong_bytes_from_the_relay_are_not_kept() {
    let f = Fixture::start().await;
    let message = f.share(TEXT).await;
    f.relay_db()
        .execute(
            "UPDATE blobs SET ciphertext = zeroblob(length(ciphertext))",
            [],
        )
        .unwrap();
    let _keeper = f.keep();
    eventually(|| {
        let store = f.reader.store();
        store
            .list_available_files(f.reader.workspace_id())
            .unwrap()
            .is_empty()
    })
    .await;
    assert_eq!(f.copies().len(), 0);
    assert!(f.open(attachment(&message)).await.is_err());
}

#[tokio::test]
async fn a_full_folder_keeps_what_it_has_and_takes_more_after_a_deletion() {
    let f = Fixture::with_limits(KeptFilesLimits {
        max_kept_bytes: TEXT_COPY_BYTES,
        min_free_bytes: 0,
    })
    .await;
    let first = f.share(TEXT).await;
    let _keeper = f.keep();
    f.wait_for_copies(1).await;
    let copies = f.copies();
    f.share(b"more").await;
    tokio::time::sleep(A_MOMENT).await;
    assert_eq!(f.copies(), copies);

    let store = f.reader.store();
    store.delete_message("general", &first.message_id).unwrap();
    eventually(|| f.copies().len() == 1 && f.copies() != copies).await;
}

#[tokio::test]
async fn nothing_is_kept_on_a_nearly_full_disk() {
    let f = Fixture::with_limits(KeptFilesLimits {
        min_free_bytes: u64::MAX,
        ..KeptFilesLimits::default()
    })
    .await;
    let message = f.share(TEXT).await;
    let _keeper = f.keep();
    assert_eq!(f.open(attachment(&message)).await.unwrap(), TEXT);
    tokio::time::sleep(A_MOMENT).await;
    assert_eq!(f.copies().len(), 0);
}

#[tokio::test]
async fn every_way_of_deleting_messages_deletes_the_copies() {
    let f = Fixture::start().await;
    let _keeper = f.keep();
    let store = f.reader.store();
    let missed = |message: &DecryptedMessage, message_id: Option<&str>| DeletionRecord {
        deletion_id: 1,
        channel_id: "general".into(),
        message_id: message_id.map(ToOwned::to_owned),
        up_to_seq: message.seq_id,
        deleted_at: Timestamp::now(),
    };

    let message = f.share(TEXT).await;
    f.wait_for_copies(1).await;
    let other = f.share(b"stays").await;
    f.wait_for_copies(2).await;
    store
        .delete_message("general", &message.message_id)
        .unwrap();
    f.wait_for_copies(1).await;
    assert_eq!(f.open(attachment(&other)).await.unwrap(), b"stays");

    store.delete_channel("general").unwrap();
    f.wait_for_copies(0).await;

    let message = f.share(TEXT).await;
    f.wait_for_copies(1).await;
    let deletion = missed(&message, Some(&message.message_id));
    store
        .apply_deletion(f.reader.workspace_id(), &deletion)
        .unwrap();
    f.wait_for_copies(0).await;

    let message = f.share(TEXT).await;
    f.wait_for_copies(1).await;
    let deletion = missed(&message, None);
    store
        .apply_deletion(f.reader.workspace_id(), &deletion)
        .unwrap();
    f.wait_for_copies(0).await;
}

#[tokio::test]
async fn a_copy_is_deleted_only_with_its_last_message() {
    let f = Fixture::start().await;
    let first = f.share(TEXT).await;
    let second = f.refer_to(first.payload.attachments.clone()).await;
    let _keeper = f.keep();
    f.wait_for_copies(1).await;
    let store = f.reader.store();

    store.delete_message("general", &first.message_id).unwrap();
    tokio::time::sleep(A_MOMENT).await;
    assert_eq!(f.copies().len(), 1);

    store.delete_message("general", &second.message_id).unwrap();
    f.wait_for_copies(0).await;
}

#[tokio::test]
async fn a_message_quoting_a_checksum_does_not_hold_on_to_the_copy() {
    let f = Fixture::start().await;
    let message = f.share(TEXT).await;
    let sha256 = &attachment(&message).ciphertext_sha256_hex;
    let quote = format!(r#""ciphertext_sha256_hex":"{sha256}""#);
    let unrelated = ("a.txt".into(), "text/plain".into(), b"a".to_vec());
    f.relay
        .send_encrypted_message(
            &f.sender,
            "general",
            "eve",
            &quote,
            Vec::new(),
            vec![unrelated],
        )
        .await
        .unwrap();
    f.relay.catch_up_workspace(&f.reader).await.unwrap();
    let _keeper = f.keep();
    f.wait_for_copies(2).await;
    let store = f.reader.store();
    store
        .delete_message("general", &message.message_id)
        .unwrap();
    f.wait_for_copies(1).await;
}

#[tokio::test]
async fn copies_of_messages_deleted_while_the_app_was_closed_go_at_the_next_start() {
    let f = Fixture::start().await;
    let message = f.share(TEXT).await;
    f.open(attachment(&message)).await.unwrap();
    let folder = f.copies()[0].parent().unwrap().to_owned();
    std::fs::write(folder.join("partial"), b"left by a crash").unwrap();
    let store = f.reader.store();
    store
        .delete_message("general", &message.message_id)
        .unwrap();
    assert_eq!(f.copies().len(), 1);

    let _keeper = f.keep_from(None);
    eventually(|| f.copies().is_empty() && !folder.join("partial").exists()).await;
}

#[tokio::test]
async fn a_file_deleted_while_it_downloads_is_not_kept() {
    let f = Fixture::start().await;
    let message = f.share(TEXT).await;
    let ciphertext: Vec<u8> = f
        .relay_db()
        .query_row("SELECT ciphertext FROM blobs", [], |row| row.get(0))
        .unwrap();
    let (asked, go_on) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let (tell, wait) = (asked.clone(), go_on.clone());
    let slow = fake_relay(move || async move {
        tell.notify_one();
        wait.notified().await;
        ciphertext
    })
    .await;
    let _keeper = f.keep_from(Some(slow));
    asked.notified().await;
    let store = f.reader.store();
    store
        .delete_message("general", &message.message_id)
        .unwrap();
    go_on.notify_one();
    tokio::time::sleep(A_MOMENT).await;
    assert_eq!(f.copies().len(), 0);
}

#[tokio::test]
async fn opening_a_file_as_its_message_is_deleted_does_not_keep_it() {
    let f = Fixture::start().await;
    let message = f.share(TEXT).await;
    let store = f.reader.store();
    store
        .delete_message("general", &message.message_id)
        .unwrap();
    assert_eq!(f.open(attachment(&message)).await.unwrap(), TEXT);
    assert_eq!(f.copies().len(), 0);
}

#[tokio::test]
async fn workspaces_do_not_share_copies() {
    let f = Fixture::start().await;
    let message = f.share(TEXT).await;
    f.open(attachment(&message)).await.unwrap();

    // The same file in another workspace, which then deletes it.
    let key = WorkspaceRootKey::generate();
    let identity = DeviceIdentity::generate();
    let other = engine(&f.dir, "other", "ws-other", identity, &key);
    let same_file = DecryptedMessage {
        workspace_id: "ws-other".into(),
        ..message.clone()
    };
    other.store().save_message(&same_file).unwrap();
    other
        .store()
        .delete_message("general", &message.message_id)
        .unwrap();
    let current = other.clone();
    let keeper = tokio::spawn(f.files.clone().run(move || Some((current.clone(), None))));
    eventually(|| noted_deletions(&f.dir.join("other.db")) == 0).await;
    keeper.abort();
    assert_eq!(f.copies().len(), 1);
}

#[tokio::test]
async fn names_chosen_by_other_people_never_become_paths_or_addresses() {
    let f = Fixture::start().await;
    let real = f.share(TEXT).await;
    let with = |blob_id: &str, sha256: &str| PlaintextAttachmentRef {
        blob_id: blob_id.into(),
        ciphertext_sha256_hex: sha256.into(),
        filename: "../../evil".into(),
        ..attachment(&real).clone()
    };
    let sha256 = attachment(&real).ciphertext_sha256_hex.clone();
    let hostile = vec![
        with(&attachment(&real).blob_id, "../../evil"),
        with(&attachment(&real).blob_id, "/tmp/evil"),
        with(&attachment(&real).blob_id, ""),
        with(&attachment(&real).blob_id, &"é".repeat(32)),
        with("../../../v1/workspaces", &"a".repeat(64)),
        with("x?y#z:1", &"b".repeat(64)),
        with("", &"c".repeat(64)),
        PlaintextAttachmentRef {
            size_bytes: usize::MAX,
            ..with(&attachment(&real).blob_id, &sha256)
        },
        PlaintextAttachmentRef {
            size_bytes: 1,
            ..with(&attachment(&real).blob_id, &sha256)
        },
    ];
    let message = f.refer_to(hostile.clone()).await;
    let mut before = Vec::new();
    find_files(&f.dir, &mut before);
    let _keeper = f.keep();
    let last = f.share(b"sent afterwards").await;
    f.wait_for_copies(2).await;

    for file in &hostile[..7] {
        assert!(f.open(file).await.is_err());
    }
    let mut after = Vec::new();
    find_files(&f.dir, &mut after);
    after.retain(|path| !before.contains(path) && !path.starts_with(f.dir.join("files")));
    assert!(after.is_empty(), "{after:?}");

    let store = f.reader.store();
    store
        .delete_message("general", &message.message_id)
        .unwrap();
    tokio::time::sleep(A_MOMENT).await;
    f.expire_files();
    assert_eq!(f.open(attachment(&real)).await.unwrap(), TEXT);
    assert_eq!(f.open(attachment(&last)).await.unwrap(), b"sent afterwards");
}

#[tokio::test]
async fn copies_from_older_versions_are_used_and_deleted() {
    let f = Fixture::start().await;
    let message = f.share(TEXT).await;
    let sha256 = &attachment(&message).ciphertext_sha256_hex;
    f.open(attachment(&message)).await.unwrap();
    let old = f.dir.join("files").join(format!("{sha256}.bin"));
    let put_back = || std::fs::rename(&f.copies()[0], &old).unwrap();
    f.expire_files();

    put_back();
    assert_eq!(f.open(attachment(&message)).await.unwrap(), TEXT);
    assert!(!old.exists());

    put_back();
    let store = f.reader.store();
    store
        .delete_message("general", &message.message_id)
        .unwrap();
    let _keeper = f.keep_from(None);
    f.wait_for_copies(0).await;
}

/// Another workspace in the reader's database, with a message that has the same file.
fn share_elsewhere(f: &Fixture, message: &DecryptedMessage) -> (RdioEngine, DecryptedMessage) {
    let key = WorkspaceRootKey::generate();
    let other = engine(
        &f.dir,
        "reader",
        "ws-other",
        DeviceIdentity::generate(),
        &key,
    );
    let shared = DecryptedMessage {
        seq_id: message.seq_id + 1_000,
        message_id: "elsewhere".into(),
        workspace_id: "ws-other".into(),
        ..message.clone()
    };
    other.store().save_message(&shared).unwrap();
    (other, shared)
}

/// Puts the only copy where older versions of the app kept it.
fn make_old(f: &Fixture, message: &DecryptedMessage) -> PathBuf {
    let name = format!("{}.bin", attachment(message).ciphertext_sha256_hex);
    let old = f.dir.join("files").join(name);
    std::fs::rename(&f.copies()[0], &old).unwrap();
    old
}

#[tokio::test]
async fn deleting_a_message_leaves_an_old_copy_that_another_workspace_has() {
    let f = Fixture::start().await;
    let message = f.share(TEXT).await;
    f.open(attachment(&message)).await.unwrap();
    let old = make_old(&f, &message);
    f.expire_files();

    let (other, shared) = share_elsewhere(&f, &message);
    other
        .store()
        .delete_message("general", &shared.message_id)
        .unwrap();
    let keeper = tokio::spawn(f.files.clone().run(move || Some((other.clone(), None))));
    eventually(|| noted_deletions(&f.dir.join("reader.db")) == 0).await;
    keeper.abort();
    assert!(old.exists());
    assert_eq!(f.open(attachment(&message)).await.unwrap(), TEXT);
}

#[tokio::test]
async fn opening_a_workspace_does_not_take_an_old_copy_from_another() {
    let f = Fixture::start().await;
    let message = f.share(TEXT).await;
    f.open(attachment(&message)).await.unwrap();
    let old = make_old(&f, &message);
    f.expire_files();

    let (other, shared) = share_elsewhere(&f, &message);
    let store = other.store().clone();
    let keeper = tokio::spawn(f.files.clone().run(move || Some((other.clone(), None))));
    tokio::time::sleep(A_MOMENT).await;
    store.delete_message("general", &shared.message_id).unwrap();
    eventually(|| noted_deletions(&f.dir.join("reader.db")) == 0).await;
    keeper.abort();
    assert!(old.exists());
    assert_eq!(f.open(attachment(&message)).await.unwrap(), TEXT);
}

/// Opens a workspace of this device in its own database, with a message that has the file.
fn open_with(f: &Fixture, workspace_id: &str, message: &DecryptedMessage) -> RdioEngine {
    let store = LocalStore::open_for_workspace(&f.dir, workspace_id).unwrap();
    let message = DecryptedMessage {
        workspace_id: workspace_id.into(),
        ..message.clone()
    };
    store.save_message(&message).unwrap();
    let (identity, key) = (DeviceIdentity::generate(), WorkspaceRootKey::generate());
    RdioEngine::new(workspace_id, 0, identity, key, store, "mac").unwrap()
}

#[tokio::test]
async fn only_the_first_workspace_changes_old_copies() {
    let f = Fixture::start().await;
    let message = f.share(TEXT).await;
    let file = attachment(&message);
    f.open(file).await.unwrap();
    let old = make_old(&f, &message);
    let intact = std::fs::read(&old).unwrap();
    f.expire_files();
    // Each has its own database, so neither can see what the other one needs.
    let first = open_with(&f, &message.workspace_id, &message);
    let second = open_with(&f, "ws-second", &message);

    // Opening the file, finding it damaged, or deleting it in the second one changes nothing.
    let _ = open_file(Some(&f.files), &second, None, file).await;
    assert!(old.exists());
    std::fs::write(&old, b"damaged").unwrap();
    let _ = open_file(Some(&f.files), &second, None, file).await;
    assert_eq!(std::fs::read(&old).unwrap(), b"damaged");
    std::fs::write(&old, &intact).unwrap();
    second
        .store()
        .delete_message("general", &message.message_id)
        .unwrap();
    let keeper = tokio::spawn(f.files.clone().run(move || Some((second.clone(), None))));
    let mut found = Vec::new();
    find_files(&f.dir, &mut found);
    let is_second = |path: &PathBuf| {
        let name = path.file_name().unwrap().to_string_lossy();
        name.starts_with("workspace-") && name.ends_with(".db")
    };
    let database = found.into_iter().find(is_second).unwrap();
    eventually(|| noted_deletions(&database) == 0).await;
    keeper.abort();
    assert_eq!(std::fs::read(&old).unwrap(), intact);

    // The first one still has it, and takes it out of the old place.
    let opened = open_file(Some(&f.files), &first, None, file).await;
    assert_eq!(opened.unwrap(), TEXT);
    assert!(!old.exists());
}

/// Such as the home workspace during a visit.
#[tokio::test]
async fn files_are_kept_in_every_open_workspace() {
    let f = Fixture::start().await;
    let visited = open_with(&f, "ws-visited", &f.share(TEXT).await);
    let (home, relay) = (f.reader.clone(), f.relay.clone());
    let keeper = tokio::spawn(
        f.files
            .clone()
            .run(move || [(visited.clone(), None), (home.clone(), Some(relay.clone()))]),
    );
    f.wait_for_copies(1).await;
    f.share(b"more numbers").await;
    f.wait_for_copies(2).await;
    keeper.abort();
}

#[tokio::test]
async fn downloads_stop_for_a_workspace_that_was_left() {
    let f = Fixture::start().await;
    let one = f.share(TEXT).await;
    f.share(b"more numbers").await;
    let visited = open_with(&f, "ws-visited", &one);
    let (asked, go_on) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let (home_downloads, visit_downloads) =
        (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (tell, wait, count) = (asked.clone(), go_on.clone(), home_downloads.clone());
    let home_relay = fake_relay(move || async move {
        count.fetch_add(1, Ordering::SeqCst);
        tell.notify_one();
        wait.notified().await;
        StatusCode::INTERNAL_SERVER_ERROR
    })
    .await;
    let count = visit_downloads.clone();
    let visit_relay = fake_relay(move || async move {
        count.fetch_add(1, Ordering::SeqCst);
        StatusCode::INTERNAL_SERVER_ERROR
    })
    .await;

    let open = Arc::new(Mutex::new((f.reader.clone(), Some(home_relay))));
    let current = open.clone();
    let files = f.files.clone();
    let keeper = tokio::spawn(files.run(move || Some(current.lock().unwrap().clone())));
    asked.notified().await;
    *open.lock().unwrap() = (visited, Some(visit_relay));
    f.files.wake();
    go_on.notify_one();
    eventually(|| visit_downloads.load(Ordering::SeqCst) > 0).await;
    keeper.abort();
    assert_eq!(home_downloads.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn copies_are_deleted_after_switching_to_another_workspace() {
    let f = Fixture::start().await;
    let message = f.share(TEXT).await;
    f.open(attachment(&message)).await.unwrap();
    let store = f.reader.store();
    store
        .delete_message("general", &message.message_id)
        .unwrap();

    let key = WorkspaceRootKey::generate();
    let identity = DeviceIdentity::generate();
    let other = engine(&f.dir, "reader", "ws-other", identity, &key);
    let keeper = tokio::spawn(f.files.clone().run(move || Some((other.clone(), None))));
    f.wait_for_copies(0).await;
    keeper.abort();
}

#[tokio::test]
async fn a_copy_of_the_wrong_size_is_replaced_even_when_the_folder_is_full() {
    let f = Fixture::with_limits(KeptFilesLimits {
        max_kept_bytes: TEXT_COPY_BYTES,
        min_free_bytes: 0,
    })
    .await;
    let message = f.share(TEXT).await;
    f.open(attachment(&message)).await.unwrap();
    let copy = f.copies().remove(0);
    let intact = std::fs::read(&copy).unwrap();
    std::fs::write(&copy, &intact[..intact.len() / 2]).unwrap();

    let _keeper = f.keep();
    eventually(|| std::fs::read(&copy).unwrap() == intact).await;
}

#[tokio::test]
async fn deleting_a_message_deletes_the_relays_file_and_the_copy() {
    let f = Fixture::start().await;
    let _keeper = f.keep();
    let message = f.share(TEXT).await;
    f.wait_for_copies(1).await;
    let on_relay = || -> i64 {
        let count = "SELECT COUNT(*) FROM blobs";
        f.relay_db().query_row(count, [], |r| r.get(0)).unwrap()
    };
    assert_eq!(on_relay(), 1);

    let (channel, id) = ("general", message.message_id.as_str());
    let deletion = f.relay.delete_message(&message.workspace_id, channel, id);
    f.relay
        .delete_with_files(&f.reader, channel, Some(id), deletion)
        .await
        .unwrap();
    f.reader.store().delete_message(channel, id).unwrap();
    assert_eq!(on_relay(), 0);
    f.wait_for_copies(0).await;
}
