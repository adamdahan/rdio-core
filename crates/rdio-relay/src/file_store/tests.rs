//! The relay with a stand-in for S3.

#![allow(clippy::unwrap_used)]

use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex},
};

use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, StatusCode},
    routing::{get, put},
    Router,
};
use rdio_protocol::Timestamp;

use super::FileStore;
use crate::{blob_routes::tests::Fixture, RelayDb};

#[derive(Default)]
struct Objects {
    files: BTreeMap<String, Vec<u8>>,
    is_down: bool,
}

type Shared = Arc<Mutex<Objects>>;
type Answer<T> = Result<T, StatusCode>;

fn open<'a>(
    objects: &'a Shared,
    query: &HashMap<String, String>,
) -> Answer<std::sync::MutexGuard<'a, Objects>> {
    let is_signed = query.contains_key("X-Amz-Signature")
        && query["X-Amz-Credential"].starts_with("key/")
        && query["X-Amz-Credential"].contains("/us-east-1/s3/");
    if !is_signed {
        return Err(StatusCode::FORBIDDEN);
    }
    let objects = objects.lock().unwrap();
    if objects.is_down {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    Ok(objects)
}

/// One object per page.
fn list(objects: &Objects, query: &HashMap<String, String>) -> String {
    let start = query.get("continuation-token");
    let mut names = objects.files.keys().filter(|name| {
        name.starts_with(&query["prefix"]) && start.is_none_or(|start| *name >= start)
    });
    let found = names.next().map_or_else(String::new, |name| {
        format!("<Contents><Key>{name}</Key><Size>1</Size></Contents>")
    });
    let next = names.next().map_or_else(String::new, |name| {
        format!("<NextContinuationToken>{name}</NextContinuationToken>")
    });
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
         <Name>bucket</Name><MaxKeys>1</MaxKeys>{found}{next}</ListBucketResult>"
    )
}

async fn stand_in(objects: Shared) -> FileStore {
    type Q = Query<HashMap<String, String>>;
    let bucket = |State(objects): State<Shared>, Query(query): Q| async move {
        open(&objects, &query).map(|objects| list(&objects, &query))
    };
    let app = Router::new()
        .route("/bucket", get(bucket))
        .route("/bucket/", get(bucket))
        .route(
            "/bucket/{*name}",
            put(
                |State(objects): State<Shared>,
                 Path(name): Path<String>,
                 Query(query): Q,
                 headers: HeaderMap,
                 body: Bytes| async move {
                    assert_eq!(headers["content-length"], body.len().to_string());
                    let mut objects = open(&objects, &query)?;
                    objects.files.insert(name, body.to_vec());
                    Answer::Ok(StatusCode::OK)
                },
            )
            .get(
                |State(objects): State<Shared>, Path(name): Path<String>, Query(query): Q| async move {
                    let objects = open(&objects, &query)?;
                    objects.files.get(&name).cloned().ok_or(StatusCode::NOT_FOUND)
                },
            )
            .delete(
                |State(objects): State<Shared>, Path(name): Path<String>, Query(query): Q| async move {
                    open(&objects, &query)?.files.remove(&name);
                    Answer::Ok(StatusCode::NO_CONTENT)
                },
            ),
        )
        .layer(DefaultBodyLimit::disable())
        .with_state(objects);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let [bucket, region, key, secret] = ["bucket", "us-east-1", "key", "secret"].map(str::to_owned);
    FileStore::new(&url, bucket, region, key, secret).unwrap()
}

/// A relay with its files in a bucket. The limit is 1,000 bytes.
async fn relay() -> (Fixture, Shared) {
    let objects = Shared::default();
    let db = Fixture::new().await.db;
    let db = db.with_files_in(stand_in(objects.clone()).await);
    (Fixture::on(db).await, objects)
}

fn names(objects: &Shared) -> Vec<String> {
    objects.lock().unwrap().files.keys().cloned().collect()
}

async fn sweep(db: &RelayDb) -> u64 {
    let later = Timestamp::now() + time::Duration::hours(2);
    db.purge_files_stored_before(later).await.unwrap()
}

#[tokio::test]
async fn a_file_goes_to_the_bucket_and_back() {
    let (relay, objects) = relay().await;
    let blob = relay.upload(&relay.guest, 400).await.blob_id();
    assert_eq!(names(&objects), [format!("files/{blob}")]);
    let storage = relay.db.storage(&relay.workspace).await.unwrap();
    assert_eq!(storage.used_bytes, 400);
    let path = format!("blobs/{blob}");
    assert_eq!(relay.get(&relay.owner, &path).await.bytes, vec![7; 400]);
    assert_eq!(
        relay.get(&relay.stranger, &path).await.status,
        StatusCode::FORBIDDEN
    );

    // Too large together with the first, so nothing is sent.
    let full = relay.upload(&relay.owner, 601).await;
    assert_eq!(full.status, StatusCode::INSUFFICIENT_STORAGE);
    assert_eq!(names(&objects).len(), 1);
}

#[tokio::test]
async fn a_file_that_the_bucket_refuses_takes_no_space() {
    let (relay, objects) = relay().await;
    objects.lock().unwrap().is_down = true;
    let refused = relay.upload(&relay.owner, 900).await;
    assert_eq!(refused.status, StatusCode::INTERNAL_SERVER_ERROR);
    objects.lock().unwrap().is_down = false;
    relay.upload(&relay.owner, 900).await.blob_id();
}

#[tokio::test]
async fn files_from_before_the_bucket_still_open() {
    let old = Fixture::new().await;
    let blob = old.upload(&old.owner, 300).await.blob_id();
    let objects = Shared::default();
    let db = old
        .db
        .clone()
        .with_files_in(stand_in(objects.clone()).await);
    let found = db.get_blob(&old.workspace, &blob).await.unwrap();
    assert_eq!(found, Some(vec![7; 300]));
    // The other way round, it says so instead of handing out an empty file.
    let (relay, _) = relay().await;
    let blob = relay.upload(&relay.owner, 300).await.blob_id();
    let without = relay.db.without_bucket();
    without.get_blob(&relay.workspace, &blob).await.unwrap_err();
}

#[tokio::test]
async fn deleted_files_leave_the_bucket() {
    let (relay, objects) = relay().await;
    let mut kept = Vec::new();
    for size in 1..=4 {
        kept.push(relay.upload(&relay.owner, size).await.blob_id());
    }
    let other = "files/not-from-the-relay".to_owned();
    objects.lock().unwrap().files.insert(other.clone(), vec![1]);
    assert_eq!(sweep(&relay.db).await, 0);

    let gone = kept.split_off(2);
    let deleted = relay.db.delete_blobs(&relay.workspace, &gone, None).await;
    assert_eq!(deleted, Ok(2));
    // An upload that just began has no row yet, so the newest files are left alone.
    assert_eq!(relay.db.purge_stored_files().await, Ok(0));
    assert_eq!(sweep(&relay.db).await, 2);
    let mut expected: Vec<_> = kept.iter().map(|id| format!("files/{id}")).collect();
    expected.push(other);
    assert_eq!(names(&objects), expected);

    let workspace = &relay.workspace;
    let delete = format!("DELETE FROM workspaces WHERE workspace_id = '{workspace}'");
    relay.db.execute(&delete).await;
    assert_eq!(sweep(&relay.db).await, 2);
    assert_eq!(names(&objects).len(), 1);
}

#[test]
fn a_bucket_needs_all_its_settings() {
    let read = |without: &str, endpoint: Option<&str>| {
        FileStore::from_vars(|name| match name {
            _ if name == without => None,
            "RDIO_S3_ENDPOINT" => endpoint.map(str::to_owned),
            _ => Some("us-east-1".to_owned()),
        })
    };
    assert!(read("", None).unwrap().is_some());
    assert!(read("RDIO_S3_BUCKET", None).unwrap().is_none());
    for name in ["RDIO_S3_REGION", "RDIO_S3_KEY_ID", "RDIO_S3_SECRET"] {
        assert!(read(name, None).is_err(), "{name}");
    }
    assert!(read("", Some("https://files.example")).unwrap().is_some());
    assert!(read("", Some("http://files.example")).is_err());
}
