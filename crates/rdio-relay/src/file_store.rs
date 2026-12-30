//! Keeps encrypted files in a bucket of Amazon S3, or of a service that works like it, instead of
//! the database that the messages need. Like the database, it only ever holds ciphertext.

#[cfg(test)]
pub(crate) mod tests;

use std::{fmt, sync::Arc, time::Duration};

use reqwest::{redirect::Policy, Client, RequestBuilder, Response, StatusCode, Url};
use rusty_s3::{actions::ListObjectsV2, Bucket, Credentials, S3Action as _, UrlStyle};
use uuid::Uuid;

/// Enough for the largest file.
const TIMEOUT: Duration = Duration::from_secs(120);
/// How long an address to the bucket works. Only the relay ever sees it.
const ADDRESS_LIFETIME: Duration = Duration::from_secs(5 * 60);
/// Everything the relay puts into the bucket.
const FOLDER: &str = "files/";

#[derive(Clone)]
pub struct FileStore {
    bucket: Arc<Bucket>,
    credentials: Arc<Credentials>,
    client: Client,
}

impl fmt::Debug for FileStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FileStore(..)")
    }
}

/// Files in the bucket, and where the next ones start.
pub(crate) struct Listing {
    pub(crate) blob_ids: Vec<Uuid>,
    pub(crate) next: Option<String>,
}

impl FileStore {
    /// Reads the settings. Returns `None` if there is no bucket, and an error if others are missing.
    pub fn from_env() -> Result<Option<Self>, String> {
        Self::from_vars(|name| std::env::var(name).ok())
    }

    fn from_vars(var: impl Fn(&str) -> Option<String>) -> Result<Option<Self>, String> {
        let var = |name: &str| var(name).filter(|value| !value.trim().is_empty());
        let Some(bucket) = var("RDIO_S3_BUCKET") else {
            return Ok(None);
        };
        let required = |name: &str| {
            var(name).ok_or_else(|| format!("RDIO_S3_BUCKET is set but {name} is not"))
        };
        let region = required("RDIO_S3_REGION")?;
        let endpoint =
            var("RDIO_S3_ENDPOINT").unwrap_or_else(|| format!("https://s3.{region}.amazonaws.com"));
        if !endpoint.starts_with("https://") {
            return Err("RDIO_S3_ENDPOINT must start with https://".to_owned());
        }
        let (key_id, secret) = (required("RDIO_S3_KEY_ID")?, required("RDIO_S3_SECRET")?);
        Self::new(&endpoint, bucket, region, key_id, secret).map(Some)
    }

    pub(crate) fn new(
        endpoint: &str,
        bucket: String,
        region: String,
        key_id: String,
        secret: String,
    ) -> Result<Self, String> {
        let endpoint = Url::parse(endpoint).map_err(|e| format!("file store address: {e}"))?;
        let bucket = Bucket::new(endpoint, UrlStyle::Path, bucket, region)
            .map_err(|e| format!("file store bucket: {e}"))?;
        let client = Client::builder()
            .timeout(TIMEOUT)
            .redirect(Policy::none())
            .build()
            .map_err(|e| format!("file store client: {e}"))?;
        Ok(Self {
            bucket: Arc::new(bucket),
            credentials: Arc::new(Credentials::new(key_id, secret)),
            client,
        })
    }

    pub(crate) async fn put(&self, blob_id: &str, ciphertext: &[u8]) -> Result<(), String> {
        let name = name(blob_id);
        let action = self.bucket.put_object(Some(&self.credentials), &name);
        let request = self.client.put(action.sign(ADDRESS_LIFETIME));
        send(request.body(ciphertext.to_vec())).await.map(|_| ())
    }

    /// Returns `None` if the file is not there.
    pub(crate) async fn get(&self, blob_id: &str) -> Result<Option<Vec<u8>>, String> {
        let name = name(blob_id);
        let action = self.bucket.get_object(Some(&self.credentials), &name);
        let response = self.client.get(action.sign(ADDRESS_LIFETIME)).send().await;
        let response = response.map_err(|e| unreachable_error(&e))?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let body = check(response)?.bytes().await;
        body.map(|bytes| Some(bytes.to_vec()))
            .map_err(|e| unreachable_error(&e))
    }

    /// Deleting a file that is not there is fine.
    pub(crate) async fn delete(&self, blob_id: &str) -> Result<(), String> {
        let name = name(blob_id);
        let action = self.bucket.delete_object(Some(&self.credentials), &name);
        send(self.client.delete(action.sign(ADDRESS_LIFETIME)))
            .await
            .map(|_| ())
    }

    /// Up to 1,000 files, from `start` on.
    pub(crate) async fn list(&self, start: Option<&str>) -> Result<Listing, String> {
        let mut action = self.bucket.list_objects_v2(Some(&self.credentials));
        action.with_prefix(FOLDER);
        if let Some(start) = start {
            action.with_continuation_token(start);
        }
        let response = send(self.client.get(action.sign(ADDRESS_LIFETIME))).await?;
        let text = response.text().await.map_err(|e| unreachable_error(&e))?;
        let found = ListObjectsV2::parse_response(&text).map_err(|e| format!("file list: {e}"))?;
        // What has another name is not from the relay, so it is left alone.
        let blob_ids = found.contents.iter().filter_map(|object| {
            let id = object.key.strip_prefix(FOLDER)?;
            Uuid::parse_str(id).ok()
        });
        Ok(Listing {
            blob_ids: blob_ids.collect(),
            next: found.next_continuation_token,
        })
    }
}

fn name(blob_id: &str) -> String {
    format!("{FOLDER}{blob_id}")
}

async fn send(request: RequestBuilder) -> Result<Response, String> {
    check(request.send().await.map_err(|e| unreachable_error(&e))?)
}

fn check(response: Response) -> Result<Response, String> {
    let status = response.status();
    if status.is_success() {
        Ok(response)
    } else {
        Err(format!("file store answered {status}"))
    }
}

/// Without the address, which lets anybody in for a few minutes.
fn unreachable_error(error: &reqwest::Error) -> String {
    let kind = if error.is_timeout() {
        "timed out"
    } else if error.is_connect() {
        "could not connect"
    } else {
        "failed"
    };
    format!("file store request {kind}")
}
