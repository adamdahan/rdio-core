//! File storage on the relay: how much is used, what happens when it is full, and freeing it.

use std::future::Future;

use rdio_protocol::{DeleteBlobsRequest, StorageUsage, MAX_BLOBS_PER_DELETION, STORAGE_FULL};
use reqwest::StatusCode;
use serde::Deserialize;

use super::{parse_json_response, RelayClient, SyncError};
use crate::engine::RdioEngine;

impl RelayClient {
    /// How much file storage the workspace uses. Older relays do not say. Guests may not ask.
    pub async fn storage_usage(
        &self,
        workspace_id: &str,
    ) -> Result<Option<StorageUsage>, SyncError> {
        let mut req = self.http.get(format!(
            "{}/v1/workspaces/{workspace_id}/storage",
            self.base_url
        ));
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        let resp = req.send().await?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        parse_json_response(resp).await.map(Some)
    }

    /// Deletes a message, or a whole channel, from the relay with `deletion`, and then its files.
    /// The relay cannot see which files belong to a message, so call this before deleting the
    /// message on this device. Files that could not be deleted expire on their own.
    pub async fn delete_with_files<T>(
        &self,
        engine: &RdioEngine,
        channel_id: &str,
        message_id: Option<&str>,
        deletion: impl Future<Output = Result<T, SyncError>>,
    ) -> Result<T, SyncError> {
        // Listed first: once the relay announces the deletion, this device forgets the message.
        let blobs = engine
            .store()
            .list_blobs_only_in(engine.workspace_id(), channel_id, message_id)
            .unwrap_or_default();
        let deleted = deletion.await?;
        let _ = self
            .delete_blobs(engine.workspace_id(), blobs.into_iter().collect())
            .await;
        Ok(deleted)
    }

    /// Tries every batch, and returns the first failure.
    pub(super) async fn delete_blobs(
        &self,
        workspace_id: &str,
        blob_ids: Vec<String>,
    ) -> Result<(), SyncError> {
        let mut result = Ok(());
        for batch in blob_ids.chunks(MAX_BLOBS_PER_DELETION) {
            result = result.and(self.delete_batch(workspace_id, batch.to_vec()).await);
        }
        result
    }

    async fn delete_batch(
        &self,
        workspace_id: &str,
        blob_ids: Vec<String>,
    ) -> Result<(), SyncError> {
        let mut req = self
            .http
            .post(format!(
                "{}/v1/workspaces/{workspace_id}/blobs/delete",
                self.base_url
            ))
            .json(&DeleteBlobsRequest { blob_ids });
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        parse_json_response::<serde_json::Value>(req.send().await?)
            .await
            .map(|_| ())
    }
}

/// Whether the relay certainly did not store the message it was sent. After a lost connection, a
/// server error or a conflict, it may have.
pub(super) fn is_definite_refusal(error: &SyncError) -> bool {
    matches!(
        error,
        SyncError::MessageDeleted
            | SyncError::KeyReplaced
            | SyncError::MessagesFull
            | SyncError::RelayStatus {
                status: 400 | 401 | 403 | 404 | 413 | 415 | 422,
                ..
            }
    )
}

#[derive(Deserialize)]
struct Refusal {
    code: String,
    used_bytes: Option<i64>,
    limit_bytes: Option<i64>,
}

/// Recognizes the relay's answer to an upload that does not fit.
pub(super) fn recognize_storage_full(error: SyncError) -> SyncError {
    let SyncError::RelayStatus { body, .. } = &error else {
        return error;
    };
    match serde_json::from_str::<Refusal>(body) {
        Ok(refusal) if refusal.code == STORAGE_FULL => SyncError::StorageFull {
            used_and_limit: refusal.used_bytes.zip(refusal.limit_bytes),
        },
        _ => error,
    }
}

pub(super) fn storage_full_message(used_and_limit: Option<(i64, i64)>) -> String {
    let amounts = used_and_limit.map_or_else(String::new, |(used, limit)| {
        format!(": {} of {} used", format_bytes(used), format_bytes(limit))
    });
    format!("This workspace is full{amounts}. Delete some files or wait for older ones to expire.")
}

/// Rounds down, so that a workspace with a little room left never looks completely full.
fn format_bytes(bytes: i64) -> String {
    const UNITS: [(i64, &str); 4] = [
        (1_000_000_000_000, "TB"),
        (1_000_000_000, "GB"),
        (1_000_000, "MB"),
        (1_000, "KB"),
    ];
    let Some((size, unit)) = UNITS.into_iter().find(|(size, _)| bytes >= *size) else {
        return format!("{bytes} B");
    };
    match (bytes / size, bytes % size / (size / 10)) {
        (whole, 0) => format!("{whole} {unit}"),
        (whole, tenths) => format!("{whole}.{tenths} {unit}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(body: &str) -> SyncError {
        recognize_storage_full(SyncError::RelayStatus {
            status: 507,
            body: body.to_owned(),
        })
    }

    #[test]
    fn a_full_workspace_is_explained_in_plain_words() {
        let member = r#"{"error":"e","code":"storage_full","used_bytes":990000000,"limit_bytes":1000000000}"#;
        assert_eq!(
            refused(member).to_string(),
            "This workspace is full: 990 MB of 1 GB used. \
             Delete some files or wait for older ones to expire."
        );
        assert_eq!(
            refused(r#"{"error":"e","code":"storage_full"}"#).to_string(),
            "This workspace is full. Delete some files or wait for older ones to expire."
        );
    }

    #[test]
    fn other_errors_stay_as_they_are() {
        for body in ["<html>", r#"{"error":"e"}"#, r#"{"code":"other"}"#] {
            assert!(matches!(
                refused(body),
                SyncError::RelayStatus { status: 507, .. }
            ));
        }
    }

    #[test]
    fn sizes_are_short_and_rounded_down() {
        for (bytes, text) in [
            (0, "0 B"),
            (999, "999 B"),
            (1_500, "1.5 KB"),
            (999_999_999, "999.9 MB"),
            (1_000_000_000, "1 GB"),
            (2_340_000_000_000, "2.3 TB"),
        ] {
            assert_eq!(format_bytes(bytes), text);
        }
    }
}
