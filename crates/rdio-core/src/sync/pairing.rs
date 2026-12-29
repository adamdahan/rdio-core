//! Carries a new device's request for the workspace key, and the answer to it.

use rdio_protocol::{
    PairingState, PairingStatus, RelayPairingBundle, RelayPairingRequest, SubmitPairingBundle,
    SubmitPairingRequest,
};
use reqwest::{RequestBuilder, StatusCode};
use serde::Deserialize;

use super::{parse_json_response, RelayClient, SyncError};

#[derive(Deserialize)]
struct PairingRequestsResponse {
    requests: Vec<RelayPairingRequest>,
}

impl RelayClient {
    pub async fn submit_pairing_request(
        &self,
        workspace_id: &str,
        body: &SubmitPairingRequest,
    ) -> Result<RelayPairingRequest, SyncError> {
        let req = self.http.post(self.pairing_url(workspace_id, "requests"));
        parse_json_response(self.signed_in(req.json(body)).send().await?).await
    }

    pub async fn list_pairing_requests(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<RelayPairingRequest>, SyncError> {
        let req = self.http.get(self.pairing_url(workspace_id, "requests"));
        let parsed: PairingRequestsResponse =
            parse_json_response(self.signed_in(req).send().await?).await?;
        Ok(parsed.requests)
    }

    /// Withdraws this account's request for `device_id`, if there is one. Older relays keep it.
    pub async fn cancel_pairing_request(
        &self,
        workspace_id: &str,
        device_id: &str,
    ) -> Result<(), SyncError> {
        let url = self.pairing_url(workspace_id, &format!("requests/{device_id}"));
        let resp = self.signed_in(self.http.delete(url)).send().await?;
        if resp.status().is_success() || resp.status() == StatusCode::NOT_FOUND {
            return Ok(());
        }
        Err(SyncError::RelayStatus {
            status: resp.status().as_u16(),
            body: resp.text().await.unwrap_or_default(),
        })
    }

    /// Declines a waiting device. Returns how its request stands now, or `None` if this relay is
    /// too old to be told.
    pub async fn decline_pairing_request(
        &self,
        workspace_id: &str,
        device_id: &str,
    ) -> Result<Option<PairingState>, SyncError> {
        let url = self.pairing_url(workspace_id, &format!("requests/{device_id}/decline"));
        let resp = self.signed_in(self.http.post(url)).send().await?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let status: PairingStatus = parse_json_response(resp).await?;
        Ok(Some(status.state))
    }

    /// Fails with [`SyncError::PairingRequestClosed`] if the device is not waiting anymore.
    pub async fn submit_pairing_bundle(
        &self,
        workspace_id: &str,
        body: &SubmitPairingBundle,
    ) -> Result<RelayPairingBundle, SyncError> {
        let req = self.http.post(self.pairing_url(workspace_id, "bundles"));
        let resp = self.signed_in(req.json(body)).send().await?;
        if resp.status() == StatusCode::GONE {
            return Err(SyncError::PairingRequestClosed);
        }
        parse_json_response(resp).await
    }

    /// Fetches the answer to this device's request. Status 404 means that there is none yet.
    ///
    /// Fails with [`SyncError::PairingDeclined`] or [`SyncError::PairingExpired`] once there will
    /// be none. Older relays never say so.
    pub async fn get_pairing_bundle(
        &self,
        workspace_id: &str,
        requester_device_id: &str,
    ) -> Result<RelayPairingBundle, SyncError> {
        let url = self.pairing_url(workspace_id, &format!("bundles/{requester_device_id}"));
        let resp = self.signed_in(self.http.get(url)).send().await?;
        if resp.status() == StatusCode::GONE {
            return Err(match resp.json::<PairingStatus>().await?.state {
                PairingState::Declined => SyncError::PairingDeclined,
                _ => SyncError::PairingExpired,
            });
        }
        parse_json_response(resp).await
    }

    fn pairing_url(&self, workspace_id: &str, path: &str) -> String {
        format!(
            "{}/v1/workspaces/{workspace_id}/pairing/{path}",
            self.base_url
        )
    }

    fn signed_in(&self, req: RequestBuilder) -> RequestBuilder {
        match self.auth_header() {
            Some(auth) => req.header("Authorization", auth),
            None => req,
        }
    }
}
