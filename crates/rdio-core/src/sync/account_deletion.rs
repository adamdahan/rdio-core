//! Asking the relay to delete the signed-in account.

use rdio_protocol::{
    AccountDeleted, AccountDeletionOptions, DeleteAccountRequest, OwnershipProof,
    StartSocialSignInRequest, StartSocialSignInResponse,
};

use super::{parse_json_response, RelayClient, SyncError};

impl RelayClient {
    pub(crate) async fn account_deletion_options(
        &self,
    ) -> Result<AccountDeletionOptions, SyncError> {
        self.ask(self.http.get(self.deletion_url(""))).await
    }

    /// Starts a sign-in that proves whose account this is, and gives no session.
    pub(crate) async fn start_deletion_sign_in(
        &self,
        request: &StartSocialSignInRequest,
    ) -> Result<StartSocialSignInResponse, SyncError> {
        self.ask(self.http.post(self.deletion_url("/sign-in")).json(request))
            .await
    }

    pub(crate) async fn delete_account(
        &self,
        proof: OwnershipProof,
    ) -> Result<AccountDeleted, SyncError> {
        let request = DeleteAccountRequest { proof };
        self.ask(self.http.post(self.deletion_url("")).json(&request))
            .await
    }

    fn deletion_url(&self, path: &str) -> String {
        format!("{}/v1/account/deletion{path}", self.base_url)
    }

    async fn ask<T: serde::de::DeserializeOwned>(
        &self,
        mut request: reqwest::RequestBuilder,
    ) -> Result<T, SyncError> {
        if let Some(auth) = self.auth_header() {
            request = request.header("Authorization", auth);
        }
        parse_json_response(request.send().await?).await
    }
}
