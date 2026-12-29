//! Deletes the signed-in account, and then what this device has of it.
//!
//! Nothing on this device is touched before the relay has confirmed: only [`delete_account`] makes
//! an [`AccountGone`], and only that can forget anything.

use std::{collections::BTreeSet, path::Path};

use rdio_protocol::{
    AccountDeletionOptions, OwnershipProof, SocialProvider, StartSocialSignInRequest,
    APPLE_NOT_DISCONNECTED, NOT_THE_OWNER, NO_PASSWORD_SET, SIGN_IN_EXPIRED, WRONG_PASSWORD,
};
use serde::Deserialize;
use thiserror::Error;

use crate::{
    kept_files::KeptFiles,
    store::{LocalStore, StoreError},
    sync::{RelayClient, SyncError},
    vault::{FileKeyVault, SavedSession, VaultError},
};

#[derive(Debug, Error)]
pub enum DeleteAccountError {
    #[error("this relay cannot delete accounts yet; it needs an update first")]
    NotSupported,
    #[error("you are signed out here, so nothing was deleted; if you just deleted your account, it is gone")]
    SessionEnded,
    #[error("wrong password; nothing was deleted")]
    WrongPassword,
    #[error("this account has no password; sign in with Google or Apple again to delete it")]
    NoPassword,
    #[error("that sign-in has expired; start again")]
    SignInExpired,
    #[error("somebody else signed in, who does not own this account; nothing was deleted")]
    NotTheOwner,
    #[error("Apple did not confirm that rdio was disconnected; nothing was deleted, so try again")]
    AppleNotDisconnected,
    #[error("too many attempts; try again in a few minutes")]
    TooManyAttempts,
    /// The answer got lost. Trying again gives [`Self::SessionEnded`] if the account is gone.
    #[error(
        "the relay did not confirm, so your account may or may not be deleted; \
         nothing on this device was, so try again"
    )]
    Unconfirmed,
    #[error(transparent)]
    Sync(SyncError),
}

impl From<SyncError> for DeleteAccountError {
    fn from(error: SyncError) -> Self {
        #[derive(Default, Deserialize)]
        struct Refusal {
            code: String,
        }
        let SyncError::RelayStatus { status, body } = &error else {
            return Self::Sync(error);
        };
        let refusal: Refusal = serde_json::from_str(body).unwrap_or_default();
        match (status, refusal.code.as_str()) {
            (_, WRONG_PASSWORD) => Self::WrongPassword,
            (_, NO_PASSWORD_SET) => Self::NoPassword,
            (_, SIGN_IN_EXPIRED) => Self::SignInExpired,
            (_, NOT_THE_OWNER) => Self::NotTheOwner,
            (_, APPLE_NOT_DISCONNECTED) => Self::AppleNotDisconnected,
            (401, _) => Self::SessionEnded,
            // None of these requests names anything else that could be missing.
            (404 | 405, _) => Self::NotSupported,
            (429, _) => Self::TooManyAttempts,
            _ => Self::Sync(error),
        }
    }
}

/// How the person can prove that the account is theirs.
pub async fn deletion_options(
    relay: &RelayClient,
) -> Result<AccountDeletionOptions, DeleteAccountError> {
    Ok(relay.account_deletion_options().await?)
}

/// Starts the sign-in that proves it on a phone, and returns the page to open there. On computers,
/// use [`BrowserSignIn::start_deletion`](crate::browser_sign_in::BrowserSignIn::start_deletion).
pub async fn start_sign_in(
    relay: &RelayClient,
    provider: SocialProvider,
    code_challenge: String,
) -> Result<String, DeleteAccountError> {
    let request = StartSocialSignInRequest {
        provider,
        code_challenge,
        loopback_port: None,
    };
    Ok(relay.start_deletion_sign_in(&request).await?.authorize_url)
}

/// Deletes the account on the relay. What is left to do then is [`AccountGone::forget`].
pub async fn delete_account(
    relay: &RelayClient,
    proof: OwnershipProof,
) -> Result<AccountGone, DeleteAccountError> {
    // Asked first, because afterwards nobody knows.
    let workspaces = relay.list_workspaces().await?;
    let deleted = relay.delete_account(proof).await.map_err(|error| {
        let may_have_worked = match &error {
            SyncError::Http(e) => !e.is_connect(),
            SyncError::RelayStatus { status, .. } => *status >= 500,
            _ => false,
        };
        match DeleteAccountError::from(error) {
            DeleteAccountError::Sync(_) if may_have_worked => DeleteAccountError::Unconfirmed,
            error => error,
        }
    })?;
    Ok(AccountGone {
        workspace_ids: workspaces.into_iter().map(|w| w.workspace_id).collect(),
        apple_still_connected: deleted.apple_still_connected,
    })
}

/// Proof that the relay has deleted an account.
#[derive(Debug)]
#[must_use = "this device still has the account's session, keys and messages"]
pub struct AccountGone {
    workspace_ids: Vec<String>,
    /// Apple still lists rdio among the apps the person signs in to. They can remove it there.
    pub apple_still_connected: bool,
}

/// The account is deleted, but some of it is still on this device.
#[derive(Debug, Error)]
pub enum ForgetError {
    #[error("could not remove the keys: {0}")]
    Vault(#[from] VaultError),
    #[error("could not remove the messages and files: {0}")]
    Store(#[from] StoreError),
}

impl AccountGone {
    /// The workspaces that the account could open: its own, which went with it, and those of the
    /// people who shared a channel with it.
    pub fn workspace_ids(&self) -> &[String] {
        &self.workspace_ids
    }

    /// Removes everything this device has of the account that was deleted with `session`: the
    /// session, this device's identity, and the keys, messages and files of every workspace the
    /// account could open. Nobody can open them without the account.
    ///
    /// Goes on after a failure, and returns the first one.
    pub fn forget(
        &self,
        session: &SavedSession,
        vault: &FileKeyVault,
        data_dir: &Path,
        files: Option<&KeptFiles>,
    ) -> Result<(), ForgetError> {
        // The relay does not list a workspace whose owner deleted it while this device showed it.
        let known = [
            Some(&session.workspace_id),
            session.home_workspace_id.as_ref(),
        ];
        let known = known.into_iter().flatten();
        let workspace_ids: BTreeSet<&String> = self.workspace_ids.iter().chain(known).collect();
        let mut result = vault
            .forget_account(&workspace_ids)
            .map_err(ForgetError::from);
        for workspace_id in workspace_ids {
            let deleted = LocalStore::delete_workspace(data_dir, files, workspace_id);
            result = result.and(deleted.map_err(ForgetError::from));
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_are_recognized_by_their_code_first() {
        let answer = |status, body: &str| {
            DeleteAccountError::from(SyncError::RelayStatus {
                status,
                body: body.into(),
            })
        };
        assert!(matches!(
            answer(502, r#"{"error":"","code":"apple_not_disconnected"}"#),
            DeleteAccountError::AppleNotDisconnected
        ));
        assert!(matches!(
            answer(401, r#"{"error":"invalid session token"}"#),
            DeleteAccountError::SessionEnded
        ));
        assert!(matches!(answer(404, ""), DeleteAccountError::NotSupported));
        assert!(matches!(answer(500, "<html>"), DeleteAccountError::Sync(_)));
    }
}
