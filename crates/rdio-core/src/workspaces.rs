//! Lists the workspaces of a signed-in account, switches this device between them, and opens them.

use std::path::Path;

use rdio_crypto::WorkspaceRootKey;
use rdio_protocol::{DeviceKind, WorkspaceSummary};
use serde::Serialize;
use thiserror::Error;

use crate::{
    engine::{EngineError, RdioEngine},
    mcp::OpenWorkspace,
    sign_in::{finish, SignInError, SignedIn},
    store::{LocalStore, StoreError},
    sync::{RelayClient, SyncError},
    vault::{FileKeyVault, KeyVault, SavedSession, VaultError},
    workspace_key::{require_workspace_key, WorkspaceKeyError},
};

#[derive(Debug, Error)]
pub enum SwitchError {
    #[error("this account is not in that workspace")]
    NotAMember,
    #[error("this device does not have the key for that workspace")]
    NoKey,
    #[error(transparent)]
    Sync(#[from] SyncError),
    #[error(transparent)]
    SignIn(#[from] SignInError),
    #[error(transparent)]
    Vault(#[from] VaultError),
}

#[derive(Debug, Error)]
pub enum OpenError {
    #[error(transparent)]
    Key(#[from] WorkspaceKeyError),
    #[error(transparent)]
    Vault(#[from] VaultError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Engine(#[from] EngineError),
}

/// A workspace that the account can use.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AccountWorkspace {
    pub workspace_id: String,
    pub name: String,
    /// The only channel that is shared with the account, when it is somebody else's workspace.
    pub channel: Option<String>,
    /// Who shared that channel, as they were called when this device joined.
    pub host: Option<String>,
    pub is_current: bool,
    /// The account's own workspace, which unlabelled agents belong to.
    pub is_home: bool,
    /// False when this device lacks the key, so it cannot be switched to.
    pub has_key: bool,
}

/// Lists the workspaces of the account that `session` is signed in to.
pub async fn list_workspaces(
    vault: &FileKeyVault,
    session: &SavedSession,
) -> Result<Vec<AccountWorkspace>, SwitchError> {
    let home = home_workspace(vault, session)?;
    let workspaces = session_relay(session).list_workspaces().await?;
    workspaces
        .into_iter()
        .map(|workspace| {
            Ok(AccountWorkspace {
                has_key: has_key(vault, &workspace)?,
                host: vault.load_workspace_host(&workspace.workspace_id)?,
                is_current: workspace.workspace_id == session.workspace_id,
                is_home: home.as_ref() == Some(&workspace.workspace_id),
                workspace_id: workspace.workspace_id,
                name: workspace.name,
                channel: workspace.channel_scope,
            })
        })
        .collect()
}

/// Opens another workspace of the same account, whose key this device must have.
pub async fn switch_workspace(
    vault: &FileKeyVault,
    session: &SavedSession,
    workspace_id: &str,
) -> Result<SignedIn, SwitchError> {
    let relay = session_relay(session);
    let workspace = find_workspace(&relay, workspace_id)
        .await?
        .ok_or(SwitchError::NotAMember)?;
    if !has_key(vault, &workspace)? {
        return Err(SwitchError::NoKey);
    }
    // The device may go by another name there, which switching must not change.
    let device_id = vault.load_or_create_identity()?.device_id();
    let device_label = relay
        .list_devices(workspace_id)
        .await?
        .into_iter()
        .find(|device| device.device_id == device_id)
        .map_or_else(|| session.device_label.clone(), |device| device.label);
    let session = SavedSession {
        workspace_name: workspace_title(&workspace),
        home_workspace_id: home_workspace(vault, session)?.or_else(|| own_workspace_id(&workspace)),
        workspace_id: workspace.workspace_id,
        device_label,
        ..session.clone()
    };
    Ok(finish(vault, relay, session, DeviceKind::Mac).await?)
}

/// Opens the workspace that `session` is for, with what this device has saved of it.
pub fn open_workspace(
    vault: &FileKeyVault,
    data_dir: &Path,
    session: &SavedSession,
    key: WorkspaceRootKey,
) -> Result<OpenWorkspace, OpenError> {
    let store = LocalStore::open_for_workspace(data_dir, &session.workspace_id)?;
    open_with_store(vault, session, key, store)
}

/// Opens the account's own workspace during a visit to the one that `session` is for. Returns `None`
/// if that is the same one, or if it is not certain which one is home.
pub fn open_home(
    vault: &FileKeyVault,
    data_dir: &Path,
    session: &SavedSession,
) -> Result<Option<OpenWorkspace>, OpenError> {
    let home = home_workspace(vault, session)?.filter(|home| *home != session.workspace_id);
    let Some(workspace_id) = home else {
        return Ok(None);
    };
    let key = require_workspace_key(vault, &workspace_id)?;
    let store = LocalStore::open_for_workspace(data_dir, &workspace_id)?;
    // The session has the name that this device goes by in the other workspace.
    let device_id = vault.load_or_create_identity()?.device_id();
    let device_label = store
        .list_peers()?
        .into_iter()
        .find(|(device, _)| device.device_id == device_id)
        .map_or_else(|| session.device_label.clone(), |(_, label)| label);
    let session = SavedSession {
        workspace_id,
        device_label,
        ..session.clone()
    };
    open_with_store(vault, &session, key, store).map(Some)
}

fn open_with_store(
    vault: &FileKeyVault,
    session: &SavedSession,
    key: WorkspaceRootKey,
    store: LocalStore,
) -> Result<OpenWorkspace, OpenError> {
    let identity = vault.load_or_create_identity()?;
    let (workspace_id, label) = (&session.workspace_id, &session.device_label);
    let engine =
        RdioEngine::new(workspace_id, 0, identity, key, store, label)?.with_saved_keys(vault)?;
    Ok(OpenWorkspace {
        engine,
        relay: Some(session_relay(session)),
        host_label: label.clone(),
        home_workspace_id: home_workspace(vault, session)?,
    })
}

/// Returns the account's own workspace, or `None` if that is not certain.
///
/// Only its members hold a workspace's root key, so an older session that does not say which one
/// is home was in its own workspace if this device has that key.
pub fn home_workspace(
    vault: &FileKeyVault,
    session: &SavedSession,
) -> Result<Option<String>, VaultError> {
    if session.home_workspace_id.is_some() {
        return Ok(session.home_workspace_id.clone());
    }
    let is_own = vault.load_workspace_key(&session.workspace_id)?.is_some();
    Ok(is_own.then(|| session.workspace_id.clone()))
}

/// Returns the id unless the account is only a guest there.
pub fn own_workspace_id(workspace: &WorkspaceSummary) -> Option<String> {
    let is_guest = workspace.channel_scope.is_some();
    (!is_guest).then(|| workspace.workspace_id.clone())
}

pub(crate) fn session_relay(session: &SavedSession) -> RelayClient {
    RelayClient::new(&session.relay_url, Some(session.access_token.clone()))
}

pub(crate) async fn find_workspace(
    relay: &RelayClient,
    workspace_id: &str,
) -> Result<Option<WorkspaceSummary>, SyncError> {
    let workspaces = relay.list_workspaces().await?;
    Ok(workspaces
        .into_iter()
        .find(|workspace| workspace.workspace_id == workspace_id))
}

/// A guest sees one channel, which says more to them than what its owner calls the workspace.
pub(crate) fn workspace_title(workspace: &WorkspaceSummary) -> String {
    match &workspace.channel_scope {
        Some(channel) => format!("#{channel}"),
        None => workspace.name.clone(),
    }
}

fn has_key(vault: &FileKeyVault, workspace: &WorkspaceSummary) -> Result<bool, VaultError> {
    let Some(shared) = &workspace.channel_scope else {
        return Ok(vault.load_workspace_key(&workspace.workspace_id)?.is_some());
    };
    let keys = vault.load_channel_keys(&workspace.workspace_id)?;
    Ok(keys.iter().any(|(channel, ..)| channel == shared))
}
