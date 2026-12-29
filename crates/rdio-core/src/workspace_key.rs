//! Rules for when a device may create a `WorkspaceRootKey` and when it must obtain one by pairing.

use rdio_crypto::WorkspaceRootKey;
use thiserror::Error;

use crate::vault::{FileKeyVault, KeyVault, VaultError};

#[derive(Debug, Error)]
pub enum WorkspaceKeyError {
    #[error(
        "this device does not have the key for this workspace; pair it with a device that does"
    )]
    PairingRequired,
    #[error("vault error: {0}")]
    Vault(#[from] VaultError),
}

/// Creates and stores the key for a workspace that this device has just created.
pub fn create_workspace_key(
    vault: &impl KeyVault,
    workspace_id: &str,
) -> Result<WorkspaceRootKey, WorkspaceKeyError> {
    let key = WorkspaceRootKey::generate();
    vault.save_workspace_key(workspace_id, &key)?;
    Ok(key)
}

/// Loads the key for a workspace that already exists.
///
/// Never generates a replacement: a fresh key could not decrypt the workspace's history, and
/// other devices could not decrypt anything sent with it.
pub fn require_workspace_key(
    vault: &impl KeyVault,
    workspace_id: &str,
) -> Result<WorkspaceRootKey, WorkspaceKeyError> {
    vault
        .load_workspace_key(workspace_id)?
        .ok_or(WorkspaceKeyError::PairingRequired)
}

/// Loads the key needed to open a saved session.
///
/// A guest invited to individual channels holds only those `ChannelKey`s. The engine still needs
/// a root key, so guests get a random one that is never stored.
pub fn session_workspace_key(
    vault: &FileKeyVault,
    workspace_id: &str,
) -> Result<WorkspaceRootKey, WorkspaceKeyError> {
    match require_workspace_key(vault, workspace_id) {
        Err(WorkspaceKeyError::PairingRequired)
            if !vault.load_channel_keys(workspace_id)?.is_empty() =>
        {
            Ok(WorkspaceRootKey::generate())
        }
        result => result,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use rdio_crypto::ChannelKey;
    use uuid::Uuid;

    use super::*;

    const WORKSPACE: &str = "ws-test";

    fn temp_vault() -> FileKeyVault {
        FileKeyVault::new(
            std::env::temp_dir().join(format!("rdio-workspace-key-{}.json", Uuid::now_v7())),
        )
    }

    #[test]
    fn created_key_is_stored() {
        let vault = temp_vault();
        let created = create_workspace_key(&vault, WORKSPACE).unwrap();
        let loaded = require_workspace_key(&vault, WORKSPACE).unwrap();
        assert_eq!(created.as_bytes(), loaded.as_bytes());
    }

    #[test]
    fn missing_key_requires_pairing_and_leaves_the_vault_empty() {
        let vault = temp_vault();
        assert!(matches!(
            require_workspace_key(&vault, WORKSPACE),
            Err(WorkspaceKeyError::PairingRequired)
        ));
        assert!(matches!(
            session_workspace_key(&vault, WORKSPACE),
            Err(WorkspaceKeyError::PairingRequired)
        ));
        assert!(vault.load_workspace_key(WORKSPACE).unwrap().is_none());
    }

    #[test]
    fn channel_guest_opens_a_session_without_storing_a_workspace_key() {
        let vault = temp_vault();
        vault
            .save_channel_key(WORKSPACE, "shared", 0, &ChannelKey::generate())
            .unwrap();
        assert!(session_workspace_key(&vault, WORKSPACE).is_ok());
        assert!(vault.load_workspace_key(WORKSPACE).unwrap().is_none());
    }
}
