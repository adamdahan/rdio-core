use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
};

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rdio_crypto::{ChannelKey, DeviceIdentity, WorkspaceRootKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroize;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid key material in vault: {0}")]
    InvalidKey(String),
}

/// Persisted relay connection session metadata (kept in `0o600` vault file).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedSession {
    pub relay_url: String,
    pub email: String,
    pub access_token: String,
    pub workspace_id: String,
    pub workspace_name: String,
    pub device_label: String,
}

/// Abstract secret storage boundary (implemented by `FileKeyVault` for headless Linux/macOS
/// and replaceable with OS Keychain / Secure Enclave in the Tauri desktop shell).
pub trait KeyVault {
    fn load_or_create_identity(&self) -> Result<DeviceIdentity, VaultError>;
    fn save_workspace_key(
        &self,
        workspace_id: &str,
        key: &WorkspaceRootKey,
    ) -> Result<(), VaultError>;
    fn load_workspace_key(
        &self,
        workspace_id: &str,
    ) -> Result<Option<WorkspaceRootKey>, VaultError>;
}

#[derive(Serialize, Deserialize)]
struct VaultFileData {
    version: u8,
    ed25519_secret_b64: Option<String>,
    x25519_secret_b64: Option<String>,
    #[serde(default)]
    workspace_keys_b64: HashMap<String, String>,
    #[serde(default)]
    channel_keys_b64: HashMap<String, String>,
    #[serde(default)]
    session: Option<SavedSession>,
}

impl Default for VaultFileData {
    fn default() -> Self {
        Self {
            version: 2,
            ed25519_secret_b64: None,
            x25519_secret_b64: None,
            workspace_keys_b64: HashMap::new(),
            channel_keys_b64: HashMap::new(),
            session: None,
        }
    }
}

/// Hardened local file key vault (`0o600` owner-only permissions on Unix, atomic rename writes).
#[derive(Clone, Debug)]
pub struct FileKeyVault {
    path: PathBuf,
}

impl FileKeyVault {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn save_channel_key(
        &self,
        workspace_id: &str,
        channel_id: &str,
        epoch: u32,
        key: &ChannelKey,
    ) -> Result<(), VaultError> {
        let mut data = self.read_file()?;
        let map_key = format!("{workspace_id}:{channel_id}:{epoch}");
        data.channel_keys_b64
            .insert(map_key, B64.encode(key.as_bytes()));
        self.write_file(&data)?;
        Ok(())
    }

    pub fn delete_channel_key(
        &self,
        workspace_id: &str,
        channel_id: &str,
    ) -> Result<(), VaultError> {
        let mut data = self.read_file()?;
        let prefix = format!("{workspace_id}:{channel_id}:");
        data.channel_keys_b64.retain(|k, _| !k.starts_with(&prefix));
        self.write_file(&data)?;
        Ok(())
    }

    pub fn load_channel_keys(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<(String, u32, ChannelKey)>, VaultError> {
        let data = self.read_file()?;
        let prefix = format!("{workspace_id}:");
        let mut out = Vec::new();
        for (k, b64) in &data.channel_keys_b64 {
            let Some(rest) = k.strip_prefix(&prefix) else {
                continue;
            };
            let Some((ch, epoch_str)) = rest.rsplit_once(':') else {
                continue;
            };
            let Ok(epoch) = epoch_str.parse::<u32>() else {
                continue;
            };
            let mut bytes = B64
                .decode(b64)
                .map_err(|e| VaultError::InvalidKey(e.to_string()))?;
            let arr: [u8; 32] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| VaultError::InvalidKey("channel key must be 32 bytes".into()))?;
            bytes.zeroize();
            out.push((ch.to_owned(), epoch, ChannelKey::from_bytes(arr)));
        }
        Ok(out)
    }

    pub fn save_session(&self, session: &SavedSession) -> Result<(), VaultError> {
        let mut data = self.read_file()?;
        data.session = Some(session.clone());
        self.write_file(&data)?;
        Ok(())
    }

    pub fn load_session(&self) -> Result<Option<SavedSession>, VaultError> {
        let data = self.read_file()?;
        Ok(data.session)
    }

    pub fn clear_session(&self) -> Result<(), VaultError> {
        let mut data = self.read_file()?;
        data.session = None;
        self.write_file(&data)?;
        Ok(())
    }

    fn read_file(&self) -> Result<VaultFileData, VaultError> {
        if !self.path.exists() {
            return Ok(VaultFileData::default());
        }
        let mut raw = fs::read_to_string(&self.path)?;
        let parsed: VaultFileData = serde_json::from_str(&raw)?;
        raw.zeroize();
        Ok(parsed)
    }

    fn write_file(&self, data: &VaultFileData) -> Result<(), VaultError> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut serialized = serde_json::to_vec_pretty(data)?;
        let tmp_path = self.path.with_extension("tmp");
        fs::write(&tmp_path, &serialized)?;
        serialized.zeroize();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
        }

        fs::rename(&tmp_path, &self.path)?;
        Ok(())
    }
}

impl KeyVault for FileKeyVault {
    fn load_or_create_identity(&self) -> Result<DeviceIdentity, VaultError> {
        let mut data = self.read_file()?;
        if let (Some(ed_b64), Some(x_b64)) = (&data.ed25519_secret_b64, &data.x25519_secret_b64) {
            let mut ed_vec = B64
                .decode(ed_b64)
                .map_err(|e| VaultError::InvalidKey(e.to_string()))?;
            let mut x_vec = B64
                .decode(x_b64)
                .map_err(|e| VaultError::InvalidKey(e.to_string()))?;
            let ed_arr: [u8; 32] = ed_vec
                .as_slice()
                .try_into()
                .map_err(|_| VaultError::InvalidKey("ed25519 secret must be 32 bytes".into()))?;
            let x_arr: [u8; 32] = x_vec
                .as_slice()
                .try_into()
                .map_err(|_| VaultError::InvalidKey("x25519 secret must be 32 bytes".into()))?;
            ed_vec.zeroize();
            x_vec.zeroize();
            return Ok(DeviceIdentity::from_raw_bytes(ed_arr, x_arr));
        }

        let identity = DeviceIdentity::generate();
        let (mut ed_raw, mut x_raw) = identity.export_secret_bytes();
        data.ed25519_secret_b64 = Some(B64.encode(ed_raw));
        data.x25519_secret_b64 = Some(B64.encode(x_raw));
        ed_raw.zeroize();
        x_raw.zeroize();
        self.write_file(&data)?;
        Ok(identity)
    }

    fn save_workspace_key(
        &self,
        workspace_id: &str,
        key: &WorkspaceRootKey,
    ) -> Result<(), VaultError> {
        let mut data = self.read_file()?;
        data.workspace_keys_b64
            .insert(workspace_id.to_owned(), B64.encode(key.as_bytes()));
        self.write_file(&data)?;
        Ok(())
    }

    fn load_workspace_key(
        &self,
        workspace_id: &str,
    ) -> Result<Option<WorkspaceRootKey>, VaultError> {
        let data = self.read_file()?;
        let Some(b64) = data.workspace_keys_b64.get(workspace_id) else {
            return Ok(None);
        };
        let mut bytes = B64
            .decode(b64)
            .map_err(|e| VaultError::InvalidKey(e.to_string()))?;
        let arr: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| VaultError::InvalidKey("workspace key must be 32 bytes".into()))?;
        bytes.zeroize();
        Ok(Some(WorkspaceRootKey::from_bytes(arr)))
    }
}
