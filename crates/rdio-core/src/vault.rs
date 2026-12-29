use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs,
    path::{Path, PathBuf},
};

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rdio_crypto::{ChannelKey, DeviceIdentity, DevicePublicIdentity, WorkspaceRootKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroize;

use crate::workspace_keys::{FormerKey, WorkspaceKeys};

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
    /// The account's own workspace, also while another one is open. Sessions saved by older
    /// versions lack it, which `home_workspace` makes up for.
    #[serde(default)]
    pub home_workspace_id: Option<String>,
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
struct StoredFormerKey {
    epoch: u32,
    key_b64: String,
    last_seq_id: i64,
}

#[derive(Clone, Serialize, Deserialize)]
struct StoredPeerIdentity {
    device_id: String,
    ed25519_public_b64: String,
    x25519_public_b64: String,
    label: String,
}

#[derive(Serialize, Deserialize)]
struct VaultFileData {
    version: u8,
    ed25519_secret_b64: Option<String>,
    x25519_secret_b64: Option<String>,
    #[serde(default)]
    workspace_keys_b64: HashMap<String, String>,
    /// Which one each of the above is. Absent for the first, which is all that older versions know.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    workspace_key_epochs: HashMap<String, u32>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    former_workspace_keys: HashMap<String, Vec<StoredFormerKey>>,
    #[serde(default)]
    channel_keys_b64: HashMap<String, String>,
    /// Safety-Number-verified inviter keys for shared channels joined as a guest, pinned at join
    /// time so rotated channel keys are only ever accepted from the exact device that invited us.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    channel_inviters: HashMap<String, StoredPeerIdentity>,
    /// Who let this device in to each workspace that is not its own.
    #[serde(default)]
    workspace_hosts: HashMap<String, String>,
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
            workspace_key_epochs: HashMap::new(),
            former_workspace_keys: HashMap::new(),
            channel_keys_b64: HashMap::new(),
            channel_inviters: HashMap::new(),
            workspace_hosts: HashMap::new(),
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

    /// Remembers the name of who invited this device to `workspace_id`, to tell workspaces apart.
    pub fn save_workspace_host(&self, workspace_id: &str, host: &str) -> Result<(), VaultError> {
        let mut data = self.read_file()?;
        data.workspace_hosts
            .insert(workspace_id.to_owned(), host.to_owned());
        self.write_file(&data)
    }

    pub fn load_workspace_host(&self, workspace_id: &str) -> Result<Option<String>, VaultError> {
        Ok(self.read_file()?.workspace_hosts.remove(workspace_id))
    }

    /// Saves the current key and the former ones together, so that none can be lost in between.
    pub fn save_workspace_keys(
        &self,
        workspace_id: &str,
        keys: &WorkspaceKeys,
    ) -> Result<(), VaultError> {
        let mut data = self.read_file()?;
        let former = keys
            .former()
            .iter()
            .map(|(epoch, former)| StoredFormerKey {
                epoch: *epoch,
                key_b64: B64.encode(former.key.as_bytes()),
                last_seq_id: former.last_seq_id,
            })
            .collect();
        let workspace_id = workspace_id.to_owned();
        data.workspace_keys_b64
            .insert(workspace_id.clone(), B64.encode(keys.current().as_bytes()));
        data.workspace_key_epochs
            .insert(workspace_id.clone(), keys.epoch());
        data.former_workspace_keys.insert(workspace_id, former);
        self.write_file(&data)
    }

    pub fn load_workspace_keys(
        &self,
        workspace_id: &str,
    ) -> Result<Option<WorkspaceKeys>, VaultError> {
        let data = self.read_file()?;
        let Some(current) = data.workspace_keys_b64.get(workspace_id) else {
            return Ok(None);
        };
        let epoch = data.workspace_key_epochs.get(workspace_id);
        let former = data
            .former_workspace_keys
            .get(workspace_id)
            .into_iter()
            .flatten()
            .map(|stored| {
                let former = FormerKey {
                    key: decode_root_key(&stored.key_b64)?,
                    last_seq_id: stored.last_seq_id,
                };
                Ok((stored.epoch, former))
            })
            .collect::<Result<BTreeMap<_, _>, VaultError>>()?;
        let keys = WorkspaceKeys::new(epoch.copied().unwrap_or(0), decode_root_key(current)?);
        Ok(Some(keys.with_former(former)))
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
        data.channel_inviters
            .remove(&format!("{workspace_id}:{channel_id}"));
        self.write_file(&data)?;
        Ok(())
    }

    /// Pins the Safety-Number-verified inviter identity for a shared channel joined as a guest.
    pub fn save_channel_inviter(
        &self,
        workspace_id: &str,
        channel_id: &str,
        inviter: &DevicePublicIdentity,
        label: &str,
    ) -> Result<(), VaultError> {
        let mut data = self.read_file()?;
        data.channel_inviters.insert(
            format!("{workspace_id}:{channel_id}"),
            StoredPeerIdentity {
                device_id: inviter.device_id.clone(),
                ed25519_public_b64: B64.encode(inviter.ed25519_public),
                x25519_public_b64: B64.encode(inviter.x25519_public),
                label: label.to_owned(),
            },
        );
        self.write_file(&data)
    }

    /// Loads the locally pinned inviter identity for `(workspace_id, channel_id)`, if any.
    pub fn load_channel_inviter(
        &self,
        workspace_id: &str,
        channel_id: &str,
    ) -> Result<Option<(DevicePublicIdentity, String)>, VaultError> {
        let data = self.read_file()?;
        let Some(stored) = data
            .channel_inviters
            .get(&format!("{workspace_id}:{channel_id}"))
        else {
            return Ok(None);
        };
        let ed25519_public: [u8; 32] = B64
            .decode(&stored.ed25519_public_b64)
            .map_err(|e| VaultError::InvalidKey(e.to_string()))?
            .try_into()
            .map_err(|_| VaultError::InvalidKey("inviter ed25519 key must be 32 bytes".into()))?;
        let x25519_public: [u8; 32] = B64
            .decode(&stored.x25519_public_b64)
            .map_err(|e| VaultError::InvalidKey(e.to_string()))?
            .try_into()
            .map_err(|_| VaultError::InvalidKey("inviter x25519 key must be 32 bytes".into()))?;
        Ok(Some((
            DevicePublicIdentity {
                device_id: stored.device_id.clone(),
                ed25519_public,
                x25519_public,
            },
            stored.label.clone(),
        )))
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

    /// Forgets the session, the keys of the account's workspaces, and this device's identity, so
    /// that nobody can tell that a later account is used on the same device. Another account that
    /// signs in here again is simply a new device to its workspace, whose key stays.
    pub(crate) fn forget_account(
        &self,
        workspace_ids: &BTreeSet<&String>,
    ) -> Result<(), VaultError> {
        let mut data = self.read_file()?;
        data.session = None;
        data.ed25519_secret_b64 = None;
        data.x25519_secret_b64 = None;
        for workspace_id in workspace_ids {
            data.workspace_keys_b64.remove(*workspace_id);
            data.workspace_key_epochs.remove(*workspace_id);
            data.former_workspace_keys.remove(*workspace_id);
            data.workspace_hosts.remove(*workspace_id);
            let prefix = format!("{workspace_id}:");
            data.channel_keys_b64
                .retain(|name, _| !name.starts_with(&prefix));
            data.channel_inviters
                .retain(|name, _| !name.starts_with(&prefix));
        }
        self.write_file(&data)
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
        // This is a workspace's first key. Whatever was here belonged to another one.
        data.workspace_key_epochs.remove(workspace_id);
        data.former_workspace_keys.remove(workspace_id);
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
        decode_root_key(b64).map(Some)
    }
}

fn decode_root_key(b64: &str) -> Result<WorkspaceRootKey, VaultError> {
    let mut bytes = B64
        .decode(b64)
        .map_err(|e| VaultError::InvalidKey(e.to_string()))?;
    let arr: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| VaultError::InvalidKey("workspace key must be 32 bytes".into()))?;
    bytes.zeroize();
    Ok(WorkspaceRootKey::from_bytes(arr))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use uuid::Uuid;

    use super::*;

    fn temp_vault() -> FileKeyVault {
        FileKeyVault::new(std::env::temp_dir().join(format!("rdio-vault-{}.json", Uuid::now_v7())))
    }

    #[test]
    fn replaced_keys_are_kept_with_the_message_they_end_at() {
        let vault = temp_vault();
        assert!(vault.load_workspace_keys("ws").unwrap().is_none());
        let first = WorkspaceRootKey::generate();
        vault.save_workspace_key("ws", &first).unwrap();
        let mut keys = vault.load_workspace_keys("ws").unwrap().unwrap();
        assert_eq!(keys.epoch(), 0);

        keys.replace(1, WorkspaceRootKey::generate(), 10).unwrap();
        vault.save_workspace_keys("ws", &keys).unwrap();
        let loaded = vault.load_workspace_keys("ws").unwrap().unwrap();
        assert_eq!(loaded.epoch(), 1);
        assert_eq!(loaded.current().as_bytes(), keys.current().as_bytes());
        assert_eq!(loaded.root(0).unwrap().as_bytes(), first.as_bytes());
        assert!(loaded.check(0, 10).is_ok());
        assert!(loaded.check(0, 11).is_err());
        let current = vault.load_workspace_key("ws").unwrap().unwrap();
        assert_eq!(current.as_bytes(), keys.current().as_bytes());
    }

    #[test]
    fn forgetting_an_account_forgets_its_former_keys() {
        let vault = temp_vault();
        let mut keys = WorkspaceKeys::new(0, WorkspaceRootKey::generate());
        keys.replace(1, WorkspaceRootKey::generate(), 10).unwrap();
        vault.save_workspace_keys("ws", &keys).unwrap();
        vault
            .forget_account(&BTreeSet::from([&"ws".to_owned()]))
            .unwrap();
        assert!(vault.load_workspace_keys("ws").unwrap().is_none());
        let saved = fs::read_to_string(vault.path()).unwrap();
        assert!(!saved.contains("\"ws\""), "{saved}");
    }

    #[test]
    fn channel_inviter_pinning_round_trips_and_cleans_up() {
        let vault = temp_vault();
        let inviter = DeviceIdentity::generate().public_identity();
        vault
            .save_channel_inviter("ws-1", "shared", &inviter, "Adams-Mac")
            .unwrap();
        let (loaded, label) = vault
            .load_channel_inviter("ws-1", "shared")
            .unwrap()
            .unwrap();
        assert_eq!(loaded, inviter);
        assert_eq!(label, "Adams-Mac");

        vault
            .forget_account(&BTreeSet::from([&"ws-1".to_owned()]))
            .unwrap();
        assert!(vault
            .load_channel_inviter("ws-1", "shared")
            .unwrap()
            .is_none());
    }
}
