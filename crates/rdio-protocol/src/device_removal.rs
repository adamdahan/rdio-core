//! What the owner signs to remove a device. The relay and every device check the same bytes.

use serde::{Deserialize, Serialize};

use crate::SubmitPairingBundle;

const DOMAIN_REMOVAL: &[u8] = b"rdio-device-removal-v1\0";
const DOMAIN_REMOVAL_KEYS: &[u8] = b"rdio-device-removal-keys-v1\0";

/// How far above the last message `last_seq_id` may be. Otherwise the owner would have to sign again
/// whenever a message arrives meanwhile.
pub const MAX_SEQ_AHEAD: i64 = 200;

/// The `code` in the error body when the workspace changed after the owner signed. Read it again and
/// ask the owner once more.
pub const REMOVAL_OUTDATED: &str = "removal_outdated";

/// The former root key, encrypted under the new one, so that older messages stay readable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedRootKey {
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

/// Removes a device and replaces the workspace's key in one step.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemoveDeviceRequest {
    pub new_epoch: u32,
    pub last_seq_id: i64,
    #[serde(default)]
    pub withdrawn_owner_pubkey_b64: Option<String>,
    /// The new key for each device that stays.
    pub key_bundles: Vec<SubmitPairingBundle>,
    pub former_key: SealedRootKey,
    pub signed_at: String,
    /// The owner key that signed, and its signature over [`DeviceRemovalStatement`].
    pub owner_pubkey_b64: String,
    pub signature_b64: String,
}

impl RemoveDeviceRequest {
    /// What has to be signed. `key_bundles_sha256` is the hash of [`removal_keys_bytes`].
    #[must_use]
    pub fn statement<'a>(
        &'a self,
        workspace_id: &'a str,
        removed_device_id: &'a str,
        key_bundles_sha256: &'a [u8; 32],
    ) -> DeviceRemovalStatement<'a> {
        DeviceRemovalStatement {
            workspace_id,
            removed_device_id,
            withdrawn_owner_pubkey_b64: self.withdrawn_owner_pubkey_b64.as_deref(),
            new_epoch: self.new_epoch,
            last_seq_id: self.last_seq_id,
            key_bundles_sha256,
            signed_at_rfc3339: &self.signed_at,
        }
    }
}

/// A removal that the relay has accepted, with everything that is needed to check it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeyChange {
    pub removed_device_id: String,
    pub removal: RemoveDeviceRequest,
}

/// Everything that is sent along with a removal, to be hashed. The order of the bundles does not
/// matter.
#[must_use]
pub fn removal_keys_bytes(bundles: &[SubmitPairingBundle], former: &SealedRootKey) -> Vec<u8> {
    let mut encoded: Vec<_> = bundles.iter().map(bundle_bytes).collect();
    encoded.sort_unstable();
    let mut out = DOMAIN_REMOVAL_KEYS.to_vec();
    out.extend_from_slice(
        &u64::try_from(encoded.len())
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    for bundle in &encoded {
        push_lp(&mut out, bundle);
    }
    push_lp(&mut out, former.nonce_b64.as_bytes());
    push_lp(&mut out, former.ciphertext_b64.as_bytes());
    out
}

fn bundle_bytes(bundle: &SubmitPairingBundle) -> Vec<u8> {
    let mut out = bundle.key_epoch.to_be_bytes().to_vec();
    for field in [
        &bundle.approver_device_id,
        &bundle.requester_device_id,
        &bundle.ephemeral_x25519_public_b64,
        &bundle.nonce_b64,
        &bundle.ciphertext_b64,
        &bundle.signature_b64,
    ] {
        push_lp(&mut out, field.as_bytes());
    }
    out
}

/// What the owner signs with Touch ID to remove a device and replace the workspace's key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceRemovalStatement<'a> {
    pub workspace_id: &'a str,
    pub removed_device_id: &'a str,
    /// The owner key of the removed device, if it had one. It stops counting at the same time.
    pub withdrawn_owner_pubkey_b64: Option<&'a str>,
    pub new_epoch: u32,
    /// The last message that the former key and the removed device may still have sent.
    pub last_seq_id: i64,
    /// Of all the encrypted keys that are sent along, so that none can be left out or swapped.
    pub key_bundles_sha256: &'a [u8; 32],
    pub signed_at_rfc3339: &'a str,
}

impl DeviceRemovalStatement<'_> {
    #[must_use]
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut out = DOMAIN_REMOVAL.to_vec();
        push_lp(&mut out, self.workspace_id.as_bytes());
        push_lp(&mut out, self.removed_device_id.as_bytes());
        // Tells a missing key from an empty one.
        out.push(u8::from(self.withdrawn_owner_pubkey_b64.is_some()));
        push_lp(
            &mut out,
            self.withdrawn_owner_pubkey_b64
                .unwrap_or_default()
                .as_bytes(),
        );
        out.extend_from_slice(&self.new_epoch.to_be_bytes());
        out.extend_from_slice(&self.last_seq_id.to_be_bytes());
        out.extend_from_slice(self.key_bundles_sha256);
        push_lp(&mut out, self.signed_at_rfc3339.as_bytes());
        out
    }
}

fn push_lp(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    fn bundle(device: &str) -> SubmitPairingBundle {
        SubmitPairingBundle {
            key_epoch: 1,
            approver_device_id: "mac".into(),
            requester_device_id: device.into(),
            ephemeral_x25519_public_b64: "e".into(),
            nonce_b64: "n".into(),
            ciphertext_b64: device.into(),
            signature_b64: "s".into(),
        }
    }

    #[test]
    fn every_key_counts_but_not_their_order() {
        let former = SealedRootKey {
            nonce_b64: "nonce".into(),
            ciphertext_b64: "key".into(),
        };
        let (one, two) = (bundle("one"), bundle("two"));
        let bytes = removal_keys_bytes(&[one.clone(), two.clone()], &former);
        assert_eq!(
            removal_keys_bytes(&[two.clone(), one.clone()], &former),
            bytes
        );

        let swapped = SubmitPairingBundle {
            ciphertext_b64: two.ciphertext_b64.clone(),
            ..one.clone()
        };
        let other_former = SealedRootKey {
            ciphertext_b64: "other".into(),
            ..former.clone()
        };
        for changed in [
            removal_keys_bytes(std::slice::from_ref(&one), &former),
            removal_keys_bytes(&[one.clone(), one.clone(), two.clone()], &former),
            removal_keys_bytes(&[swapped, two.clone()], &former),
            removal_keys_bytes(&[one, two], &other_former),
        ] {
            assert_ne!(changed, bytes);
        }
    }

    #[test]
    fn changing_any_part_of_a_removal_changes_what_was_signed() {
        let (hash, other_hash) = ([1; 32], [2; 32]);
        let removal = DeviceRemovalStatement {
            workspace_id: "ws",
            removed_device_id: "lost",
            withdrawn_owner_pubkey_b64: None,
            new_epoch: 1,
            last_seq_id: 7,
            key_bundles_sha256: &hash,
            signed_at_rfc3339: "2026-12-28T00:00:00+00:00",
        };
        let statements = [
            removal,
            DeviceRemovalStatement {
                workspace_id: "wsl",
                removed_device_id: "ost",
                ..removal
            },
            DeviceRemovalStatement {
                removed_device_id: "mac",
                ..removal
            },
            DeviceRemovalStatement {
                withdrawn_owner_pubkey_b64: Some(""),
                ..removal
            },
            DeviceRemovalStatement {
                withdrawn_owner_pubkey_b64: Some("key"),
                ..removal
            },
            DeviceRemovalStatement {
                new_epoch: 2,
                ..removal
            },
            DeviceRemovalStatement {
                last_seq_id: 8,
                ..removal
            },
            DeviceRemovalStatement {
                key_bundles_sha256: &other_hash,
                ..removal
            },
            DeviceRemovalStatement {
                signed_at_rfc3339: "2026-12-29T00:00:00+00:00",
                ..removal
            },
        ];
        let payloads: HashSet<_> = statements
            .iter()
            .map(DeviceRemovalStatement::signing_payload)
            .collect();
        assert_eq!(payloads.len(), statements.len());
    }
}
