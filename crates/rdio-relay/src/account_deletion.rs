//! What goes when an account is deleted, and what stays for the people it talked to.
//!
//! An account's own workspaces go with everything in them, also for their guests. In workspaces of
//! others, its messages and files stay, because the conversation is theirs too. So do the public
//! keys of the devices that sent those messages, without a name or an account, since nobody could
//! check the signatures otherwise. They go once the last of those messages has left the relay.

/// Run in this order, in one transaction. `$1` is the account.
///
/// A kept device belongs to 'deleted'. Real account IDs are UUIDs, so nobody can ever take it over,
/// while an empty ID would mean that its owner is unknown. Its receipt is as high as possible, so
/// that nothing waits for it any more.
///
/// The kept keys have to stay listed, also of a device that was still waiting for the workspace key.
///
/// An invite stays without its guest, because it marks its channel as shared.
pub(crate) const DELETE_ACCOUNT: &[&str] = &[
    "DELETE FROM workspaces WHERE owner_account_id = $1",
    "DELETE FROM channel_key_grants WHERE EXISTS (
         SELECT 1 FROM devices d
         WHERE d.workspace_id = channel_key_grants.workspace_id
           AND d.device_id = channel_key_grants.recipient_device_id
           AND d.account_id = $1)",
    "DELETE FROM devices WHERE account_id = $1 AND NOT EXISTS (
         SELECT 1 FROM envelopes e
         WHERE e.workspace_id = devices.workspace_id AND e.sender_device_id = devices.device_id)",
    "UPDATE devices SET
         account_id = 'deleted', label = 'Deleted account', acked_seq_id = 9223372036854775807,
         lacks_key = FALSE
     WHERE account_id = $1",
    "DELETE FROM pairing_requests WHERE account_id = $1",
    "UPDATE blobs SET account_id = '' WHERE account_id = $1 AND workspace_id IN (
         SELECT workspace_id FROM workspace_members WHERE account_id = $1)",
    "UPDATE channel_invites SET
         status = CASE status WHEN 'granted' THEN status ELSE 'withdrawn' END,
         joiner_account_id = NULL, joiner_device_id = NULL, joiner_label = NULL,
         joiner_ed25519_public_b64 = NULL, joiner_x25519_public_b64 = NULL,
         joiner_enrollment_nonce = NULL, joiner_enrollment_expires_at = NULL,
         joiner_enrollment_signature_b64 = NULL, grant_json = NULL
     WHERE joiner_account_id = $1",
    "DELETE FROM accounts WHERE account_id = $1",
];

/// Removes the kept keys that no stored message needs any more.
pub(crate) const PURGE_FORMER_DEVICES: &str =
    "DELETE FROM devices WHERE account_id = 'deleted' AND NOT EXISTS (
         SELECT 1 FROM envelopes e
         WHERE e.workspace_id = devices.workspace_id AND e.sender_device_id = devices.device_id)";

/// What can show that somebody owns an account.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct AccountOwner {
    pub(crate) email: String,
    pub(crate) password_hash: String,
    /// The provider and the provider's ID for the person, for each connected sign-in.
    pub(crate) identities: Vec<(String, String)>,
}

/// What a deletion ended, so that open connections can be closed.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct DeletedAccount {
    pub(crate) session_hashes: Vec<String>,
    /// The workspaces that went with the account.
    pub(crate) workspace_ids: Vec<String>,
}

#[cfg(test)]
mod tests;
