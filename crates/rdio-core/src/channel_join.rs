//! Joins a channel in somebody else's workspace with an invite link.
//!
//! The relay supplies the inviter's keys, so it could substitute its own. The keys are pinned when
//! joining starts, and the Safety Number computed from them lets both people notice. Only a grant
//! signed with the pinned keys, for the channel that was asked for, is accepted.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rdio_crypto::{
    generate_enrollment_nonce, open_channel_key_grant, sign_invite_enrollment, ChannelKey,
    ChannelKeyGrant, CryptoError, DeviceIdentity, DevicePublicIdentity,
};
use rdio_protocol::{
    AcceptChannelInviteRequest, ChannelInvite, DeviceKind, RelayChannelKeyGrant, Timestamp,
};
use reqwest::Url;
use thiserror::Error;
use time::Duration;

use crate::{
    device_pairing::{PairingPeer, SUPPORTED_KEY_EPOCH},
    sign_in::{finish, SignInError, SignedIn},
    store::LOCAL_WORKSPACE,
    sync::{decode_device_public, RelayClient, SyncError},
    vault::{FileKeyVault, KeyVault, SavedSession, VaultError},
    workspaces::{find_workspace, home_workspace, session_relay, workspace_title},
};

const LINK_PREFIX: &str = "rdio://join/";
/// How long the inviter has to approve. The relay allows 24 hours, minus room for wrong clocks.
const APPROVAL_WINDOW: Duration = Duration::hours(23);
const HTTP_NOT_FOUND: u16 = 404;
const HTTP_CONFLICT: u16 = 409;
const HTTP_GONE: u16 = 410;

#[derive(Debug, Error)]
pub enum JoinError {
    #[error("this is not an rdio invite link")]
    InvalidLink,
    #[error("this invite is for {invite}, but you are signed in to {signed_in}")]
    OtherRelay { invite: String, signed_in: String },
    #[error("there is no such invite; check that you copied the whole link")]
    NotFound,
    #[error("this invite has expired; ask for a new one")]
    Expired,
    #[error("another device already used this invite; ask for a new one")]
    TakenByAnotherDevice,
    #[error("this invite was used from another account; ask for a new one")]
    TakenByAnotherAccount,
    #[error("this invite is for your own workspace, which you are already in")]
    OwnWorkspace,
    #[error("you already share #{0} with this person, and rdio can only share one channel of a workspace with you")]
    AnotherChannelShared(String),
    #[error("this device already has a different key for #{0}, which was kept")]
    KeyConflict(String),
    #[error("the relay sent an invite that cannot be used")]
    InvalidInvite,
    #[error("the relay sent a key for something other than this invite, so it was refused")]
    UnexpectedGrant,
    #[error("the key was not from the person who invited you, so it was refused: {0}")]
    UntrustedGrant(#[from] CryptoError),
    #[error(transparent)]
    Sync(SyncError),
    #[error(transparent)]
    SignIn(#[from] SignInError),
    #[error(transparent)]
    Vault(#[from] VaultError),
}

impl From<SyncError> for JoinError {
    /// Every one of these answers is about the invite, the only thing here that can be missing.
    fn from(error: SyncError) -> Self {
        match error {
            SyncError::RelayStatus {
                status: HTTP_NOT_FOUND,
                ..
            } => Self::NotFound,
            SyncError::RelayStatus {
                status: HTTP_GONE, ..
            } => Self::Expired,
            error => Self::Sync(error),
        }
    }
}

impl JoinError {
    fn is_temporary(&self) -> bool {
        match self {
            Self::Sync(e) | Self::SignIn(SignInError::Sync(e)) => e.is_temporary(),
            _ => false,
        }
    }
}

/// What an invite link says: `rdio://join/<host>/<code>`, or only the code.
#[derive(Debug, PartialEq, Eq)]
pub struct InviteLink<'a> {
    pub host: Option<&'a str>,
    pub code: &'a str,
}

impl<'a> InviteLink<'a> {
    pub fn parse(text: &'a str) -> Result<Self, JoinError> {
        let text = text.trim();
        let (host, code) = match text.strip_prefix(LINK_PREFIX) {
            Some(rest) => rest
                .trim_end_matches('/')
                .rsplit_once('/')
                .map(|(host, code)| (Some(host), code))
                .ok_or(JoinError::InvalidLink)?,
            None => (None, text),
        };
        // The code becomes part of an address on the relay.
        if host == Some("") || !is_plain_id(code) {
            return Err(JoinError::InvalidLink);
        }
        Ok(Self { host, code })
    }

    /// Fails for a link to another relay. The session is only ever sent to its own relay.
    pub fn check_relay(&self, relay_url: &str) -> Result<(), JoinError> {
        let Some(host) = self.host else {
            return Ok(());
        };
        let (scheme, signed_in) = relay_url.split_once("://").unwrap_or(("https", relay_url));
        let same = match (
            Url::parse(&format!("{scheme}://{host}")),
            Url::parse(relay_url),
        ) {
            (Ok(invite), Ok(own)) => invite == own,
            _ => false,
        };
        if same {
            return Ok(());
        }
        Err(JoinError::OtherRelay {
            invite: host.to_owned(),
            signed_in: signed_in.trim_end_matches('/').to_owned(),
        })
    }
}

/// Ids from outside are used in addresses and in the names of stored keys.
fn is_plain_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// A channel that this device asked to join, waiting for the inviter to approve.
///
/// Dropping it stops waiting. The invite stays this device's, so [`PendingJoin::request`] with the
/// same link carries on where it left off.
pub struct PendingJoin {
    relay: RelayClient,
    session: SavedSession,
    identity: DeviceIdentity,
    code: String,
    workspace_id: String,
    channel_id: String,
    inviter_keys: DevicePublicIdentity,
    inviter: PairingPeer,
}

impl std::fmt::Debug for PendingJoin {
    /// Leaves out the session and the code, which both let their holder in.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingJoin")
            .field("workspace_id", &self.workspace_id)
            .field("channel_id", &self.channel_id)
            .field("inviter", &self.inviter)
            .finish_non_exhaustive()
    }
}

impl PendingJoin {
    /// Asks the inviter to let this device in, or resumes waiting if it asked before.
    /// `device_label` is what the inviter sees.
    pub async fn request(
        vault: &FileKeyVault,
        session: &SavedSession,
        invite: &str,
        device_label: &str,
    ) -> Result<Self, JoinError> {
        let link = InviteLink::parse(invite)?;
        link.check_relay(&session.relay_url)?;
        let relay = session_relay(session);
        let invite = relay.get_channel_invite(link.code).await?;
        check_workspace(vault, &relay, &invite).await?;

        let inviter_keys = decode_device_public(
            &invite.inviter_device_id,
            &invite.inviter_ed25519_public_b64,
            &invite.inviter_x25519_public_b64,
        )?;
        let identity = vault.load_or_create_identity()?;
        let own_keys = identity.public_identity();
        claim_channel_invite(&relay, &identity, link.code, &invite, device_label).await?;
        Ok(Self {
            relay,
            session: SavedSession {
                device_label: device_label.to_owned(),
                ..session.clone()
            },
            code: link.code.to_owned(),
            inviter: PairingPeer::new(&own_keys, &inviter_keys, &invite.inviter_label),
            workspace_id: invite.workspace_id,
            channel_id: invite.channel_id,
            identity,
            inviter_keys,
        })
    }

    pub fn channel_id(&self) -> &str {
        &self.channel_id
    }

    /// Who approves, with the Safety Number that their device shows too.
    pub fn inviter(&self) -> &PairingPeer {
        &self.inviter
    }

    /// Joins once the inviter has approved, saving the key and the session of their workspace.
    /// Returns `None` while waiting, which includes not being able to reach the relay.
    pub async fn poll(
        &self,
        vault: &FileKeyVault,
        kind: DeviceKind,
    ) -> Result<Option<SignedIn>, JoinError> {
        match self.try_finish(vault, kind).await {
            Err(e) if e.is_temporary() => Ok(None),
            result => result,
        }
    }

    async fn try_finish(
        &self,
        vault: &FileKeyVault,
        kind: DeviceKind,
    ) -> Result<Option<SignedIn>, JoinError> {
        let invite = self.relay.get_channel_invite(&self.code).await?;
        let Some(grant) = invite.grant else {
            return if is_enrollment_expired(&invite) {
                Err(JoinError::Expired)
            } else {
                Ok(None)
            };
        };
        let (key_epoch, key) = self.open_grant(grant)?;
        self.check_replaces_nothing(vault, key_epoch, &key)?;
        let workspace = find_workspace(&self.relay, &self.workspace_id)
            .await?
            .ok_or(JoinError::TakenByAnotherAccount)?;
        vault.save_channel_key(&self.workspace_id, &self.channel_id, key_epoch, &key)?;
        vault.save_channel_inviter(
            &self.workspace_id,
            &self.channel_id,
            &self.inviter_keys,
            &self.inviter.label,
        )?;
        vault.save_workspace_host(&self.workspace_id, &self.inviter.label)?;
        let session = SavedSession {
            home_workspace_id: home_workspace(vault, &self.session)?,
            workspace_id: self.workspace_id.clone(),
            workspace_name: workspace_title(&workspace),
            ..self.session.clone()
        };
        Ok(Some(
            finish(vault, self.relay.clone(), session, kind).await?,
        ))
    }

    /// Opens a grant that the pinned inviter made for exactly this channel.
    fn open_grant(&self, wire: RelayChannelKeyGrant) -> Result<(u32, ChannelKey), JoinError> {
        open_verified_channel_grant_with_epoch(
            &self.identity,
            &self.inviter_keys,
            &self.workspace_id,
            &self.channel_id,
            wire,
        )
    }

    /// A hostile relay could present a channel that this device already reads as a new one.
    fn check_replaces_nothing(
        &self,
        vault: &FileKeyVault,
        key_epoch: u32,
        key: &ChannelKey,
    ) -> Result<(), JoinError> {
        if vault.load_workspace_key(&self.workspace_id)?.is_some() {
            return Err(JoinError::OwnWorkspace);
        }
        let conflicts = vault
            .load_channel_keys(&self.workspace_id)?
            .into_iter()
            .any(|(channel_id, epoch, saved)| {
                channel_id == self.channel_id
                    && epoch == key_epoch
                    && saved.as_bytes() != key.as_bytes()
            });
        if conflicts {
            return Err(JoinError::KeyConflict(self.channel_id.clone()));
        }
        Ok(())
    }
}

/// Validates an invite's workspace ID and checks relay memberships so an invite that cannot
/// work (invalid workspace ID, own workspace, or another channel already shared) is refused
/// before claiming it.
pub async fn validate_invite_workspace(
    relay: &RelayClient,
    invite: &ChannelInvite,
) -> Result<(), JoinError> {
    if !is_plain_id(&invite.workspace_id) || invite.workspace_id == LOCAL_WORKSPACE {
        return Err(JoinError::InvalidInvite);
    }
    let Some(workspace) = find_workspace(relay, &invite.workspace_id).await? else {
        return Ok(());
    };
    match workspace.channel_scope {
        None => Err(JoinError::OwnWorkspace),
        Some(shared) if shared != invite.channel_id => Err(JoinError::AnotherChannelShared(shared)),
        Some(_) => Ok(()),
    }
}

/// Refuses an invite that could not work, before using it up.
async fn check_workspace(
    vault: &FileKeyVault,
    relay: &RelayClient,
    invite: &ChannelInvite,
) -> Result<(), JoinError> {
    if !is_plain_id(&invite.workspace_id) || invite.workspace_id == LOCAL_WORKSPACE {
        return Err(JoinError::InvalidInvite);
    }
    if vault.load_workspace_key(&invite.workspace_id)?.is_some() {
        return Err(JoinError::OwnWorkspace);
    }
    validate_invite_workspace(relay, invite).await
}

/// Claims `invite` for `identity` (or resumes if already claimed by this device), failing with
/// [`JoinError::TakenByAnotherDevice`] when another device holds it.
pub async fn claim_channel_invite(
    relay: &RelayClient,
    identity: &DeviceIdentity,
    code: &str,
    invite: &ChannelInvite,
    label: &str,
) -> Result<(), JoinError> {
    let own_device_id = identity.public_identity().device_id;
    let holder = match invite.joiner_device_id.clone() {
        Some(holder) => Some(holder),
        None => accept(relay, identity, code, invite, label).await?,
    };
    if holder.as_deref() != Some(own_device_id.as_str()) {
        return Err(JoinError::TakenByAnotherDevice);
    }
    Ok(())
}

/// Returns whether the joiner's enrollment window on `invite` has already expired.
#[must_use]
pub fn is_enrollment_expired(invite: &ChannelInvite) -> bool {
    invite
        .joiner_enrollment_expires_at
        .as_deref()
        .is_some_and(is_past)
}

/// Opens a relay channel key grant and verifies it was issued by `inviter_keys` for the exact
/// pinned workspace and channel, returning its `(key_epoch, ChannelKey)`.
pub fn open_verified_channel_grant_with_epoch(
    identity: &DeviceIdentity,
    inviter_keys: &DevicePublicIdentity,
    expected_workspace_id: &str,
    expected_channel_id: &str,
    wire: RelayChannelKeyGrant,
) -> Result<(u32, ChannelKey), JoinError> {
    let grant = decode_grant(wire)?;
    let (workspace_id, channel_id, key_epoch, key) =
        open_channel_key_grant(identity, inviter_keys, &grant)?;
    if workspace_id != expected_workspace_id || channel_id != expected_channel_id {
        return Err(JoinError::UnexpectedGrant);
    }
    Ok((key_epoch, key))
}

/// Opens a relay channel key grant and verifies it was issued by `inviter_keys` for the exact
/// pinned workspace, channel, and epoch 0.
pub fn open_verified_channel_grant(
    identity: &DeviceIdentity,
    inviter_keys: &DevicePublicIdentity,
    expected_workspace_id: &str,
    expected_channel_id: &str,
    wire: RelayChannelKeyGrant,
) -> Result<ChannelKey, JoinError> {
    let (key_epoch, key) = open_verified_channel_grant_with_epoch(
        identity,
        inviter_keys,
        expected_workspace_id,
        expected_channel_id,
        wire,
    )?;
    if key_epoch != SUPPORTED_KEY_EPOCH {
        return Err(JoinError::UnexpectedGrant);
    }
    Ok(key)
}

/// Takes the invite for this device. Returns the device that has it now, which is another one if
/// that was faster.
async fn accept(
    relay: &RelayClient,
    identity: &DeviceIdentity,
    code: &str,
    invite: &ChannelInvite,
    label: &str,
) -> Result<Option<String>, JoinError> {
    let keys = identity.public_identity();
    let nonce = generate_enrollment_nonce();
    let expires_at = (Timestamp::now() + APPROVAL_WINDOW).to_rfc3339();
    let signature = sign_invite_enrollment(
        identity,
        code,
        &invite.workspace_id,
        &invite.channel_id,
        label,
        &nonce,
        &expires_at,
    );
    let request = AcceptChannelInviteRequest {
        device_id: keys.device_id,
        label: label.to_owned(),
        ed25519_public_b64: B64.encode(keys.ed25519_public),
        x25519_public_b64: B64.encode(keys.x25519_public),
        enrollment_nonce: nonce,
        enrollment_expires_at: expires_at,
        enrollment_signature_b64: signature,
    };
    let accepted = match relay.accept_channel_invite(code, &request).await {
        Err(SyncError::RelayStatus {
            status: HTTP_CONFLICT,
            ..
        }) => relay.get_channel_invite(code).await?,
        result => result?,
    };
    Ok(accepted.joiner_device_id)
}

fn is_past(timestamp: &str) -> bool {
    Timestamp::parse_rfc3339(timestamp).is_ok_and(|time| time < Timestamp::now())
}

fn decode_grant(wire: RelayChannelKeyGrant) -> Result<ChannelKeyGrant, CryptoError> {
    let ephemeral_x25519_public = B64
        .decode(&wire.ephemeral_x25519_public_b64)
        .map_err(|e| CryptoError::InvalidEncoding(e.to_string()))?
        .try_into()
        .map_err(|bytes: Vec<u8>| CryptoError::InvalidKeyLength {
            expected: 32,
            actual: bytes.len(),
        })?;
    Ok(ChannelKeyGrant {
        workspace_id: wire.workspace_id,
        channel_id: wire.channel_id,
        key_epoch: wire.key_epoch,
        grantor_device_id: wire.grantor_device_id,
        recipient_device_id: wire.recipient_device_id,
        ephemeral_x25519_public,
        nonce_b64: wire.nonce_b64,
        ciphertext_b64: wire.ciphertext_b64,
        signature_b64: wire.signature_b64,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn reads_links_and_bare_codes() {
        for (text, host, code) in [
            ("rdio-Ab_9-x", None, "rdio-Ab_9-x"),
            (
                "  rdio://join/relay.rdio.sh/rdio-1\n",
                Some("relay.rdio.sh"),
                "rdio-1",
            ),
            (
                "rdio://join/127.0.0.1:8080/rdio-1/",
                Some("127.0.0.1:8080"),
                "rdio-1",
            ),
            (
                "rdio://join/example.com/relay/rdio-1",
                Some("example.com/relay"),
                "rdio-1",
            ),
        ] {
            assert_eq!(InviteLink::parse(text).unwrap(), InviteLink { host, code });
        }
    }

    #[test]
    fn rejects_what_is_not_an_invite() {
        let too_long = "x".repeat(129);
        for text in [
            "",
            "rdio://join/",
            "rdio://join/rdio-1",
            "rdio://join//rdio-1",
            "https://relay.rdio.sh/rdio-1",
            "rdio://join/relay.rdio.sh/..",
            "rdio-1?admin=true",
            "rdio-1/../../workspaces",
            "two words",
            &too_long,
        ] {
            let result = InviteLink::parse(text);
            assert!(matches!(result, Err(JoinError::InvalidLink)), "{text:?}");
        }
    }

    #[test]
    fn a_link_must_be_for_the_relay_that_is_signed_in_to() {
        let check = |host, relay_url| {
            let code = "rdio-1";
            InviteLink { host, code }.check_relay(relay_url)
        };
        for (host, relay_url) in [
            (None, "https://relay.rdio.sh"),
            (Some("relay.rdio.sh"), "https://relay.rdio.sh"),
            (Some("Relay.rdio.sh:443"), "https://relay.rdio.sh/"),
            (Some("127.0.0.1:8080"), "http://127.0.0.1:8080"),
        ] {
            assert!(check(host, relay_url).is_ok(), "{host:?}");
        }
        for host in [
            "evil.example",
            "relay.rdio.sh.evil.example",
            "relay.rdio.sh:8443",
            "relay.rdio.sh@evil.example",
            "evil.example/relay.rdio.sh",
            "not a host",
        ] {
            let error = check(Some(host), "https://relay.rdio.sh/").unwrap_err();
            assert_eq!(
                error.to_string(),
                format!("this invite is for {host}, but you are signed in to relay.rdio.sh")
            );
        }
    }

    #[tokio::test]
    async fn being_offline_is_still_waiting() {
        let session = SavedSession {
            // Nothing listens on this port.
            relay_url: "http://127.0.0.1:1".into(),
            email: "guest@example.com".into(),
            access_token: "secret-token".into(),
            workspace_id: "ws-mine".into(),
            workspace_name: "Mine".into(),
            device_label: "guest".into(),
            home_workspace_id: None,
        };
        let identity = DeviceIdentity::generate();
        let inviter_keys = DeviceIdentity::generate().public_identity();
        let join = PendingJoin {
            relay: session_relay(&session),
            session,
            inviter: PairingPeer::new(&identity.public_identity(), &inviter_keys, "friend"),
            identity,
            code: "rdio-secret-code".into(),
            workspace_id: "ws-friend".into(),
            channel_id: "general".into(),
            inviter_keys,
        };
        let vault = FileKeyVault::new("/nonexistent/vault.json");
        assert!(join.poll(&vault, DeviceKind::Mac).await.unwrap().is_none());
        assert!(!format!("{join:?}").contains("secret"));
    }
}
