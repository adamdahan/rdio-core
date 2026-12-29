//! Lets a guest in to a shared channel, which gives their device the channel's key.
//!
//! The relay supplies the guest's keys, so it could substitute its own. The guest's device shows
//! the same Safety Number as [`JoinRequest::peer`] only if it did not, so the inviter has to compare
//! them before calling [`JoinRequest::approve`].

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rdio_crypto::{verify_invite_enrollment, ChannelKeyGrant, CryptoError, DevicePublicIdentity};
use rdio_protocol::Timestamp;
use rdio_protocol::{ChannelInvite, RelayChannelKeyGrant};
use thiserror::Error;

use crate::{
    device_pairing::PairingPeer,
    engine::{EngineError, RdioEngine},
    sync::{decode_device_public, RelayClient, SyncError},
};

#[derive(Debug, Error)]
pub enum JoinRequestError {
    #[error("nobody has used this invite yet")]
    NotUsed,
    #[error("this invite was made on another device, so approve it there")]
    OtherInviter,
    #[error("this request has expired; send a new invite")]
    Expired,
    #[error("this request was changed on its way here, so it was refused: {0}")]
    Untrusted(#[from] CryptoError),
    #[error(transparent)]
    Engine(#[from] EngineError),
    #[error(transparent)]
    Sync(#[from] SyncError),
}

/// A guest waiting to be let in to a channel, whose signature has been verified.
#[derive(Debug)]
pub struct JoinRequest {
    invite_code: String,
    channel_id: String,
    keys: DevicePublicIdentity,
    peer: PairingPeer,
}

impl JoinRequest {
    /// Verifies the request in `invite`, which this device must have made: the guest accepts the
    /// key from no other.
    pub fn verify(engine: &RdioEngine, invite: &ChannelInvite) -> Result<Self, JoinRequestError> {
        let own_keys = engine.public_identity();
        if invite.workspace_id != engine.workspace_id()
            || invite.inviter_device_id != own_keys.device_id
        {
            return Err(JoinRequestError::OtherInviter);
        }
        let (Some(device_id), Some(label), Some(ed25519), Some(x25519)) = (
            &invite.joiner_device_id,
            &invite.joiner_label,
            &invite.joiner_ed25519_public_b64,
            &invite.joiner_x25519_public_b64,
        ) else {
            return Err(JoinRequestError::NotUsed);
        };
        let (Some(nonce), Some(expires_at), Some(signature)) = (
            &invite.joiner_enrollment_nonce,
            &invite.joiner_enrollment_expires_at,
            &invite.joiner_enrollment_signature_b64,
        ) else {
            return Err(CryptoError::SignatureVerificationFailed.into());
        };
        let keys = decode_device_public(device_id, ed25519, x25519)?;
        verify_invite_enrollment(
            &keys,
            &invite.invite_code,
            &invite.workspace_id,
            &invite.channel_id,
            label,
            nonce,
            expires_at,
            signature,
        )?;
        if !Timestamp::parse_rfc3339(expires_at).is_ok_and(|time| time > Timestamp::now()) {
            return Err(JoinRequestError::Expired);
        }
        Ok(Self {
            invite_code: invite.invite_code.clone(),
            channel_id: invite.channel_id.clone(),
            peer: PairingPeer::new(&own_keys, &keys, label),
            keys,
        })
    }

    pub fn invite_code(&self) -> &str {
        &self.invite_code
    }

    pub fn channel_id(&self) -> &str {
        &self.channel_id
    }

    /// Who asks, with the Safety Number that their device shows too.
    pub fn peer(&self) -> &PairingPeer {
        &self.peer
    }

    /// Sends the channel's key, sealed for the guest. Call only after the user confirms that the
    /// Safety Numbers match.
    pub async fn approve(
        &self,
        relay: &RelayClient,
        engine: &RdioEngine,
    ) -> Result<(), JoinRequestError> {
        // The guest needs the key that the other devices of this workspace use.
        relay.sync_channel_keys(engine).await?;
        let grant = engine.create_channel_grant(&self.keys, &self.channel_id)?;
        let grant_epoch = grant.key_epoch;
        engine.trust_peer(&self.keys, &self.peer.label)?;
        relay
            .grant_channel_invite(&self.invite_code, &encode_grant(grant))
            .await?;
        engine.record_approved_channel_guest(
            &self.channel_id,
            &self.keys,
            &self.peer.label,
            grant_epoch,
        )?;
        Ok(())
    }
}

pub(crate) fn encode_grant(grant: ChannelKeyGrant) -> RelayChannelKeyGrant {
    RelayChannelKeyGrant {
        workspace_id: grant.workspace_id,
        channel_id: grant.channel_id,
        key_epoch: grant.key_epoch,
        grantor_device_id: grant.grantor_device_id,
        recipient_device_id: grant.recipient_device_id,
        ephemeral_x25519_public_b64: B64.encode(grant.ephemeral_x25519_public),
        nonce_b64: grant.nonce_b64,
        ciphertext_b64: grant.ciphertext_b64,
        signature_b64: grant.signature_b64,
    }
}
