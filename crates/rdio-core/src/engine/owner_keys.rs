//! Letting another device of the owner, such as an iPhone, approve requests with its own key.
//!
//! The iPhone offers its key and this Mac answers with its own. Both then show one number that is
//! made from both keys. The Mac endorses the iPhone's key once the owner has compared the number
//! there, and the iPhone pins the Mac's key once the owner has compared it here too. Neither has to
//! believe the relay, or anybody else who can write to a channel.

use rdio_crypto::{
    decode_owner_pubkey, endorsed_key_proof_payload, owner_endorsement_signing_payload,
    owner_key_fingerprint, owner_keys_safety_number, verify_owner_signature,
};
use rdio_protocol::{
    DecryptedMessage, MessageKind, OwnerAttestation, OwnerKeyEndorsement, OwnerKeyOffer,
    PlaintextMessagePayload, Timestamp,
};
use time::Duration;

use super::{EngineError, RdioEngine};
use crate::store::EndorsedOwnerKey;

const OFFER_LIFETIME_MINUTES: i64 = 15;
/// The relay forgets messages after a week, and this leaves room for a Mac that is off for a while.
const REPEAT_AFTER_DAYS: i64 = 3;
const REPEAT_FOR_DAYS: i64 = 90;
const USUAL_CHANNEL: &str = "general";
/// Used when even the usual channel is shared with somebody else.
const OWN_DEVICES_CHANNEL: &str = "my-devices";

/// A key that another device offered, with the number that both screens should show.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfferedOwnerKey {
    pub offer: OwnerKeyOffer,
    pub safety_number: String,
    /// Whether this device already trusts the key.
    pub is_pinned: bool,
}

/// How far the owner key of this device is on its way to counting on the others.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OwnerKeyProgress {
    /// Never offered, or too long ago.
    NotOffered,
    /// No other device has answered.
    Offered,
    /// Other devices showed their keys, newest first. The numbers have to be compared.
    Answered(Vec<OfferedOwnerKey>),
    /// Decisions signed with this key count.
    Ready,
    /// The owner took the permission back. This key can never be used again.
    Revoked,
}

/// What an owner key has to sign to endorse another one, or to take that back.
#[derive(Clone, Debug)]
pub struct EndorsementDraft {
    endorsement: OwnerKeyEndorsement,
    signed_at: Timestamp,
}

impl EndorsementDraft {
    #[must_use]
    pub fn signing_payload(&self) -> Vec<u8> {
        let draft = &self.endorsement;
        owner_endorsement_signing_payload(
            &draft.workspace_id,
            &draft.device_id,
            &draft.owner_pubkey_b64,
            &draft.label,
            draft.revoked,
            &self.signed_at.to_rfc3339(),
        )
    }

    /// The device that holds the key.
    #[must_use]
    pub fn device_id(&self) -> &str {
        &self.endorsement.device_id
    }

    #[must_use]
    pub fn label(&self) -> &str {
        &self.endorsement.label
    }

    /// The message that tells every device of the owner.
    #[must_use]
    pub fn sign(mut self, attestation: OwnerAttestation, author: &str) -> PlaintextMessagePayload {
        self.endorsement.attestation = OwnerAttestation {
            signed_at: self.signed_at,
            ..attestation
        };
        announcement(author, self.endorsement)
    }
}

fn announcement(author: &str, endorsement: OwnerKeyEndorsement) -> PlaintextMessagePayload {
    let label = &endorsement.label;
    let text = if endorsement.revoked {
        format!("{label} can no longer approve requests")
    } else {
        format!("{label} can now approve requests")
    };
    let mut payload = notice(author, text);
    payload.owner_endorsement = Some(endorsement);
    payload
}

/// Written as a status, because older versions cannot read kinds that they do not know.
fn notice(author: &str, text: String) -> PlaintextMessagePayload {
    let mut payload = PlaintextMessagePayload::chat(author, text);
    payload.kind = MessageKind::Status;
    payload.agent_kind = Some("human".to_owned());
    payload
}

impl RdioEngine {
    /// A channel that no guest can read or write, for messages between the owner's own devices.
    pub fn private_channel(&self) -> Result<String, EngineError> {
        for (channel_id, _) in self.store.list_channels()? {
            if self.is_private_channel(&channel_id)? {
                return Ok(channel_id);
            }
        }
        for channel_id in [USUAL_CHANNEL, OWN_DEVICES_CHANNEL] {
            if self.is_private_channel(channel_id)? {
                return Ok(channel_id.to_owned());
            }
        }
        Err(EngineError::NoPrivateChannel)
    }

    fn is_private_channel(&self, channel_id: &str) -> Result<bool, EngineError> {
        Ok(self.is_full_member()
            && !self.is_shared_channel(channel_id)
            && !self.is_channel_locked(channel_id)?)
    }

    /// Offers this device's owner key. `key_proof_b64` signs [`endorsed_key_proof_payload`].
    pub fn owner_key_offer(
        &self,
        author: &str,
        label: &str,
        owner_pubkey_b64: &str,
        key_proof_b64: &str,
    ) -> Result<PlaintextMessagePayload, EngineError> {
        if !self.is_full_member() {
            return Err(EngineError::NotAFullMember);
        }
        let offer = self.own_offer(label, owner_pubkey_b64, Some(key_proof_b64), None);
        if !holds_offered_key(&offer) {
            return Err(EngineError::OwnerKeyUnproven);
        }
        let mut payload = notice(author, format!("{label} asks to approve requests"));
        payload.owner_key_offer = Some(Box::new(offer));
        Ok(payload)
    }

    /// Shows this device's owner key to the device that offered `offered_pubkey_b64`.
    pub fn owner_key_answer(
        &self,
        author: &str,
        label: &str,
        owner_pubkey_b64: &str,
        offered_pubkey_b64: &str,
    ) -> Result<PlaintextMessagePayload, EngineError> {
        self.waiting_owner_key(owner_pubkey_b64, offered_pubkey_b64)?;
        let answer = self.own_offer(label, owner_pubkey_b64, None, Some(offered_pubkey_b64));
        let mut payload = notice(author, format!("{label} answered another device"));
        payload.owner_key_offer = Some(Box::new(answer));
        Ok(payload)
    }

    fn own_offer(
        &self,
        label: &str,
        owner_pubkey_b64: &str,
        key_proof_b64: Option<&str>,
        answers_pubkey_b64: Option<&str>,
    ) -> OwnerKeyOffer {
        OwnerKeyOffer {
            workspace_id: self.workspace_id.clone(),
            device_id: self.device_id(),
            owner_pubkey_b64: owner_pubkey_b64.to_owned(),
            label: label.to_owned(),
            key_proof_b64: key_proof_b64.map(ToOwned::to_owned),
            answers_pubkey_b64: answers_pubkey_b64.map(ToOwned::to_owned),
        }
    }

    /// The devices that ask to approve requests, newest first. `own_pubkey_b64` is the owner key of
    /// this device, which the numbers cover too.
    pub fn waiting_owner_keys(
        &self,
        own_pubkey_b64: &str,
    ) -> Result<Vec<OfferedOwnerKey>, EngineError> {
        let own_device = self.device_id();
        let mac = (own_pubkey_b64, own_device.as_str());
        let mut waiting = Vec::new();
        for offer in self.recent_offers()? {
            if offer.answers_pubkey_b64.is_none()
                && holds_offered_key(&offer)
                && !self.is_known_owner_key(&offer.owner_pubkey_b64)?
            {
                let phone = (offer.owner_pubkey_b64.clone(), offer.device_id.clone());
                waiting.extend(self.offered_key(mac, (&phone.0, &phone.1), offer)?);
            }
        }
        Ok(waiting)
    }

    fn waiting_owner_key(
        &self,
        own_pubkey_b64: &str,
        offered_pubkey_b64: &str,
    ) -> Result<OfferedOwnerKey, EngineError> {
        self.waiting_owner_keys(own_pubkey_b64)?
            .into_iter()
            .find(|waiting| waiting.offer.owner_pubkey_b64 == offered_pubkey_b64)
            .ok_or(EngineError::OwnerKeyOfferClosed)
    }

    /// Whether the key belongs to another device, such as an iPhone, that a Mac allowed to answer
    /// requests, also if that was taken back. Such a key must never be pinned.
    pub(crate) fn is_endorsed_owner_key(&self, owner_pubkey_b64: &str) -> bool {
        let is_pinned = self.store.find_trusted_owner(owner_pubkey_b64);
        matches!(is_pinned, Ok(None)) && self.is_known_owner_key(owner_pubkey_b64).unwrap_or(true)
    }

    fn is_known_owner_key(&self, owner_pubkey_b64: &str) -> Result<bool, EngineError> {
        let store = &self.store;
        Ok(store
            .find_authorized_owner(&self.workspace_id, owner_pubkey_b64)?
            .is_some()
            || store.is_owner_key_revoked(&self.workspace_id, owner_pubkey_b64)?)
    }

    /// Prepares the endorsement of a waiting key. The number that the owner compared has to be the
    /// one for exactly these two keys.
    pub fn draft_endorsement(
        &self,
        own_pubkey_b64: &str,
        offered_pubkey_b64: &str,
        confirmed_number: &str,
    ) -> Result<EndorsementDraft, EngineError> {
        let waiting = self.waiting_owner_key(own_pubkey_b64, offered_pubkey_b64)?;
        if waiting.safety_number != confirmed_number {
            return Err(EngineError::SafetyNumberMismatch);
        }
        let OwnerKeyOffer {
            device_id,
            owner_pubkey_b64,
            label,
            key_proof_b64,
            ..
        } = waiting.offer;
        let proof = key_proof_b64.unwrap_or_default();
        Ok(self.draft(device_id, owner_pubkey_b64, label, proof, false))
    }

    /// Prepares to take back the permission of another device's key, for good.
    pub fn draft_revocation(
        &self,
        owner_pubkey_b64: &str,
    ) -> Result<EndorsementDraft, EngineError> {
        let EndorsedOwnerKey { key, device_id } = self
            .store
            .list_endorsed_owner_keys(&self.workspace_id)?
            .into_iter()
            .find(|endorsed| endorsed.key.owner_pubkey_b64 == owner_pubkey_b64)
            .ok_or(EngineError::OwnerKeyOfferClosed)?;
        Ok(self.draft(
            device_id,
            key.owner_pubkey_b64,
            key.label,
            String::new(),
            true,
        ))
    }

    fn draft(
        &self,
        device_id: String,
        owner_pubkey_b64: String,
        label: String,
        key_proof_b64: String,
        revoked: bool,
    ) -> EndorsementDraft {
        let signed_at = Timestamp::now();
        EndorsementDraft {
            endorsement: OwnerKeyEndorsement {
                workspace_id: self.workspace_id.clone(),
                device_id,
                owner_pubkey_b64,
                label,
                revoked,
                key_proof_b64,
                attestation: OwnerAttestation {
                    owner_pubkey_b64: String::new(),
                    fingerprint: String::new(),
                    signed_at,
                    auth_method: String::new(),
                    signature_b64: String::new(),
                },
            },
            signed_at,
        }
    }

    /// Where the owner key of this device stands.
    pub fn owner_key_progress(
        &self,
        own_pubkey_b64: &str,
    ) -> Result<OwnerKeyProgress, EngineError> {
        let store = &self.store;
        if store.is_owner_key_revoked(&self.workspace_id, own_pubkey_b64)? {
            return Ok(OwnerKeyProgress::Revoked);
        }
        if store
            .find_authorized_owner(&self.workspace_id, own_pubkey_b64)?
            .is_some()
        {
            return Ok(OwnerKeyProgress::Ready);
        }
        if !self.has_open_offer(own_pubkey_b64)? {
            return Ok(OwnerKeyProgress::NotOffered);
        }
        let answers = self.owner_key_answers(own_pubkey_b64)?;
        Ok(if answers.is_empty() {
            OwnerKeyProgress::Offered
        } else {
            OwnerKeyProgress::Answered(answers)
        })
    }

    fn has_open_offer(&self, own_pubkey_b64: &str) -> Result<bool, EngineError> {
        let own_device = self.device_id();
        Ok(self
            .store
            .list_owner_key_offers(&self.workspace_id, oldest_open_offer())?
            .iter()
            .any(|(message, offer)| {
                message.sender_device_id == own_device && offer.owner_pubkey_b64 == own_pubkey_b64
            }))
    }

    /// The Macs that answered this device's offer, newest first.
    pub fn owner_key_answers(
        &self,
        own_pubkey_b64: &str,
    ) -> Result<Vec<OfferedOwnerKey>, EngineError> {
        let own_device = self.device_id();
        let phone = (own_pubkey_b64, own_device.as_str());
        let mut answers = Vec::new();
        for offer in self.recent_offers()? {
            if offer.answers_pubkey_b64.as_deref() == Some(own_pubkey_b64) {
                let mac = (offer.owner_pubkey_b64.clone(), offer.device_id.clone());
                answers.extend(self.offered_key((&mac.0, &mac.1), phone, offer)?);
            }
        }
        Ok(answers)
    }

    /// Trusts the key of a device that answered, after the owner compared the number. Endorsements
    /// that it signed before count from now on.
    pub fn confirm_owner_key(
        &self,
        own_pubkey_b64: &str,
        answered_pubkey_b64: &str,
        confirmed_number: &str,
    ) -> Result<(), EngineError> {
        let answer = self
            .owner_key_answers(own_pubkey_b64)?
            .into_iter()
            .find(|answer| answer.offer.owner_pubkey_b64 == answered_pubkey_b64)
            .ok_or(EngineError::OwnerKeyOfferClosed)?;
        if answer.safety_number != confirmed_number {
            return Err(EngineError::SafetyNumberMismatch);
        }
        let key = decode_owner_pubkey(answered_pubkey_b64)?;
        self.store.trust_owner(
            answered_pubkey_b64,
            &answer.offer.label,
            &owner_key_fingerprint(&key),
        )?;
        self.recognize_own_device(&answer.offer.device_id, &answer.offer.label)?;
        for endorsement in self
            .store
            .list_endorsement_messages(&self.workspace_id, None)?
        {
            self.apply_owner_endorsement(&endorsement)?;
        }
        Ok(())
    }

    /// Saves an endorsement or revocation that a key pinned here signed. Ignores any other.
    pub(super) fn apply_owner_endorsement(
        &self,
        endorsement: &OwnerKeyEndorsement,
    ) -> Result<(), EngineError> {
        if let Some(fingerprint) = self.verify_owner_endorsement(endorsement) {
            self.store
                .save_owner_endorsement(endorsement, &fingerprint)?;
        }
        Ok(())
    }

    /// Saves a revocation here at once, whether or not the other devices can be told now.
    pub fn keep_revocation(&self, message: &PlaintextMessagePayload) -> Result<(), EngineError> {
        let revocation = message.owner_endorsement.as_ref().filter(|e| e.revoked);
        let Some(revocation) = revocation else {
            return Err(EngineError::OwnerKeyUnproven);
        };
        self.apply_owner_endorsement(revocation)?;
        let key = &revocation.owner_pubkey_b64;
        if self.store.is_owner_key_revoked(&self.workspace_id, key)? {
            Ok(())
        } else {
            Err(EngineError::OwnerKeyUnproven)
        }
    }

    /// Revocations to send once more, because the relay forgets messages and channels can be
    /// cleared. A device that was offline then still learns of them.
    pub fn revocations_to_repeat(&self) -> Result<Vec<PlaintextMessagePayload>, EngineError> {
        if !self.is_full_member() {
            return Ok(Vec::new());
        }
        let now = Timestamp::now();
        let recent = self.store.list_endorsement_messages(
            &self.workspace_id,
            Some(now - Duration::days(REPEAT_AFTER_DAYS)),
        )?;
        let revocations = self
            .store
            .list_revocations(&self.workspace_id, now - Duration::days(REPEAT_FOR_DAYS))?;
        Ok(revocations
            .into_iter()
            .filter(|(revocation, _)| !recent.contains(revocation))
            .map(|(revocation, author)| announcement(&author, revocation))
            .collect())
    }

    /// Offers from the owner's other devices that are still open, the newest of each key first.
    fn recent_offers(&self) -> Result<Vec<OwnerKeyOffer>, EngineError> {
        let mut offers: Vec<OwnerKeyOffer> = Vec::new();
        let found = self
            .store
            .list_owner_key_offers(&self.workspace_id, oldest_open_offer())?;
        for (message, offer) in found {
            let is_repeated = offers.iter().any(|newer| {
                newer.owner_pubkey_b64 == offer.owner_pubkey_b64
                    && newer.answers_pubkey_b64 == offer.answers_pubkey_b64
            });
            if !is_repeated && self.is_from_own_device(&message, &offer)? {
                offers.push(offer);
            }
        }
        Ok(offers)
    }

    /// Guests have the key of a shared channel, so only a private one shows that the sender has the
    /// workspace's own key.
    fn is_from_own_device(
        &self,
        message: &DecryptedMessage,
        offer: &OwnerKeyOffer,
    ) -> Result<bool, EngineError> {
        Ok(message.sender_device_id != self.device_id()
            && message.sender_device_id == offer.device_id
            && offer.workspace_id == self.workspace_id
            && self.is_private_channel(&message.channel_id)?)
    }

    /// Pairs each owner key with its device. `recent_offers` has checked that the device of `offer`
    /// is the one that signed the message.
    fn offered_key(
        &self,
        (mac_pubkey_b64, mac_device_id): (&str, &str),
        (phone_pubkey_b64, phone_device_id): (&str, &str),
        offer: OwnerKeyOffer,
    ) -> Result<Option<OfferedOwnerKey>, EngineError> {
        let (Ok(mac), Ok(phone)) = (
            decode_owner_pubkey(mac_pubkey_b64),
            decode_owner_pubkey(phone_pubkey_b64),
        ) else {
            return Ok(None);
        };
        let is_pinned = self
            .store
            .find_trusted_owner(&offer.owner_pubkey_b64)?
            .is_some();
        Ok(Some(OfferedOwnerKey {
            safety_number: owner_keys_safety_number(
                &self.workspace_id,
                &mac,
                mac_device_id,
                &phone,
                phone_device_id,
            ),
            is_pinned,
            offer,
        }))
    }
}

fn oldest_open_offer() -> Timestamp {
    Timestamp::now() - Duration::minutes(OFFER_LIFETIME_MINUTES)
}

fn holds_offered_key(offer: &OwnerKeyOffer) -> bool {
    let signed = endorsed_key_proof_payload(
        &offer.workspace_id,
        &offer.device_id,
        &offer.owner_pubkey_b64,
    );
    offer.key_proof_b64.as_deref().is_some_and(|proof| {
        verify_owner_signature(&offer.owner_pubkey_b64, proof, &signed).is_ok()
    })
}

#[cfg(test)]
mod tests;
