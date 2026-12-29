#![allow(clippy::unwrap_used, clippy::panic)]

use std::{cell::Cell, path::PathBuf};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rdio_crypto::{ChannelKey, DeviceIdentity, WorkspaceRootKey};
use rdio_protocol::{PublishEnvelopeRequest, WireEnvelope};
use uuid::Uuid;

use super::*;
use crate::{store::LocalStore, OwnerVerification};

struct Device {
    engine: RdioEngine,
    /// Stands for the key that only Touch ID or Face ID unlocks.
    owner: DeviceIdentity,
    db: PathBuf,
}

impl Device {
    fn new(root: [u8; 32], label: &str) -> Self {
        let db = std::env::temp_dir().join(format!("rdio-owner-keys-{}.db", Uuid::now_v7()));
        let engine = RdioEngine::new(
            "ws",
            0,
            DeviceIdentity::generate(),
            WorkspaceRootKey::from_bytes(root),
            LocalStore::open(&db).unwrap(),
            label,
        )
        .unwrap()
        .as_full_member()
        .unwrap();
        Self {
            engine,
            owner: DeviceIdentity::generate(),
            db,
        }
    }

    fn key(&self) -> String {
        public_b64(&self.owner)
    }

    fn proof(&self, device_id: &str) -> String {
        let signed = endorsed_key_proof_payload("ws", device_id, &self.key());
        B64.encode(self.owner.sign_detached(&signed))
    }

    fn sign(&self, draft: EndorsementDraft) -> PlaintextMessagePayload {
        let signature = self.owner.sign_detached(&draft.signing_payload());
        let attestation = OwnerAttestation {
            owner_pubkey_b64: self.key(),
            fingerprint: String::new(),
            signed_at: Timestamp::now(),
            auth_method: "touch_id".into(),
            signature_b64: B64.encode(signature),
        };
        draft.sign(attestation, "adam")
    }

    fn offer(&self) -> PlaintextMessagePayload {
        let proof = self.proof(&self.engine.device_id());
        self.engine
            .owner_key_offer("adam", "Adam's iPhone", &self.key(), &proof)
            .unwrap()
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.db);
    }
}

fn public_b64(key: &DeviceIdentity) -> String {
    B64.encode(key.public_identity().ed25519_public)
}

/// The message as the relay passes it on.
fn wire(seq_id: i64, sealed: PublishEnvelopeRequest, created_at: Timestamp) -> WireEnvelope {
    WireEnvelope {
        seq_id,
        protocol_version: sealed.protocol_version,
        workspace_id: sealed.workspace_id,
        channel_id: sealed.channel_id,
        message_id: sealed.message_id,
        sender_device_id: sealed.sender_device_id,
        key_epoch: sealed.key_epoch,
        nonce_b64: sealed.nonce_b64,
        ciphertext_b64: sealed.ciphertext_b64,
        signature_b64: sealed.signature_b64,
        created_at,
    }
}

/// A Mac that pinned its own key, and an iPhone of the same owner.
struct Pair {
    mac: Device,
    phone: Device,
    seq: Cell<i64>,
}

impl Pair {
    fn new() -> Self {
        let mac = Device::new([7; 32], "Mac");
        let phone = Device::new([7; 32], "Adam's iPhone");
        for (a, b) in [(&mac, &phone), (&phone, &mac)] {
            let peer = b.engine.identity.public_identity();
            a.engine.trust_peer(&peer, "other").unwrap();
        }
        mac.engine
            .store
            .trust_owner(&mac.key(), "adam", "")
            .unwrap();
        Self {
            mac,
            phone,
            seq: Cell::new(0),
        }
    }

    fn send(&self, from: &Device, payload: &PlaintextMessagePayload) {
        let channel = from.engine.private_channel().unwrap();
        self.deliver(
            from.engine.seal_message(&channel, payload).unwrap(),
            Timestamp::now(),
        );
    }

    /// Both devices get every message, as they would from the relay.
    fn deliver(&self, sealed: PublishEnvelopeRequest, created_at: Timestamp) {
        self.seq.set(self.seq.get() + 1);
        let wire = wire(self.seq.get(), sealed, created_at);
        self.mac.engine.ingest_envelope(&wire).unwrap();
        self.phone.engine.ingest_envelope(&wire).unwrap();
    }

    fn waiting(&self) -> Vec<OfferedOwnerKey> {
        self.mac.engine.waiting_owner_keys(&self.mac.key()).unwrap()
    }

    fn progress(&self) -> OwnerKeyProgress {
        self.phone
            .engine
            .owner_key_progress(&self.phone.key())
            .unwrap()
    }

    fn answer(&self) -> OfferedOwnerKey {
        let answer = self
            .mac
            .engine
            .owner_key_answer("adam", "Mac", &self.mac.key(), &self.phone.key())
            .unwrap();
        self.send(&self.mac, &answer);
        match self.progress() {
            OwnerKeyProgress::Answered(answers) => answers.into_iter().next().unwrap(),
            other => panic!("not answered: {other:?}"),
        }
    }

    fn approve_on_mac(&self) {
        let waiting = self.waiting().remove(0);
        let draft = self
            .mac
            .engine
            .draft_endorsement(&self.mac.key(), &self.phone.key(), &waiting.safety_number)
            .unwrap();
        self.send(&self.mac, &self.mac.sign(draft));
    }

    fn confirm_on_phone(&self, answer: &OfferedOwnerKey) {
        self.phone
            .engine
            .confirm_owner_key(
                &self.phone.key(),
                &answer.offer.owner_pubkey_b64,
                &answer.safety_number,
            )
            .unwrap();
    }

    /// Whether the Mac accepts an answer signed on the iPhone as the owner's.
    fn mac_accepts_phone(&self) -> bool {
        let receive = |payload: &PlaintextMessagePayload| {
            let store = self.mac.engine.store();
            let seq_id = store.max_seq_id().unwrap().max(10_000) + 1;
            self.mac
                .engine
                .seal_and_ingest_local(seq_id, "general", payload)
                .unwrap()
        };
        let mut request = PlaintextMessagePayload::chat("claude", "May I?");
        request.kind = MessageKind::ApprovalRequest;
        let mut payload = crate::approval_decision("adam", None, true, &receive(&request));
        let binding = payload.approval_binding.clone().unwrap();
        let signed_at = Timestamp::now();
        let signed = rdio_crypto::owner_approval_signing_payload(
            "ws",
            "general",
            "adam",
            &payload.body,
            None,
            &binding.request_message_id,
            &binding.request_sha256_hex,
            &signed_at.to_rfc3339(),
        );
        payload.owner_attestation = Some(OwnerAttestation {
            owner_pubkey_b64: self.phone.key(),
            fingerprint: String::new(),
            signed_at,
            auth_method: "face_id".into(),
            signature_b64: B64.encode(self.phone.owner.sign_detached(&signed)),
        });
        matches!(
            self.mac.engine.verify_owner_attestation(&receive(&payload)),
            OwnerVerification::VerifiedPinned { .. }
        )
    }
}

#[test]
fn a_phone_approves_after_both_screens_showed_the_same_number() {
    let pair = Pair::new();
    assert_eq!(pair.progress(), OwnerKeyProgress::NotOffered);
    pair.send(&pair.phone, &pair.phone.offer());
    assert_eq!(pair.progress(), OwnerKeyProgress::Offered);
    let waiting = pair.waiting();
    let answer = pair.answer();
    assert_eq!(waiting[0].safety_number, answer.safety_number);
    assert_eq!(waiting[0].offer.label, "Adam's iPhone");
    assert!(!answer.is_pinned && !pair.mac_accepts_phone());

    pair.confirm_on_phone(&answer);
    assert!(matches!(pair.progress(), OwnerKeyProgress::Answered(a) if a[0].is_pinned));
    pair.approve_on_mac();
    assert_eq!(pair.progress(), OwnerKeyProgress::Ready);
    assert!(pair.mac_accepts_phone());
    assert_eq!(pair.waiting(), []);
}

#[test]
fn the_mac_may_confirm_first() {
    let pair = Pair::new();
    pair.send(&pair.phone, &pair.phone.offer());
    let answer = pair.answer();
    pair.approve_on_mac();
    // The iPhone does not believe a key that its owner has not confirmed there.
    assert_ne!(pair.progress(), OwnerKeyProgress::Ready);
    pair.confirm_on_phone(&answer);
    assert_eq!(pair.progress(), OwnerKeyProgress::Ready);
}

#[test]
fn a_replaced_key_changes_the_number_and_a_wrong_number_changes_nothing() {
    let pair = Pair::new();
    pair.send(&pair.phone, &pair.phone.offer());
    let answer = pair.answer();
    let (mac, phone) = (&pair.mac, &pair.phone);
    let stranger = public_b64(&DeviceIdentity::generate());
    let replaced = mac.engine.waiting_owner_keys(&stranger).unwrap().remove(0);
    assert_ne!(replaced.safety_number, answer.safety_number);
    assert!(matches!(
        mac.engine
            .draft_endorsement(&mac.key(), &phone.key(), &replaced.safety_number),
        Err(EngineError::SafetyNumberMismatch)
    ));
    assert!(matches!(
        phone
            .engine
            .confirm_owner_key(&phone.key(), &mac.key(), &replaced.safety_number),
        Err(EngineError::SafetyNumberMismatch)
    ));
    assert_eq!(phone.engine.store.list_trusted_owners().unwrap(), []);
}

/// The Mac app does its half after Touch ID, so this does what `approve_owner_key` does.
#[test]
fn comparing_the_number_also_shows_that_a_device_paired_long_ago_is_the_owners() {
    let pair = Pair::new();
    let (mac, phone) = (&pair.mac.engine, &pair.phone.engine);
    let (mac_id, phone_id) = (mac.device_id(), phone.device_id());
    pair.send(&pair.phone, &pair.phone.offer());
    let answer = pair.answer();
    assert!(!mac.is_own_device(&phone_id) && !phone.is_own_device(&mac_id));

    let wrong = phone.confirm_owner_key(&pair.phone.key(), &pair.mac.key(), "0000");
    assert!(matches!(wrong, Err(EngineError::SafetyNumberMismatch)));
    assert!(!phone.is_own_device(&mac_id));
    pair.confirm_on_phone(&answer);
    assert!(phone.is_own_device(&mac_id));

    let draft = mac
        .draft_endorsement(&pair.mac.key(), &pair.phone.key(), &answer.safety_number)
        .unwrap();
    assert_eq!(draft.device_id(), phone_id);
    assert!(!mac.is_own_device(&phone_id));
    mac.recognize_own_device(draft.device_id(), draft.label())
        .unwrap();
    assert!(mac.is_own_device(&phone_id));
}

#[test]
fn a_device_that_was_never_seen_is_not_recognized() {
    let pair = Pair::new();
    let unknown = DeviceIdentity::generate().device_id();
    let recognized = pair.mac.engine.recognize_own_device(&unknown, "Mac");
    assert!(matches!(recognized, Err(EngineError::OwnerKeyOfferClosed)));
    assert!(!pair.mac.engine.is_own_device(&unknown));
}

#[test]
fn the_number_belongs_to_one_workspace() {
    let (mac, phone) = ([1; 32], [2; 32]);
    let number = owner_keys_safety_number("ws", &mac, "mac", &phone, "phone");
    assert_eq!(number.len(), 29);
    for other in [
        owner_keys_safety_number("ws", &phone, "mac", &mac, "phone"),
        owner_keys_safety_number("other", &mac, "mac", &phone, "phone"),
        owner_keys_safety_number("ws", &mac, "mac", &phone, "other"),
        owner_keys_safety_number("ws", &mac, "other", &phone, "phone"),
        owner_keys_safety_number("ws", &mac, "phone", &phone, "mac"),
        owner_keys_safety_number("ws", &mac, "mac", &[3; 32], "phone"),
    ] {
        assert_ne!(number, other);
    }
}

/// Revokes the iPhone's key on the Mac alone, as when the relay cannot be reached.
fn revoke_offline(pair: &Pair) {
    let draft = pair.mac.engine.draft_revocation(&pair.phone.key()).unwrap();
    let message = pair.mac.sign(draft);
    pair.mac.engine.keep_revocation(&message).unwrap();
}

#[test]
fn a_revocation_counts_at_once_and_is_sent_until_the_others_can_have_it() {
    let pair = Pair::new();
    pair.send(&pair.phone, &pair.phone.offer());
    let answer = pair.answer();
    pair.confirm_on_phone(&answer);
    pair.approve_on_mac();
    let repeats = || pair.mac.engine.revocations_to_repeat().unwrap();
    assert_eq!(repeats(), []);

    revoke_offline(&pair);
    assert!(!pair.mac_accepts_phone());
    assert_eq!(pair.progress(), OwnerKeyProgress::Ready);
    // Clearing every channel must not forget it.
    pair.mac.engine.store.delete_channel("general").unwrap();
    let missed = repeats();
    assert_eq!(missed.len(), 1);
    pair.send(&pair.mac, &missed[0]);
    assert_eq!(pair.progress(), OwnerKeyProgress::Revoked);
    assert_eq!(repeats(), []);

    // The relay forgets messages, so an old one does not count as sent.
    pair.mac.engine.store.delete_channel("general").unwrap();
    let sealed = pair.mac.engine.seal_message("general", &missed[0]).unwrap();
    pair.deliver(sealed, Timestamp::now() - Duration::days(4));
    assert_eq!(repeats().len(), 1);
}

#[test]
fn only_a_signed_revocation_can_be_kept() {
    let pair = Pair::new();
    pair.send(&pair.phone, &pair.phone.offer());
    pair.approve_on_mac();
    let draft = pair.mac.engine.draft_revocation(&pair.phone.key()).unwrap();
    let forged = pair.phone.sign(draft);
    assert!(pair.mac.engine.keep_revocation(&forged).is_err());
    assert!(pair
        .mac
        .engine
        .keep_revocation(&pair.phone.offer())
        .is_err());
    assert!(pair.mac_accepts_phone());
}

#[test]
fn an_endorsed_phone_cannot_give_agents_standing_permissions() {
    let pair = Pair::new();
    pair.send(&pair.phone, &pair.phone.offer());
    pair.approve_on_mac();
    assert!(pair.mac_accepts_phone());
    let accepted = |owner: &Device| {
        let signed_at = Timestamp::now();
        let signed = rdio_crypto::grant_signing_payload(
            "ws",
            "general",
            "g1",
            "claude",
            &["adam".to_owned()],
            &["post".to_owned()],
            None,
            false,
            &signed_at.to_rfc3339(),
        );
        let grant = rdio_protocol::DelegationGrant {
            grant_id: "g1".into(),
            workspace_id: "ws".into(),
            channel_id: "general".into(),
            grantee: "claude".into(),
            directed_by: vec!["adam".into()],
            scopes: vec!["post".into()],
            expires_at: None,
            revoked: false,
            attestation: OwnerAttestation {
                owner_pubkey_b64: owner.key(),
                fingerprint: String::new(),
                signed_at,
                auth_method: "face_id".into(),
                signature_b64: B64.encode(owner.owner.sign_detached(&signed)),
            },
        };
        matches!(
            pair.mac.engine.verify_delegation_grant(&grant),
            OwnerVerification::VerifiedPinned { .. }
        )
    };
    assert!(accepted(&pair.mac));
    assert!(!accepted(&pair.phone));
    let pinned = pair.mac.engine.store.list_trusted_owners().unwrap();
    assert!(pinned
        .iter()
        .all(|owner| owner.owner_pubkey_b64 != pair.phone.key()));
}

/// Another device of the workspace shows the Mac's public key as its own.
#[test]
fn the_number_names_the_device_that_really_answered() {
    let pair = Pair::new();
    pair.send(&pair.phone, &pair.phone.offer());
    let number = pair.waiting()[0].safety_number.clone();
    let other = Device::new([7; 32], "Other");
    let phone = &pair.phone.engine;
    phone
        .trust_peer(&other.engine.identity.public_identity(), "Other")
        .unwrap();
    let claim = |device_id: String| {
        let mut payload = notice("adam", String::new());
        let key = pair.phone.key();
        let mut answer = other
            .engine
            .own_offer("Mac", &pair.mac.key(), None, Some(&key));
        answer.device_id = device_id;
        payload.owner_key_offer = Some(Box::new(answer));
        let seq = pair.seq.get() + 1;
        pair.seq.set(seq);
        let sealed = other.engine.seal_message("general", &payload).unwrap();
        phone
            .ingest_envelope(&wire(seq, sealed, Timestamp::now()))
            .unwrap();
        phone.owner_key_answers(&key).unwrap()
    };
    // It cannot name the Mac's device, and naming its own changes the number.
    assert_eq!(claim(pair.mac.engine.device_id()), []);
    let shown = claim(other.engine.device_id());
    assert_ne!(shown[0].safety_number, number);
    assert!(matches!(
        phone.confirm_owner_key(&pair.phone.key(), &pair.mac.key(), &number),
        Err(EngineError::SafetyNumberMismatch)
    ));
}

#[test]
fn each_mac_has_its_own_number() {
    let pair = Pair::new();
    let second = Device::new([7; 32], "Second Mac");
    let id = pair.phone.engine.identity.public_identity();
    second.engine.trust_peer(&id, "phone").unwrap();
    let sealed = pair
        .phone
        .engine
        .seal_message("general", &pair.phone.offer())
        .unwrap();
    second
        .engine
        .ingest_envelope(&wire(1, sealed.clone(), Timestamp::now()))
        .unwrap();
    pair.deliver(sealed, Timestamp::now());
    let numbers = second.engine.waiting_owner_keys(&second.key()).unwrap();
    assert_ne!(numbers[0].safety_number, pair.waiting()[0].safety_number);
}

#[test]
fn an_old_offer_is_over() {
    let pair = Pair::new();
    let channel = pair.phone.engine.private_channel().unwrap();
    let sealed = pair
        .phone
        .engine
        .seal_message(&channel, &pair.phone.offer())
        .unwrap();
    pair.deliver(sealed, Timestamp::now() - Duration::minutes(16));
    assert_eq!(pair.waiting(), []);
    assert_eq!(pair.progress(), OwnerKeyProgress::NotOffered);
}

#[test]
fn an_offer_counts_only_from_the_device_that_holds_the_key() {
    let pair = Pair::new();
    let sender = pair.phone.engine.device_id();
    let change = |edit: &dyn Fn(&mut OwnerKeyOffer)| {
        let mut payload = pair.phone.offer();
        edit(payload.owner_key_offer.as_mut().unwrap());
        pair.send(&pair.phone, &payload);
        assert_eq!(pair.waiting(), []);
    };
    // A valid proof for another device, a proof by another key, none, and another workspace.
    change(&|offer| {
        offer.device_id = "forged".into();
        offer.key_proof_b64 = Some(pair.phone.proof("forged"));
    });
    change(&|offer| offer.key_proof_b64 = Some(pair.mac.proof(&sender)));
    change(&|offer| offer.key_proof_b64 = None);
    change(&|offer| offer.workspace_id = "other".into());
    change(&|offer| offer.owner_pubkey_b64 = "not a key".into());
    assert!(matches!(
        pair.phone
            .engine
            .owner_key_offer("adam", "x", &pair.phone.key(), &pair.mac.proof(&sender)),
        Err(EngineError::OwnerKeyUnproven)
    ));
}

#[test]
fn guests_of_a_shared_channel_cannot_offer_or_answer() {
    let pair = Pair::new();
    let shared = ChannelKey::generate();
    for device in [&pair.mac, &pair.phone] {
        device
            .engine
            .install_channel_key("shared", 0, shared.clone());
    }
    let sealed = pair
        .phone
        .engine
        .seal_message("shared", &pair.phone.offer())
        .unwrap();
    pair.deliver(sealed, Timestamp::now());
    assert_eq!(pair.waiting(), []);
    // The newest channel is shared, so what the owner's devices tell each other goes elsewhere.
    assert_eq!(pair.phone.engine.private_channel().unwrap(), "general");
    pair.phone.engine.install_channel_key("general", 0, shared);
    assert_eq!(
        pair.phone.engine.private_channel().unwrap(),
        OWN_DEVICES_CHANNEL
    );
    let shared = ChannelKey::generate();
    pair.phone
        .engine
        .install_channel_key(OWN_DEVICES_CHANNEL, 0, shared);
    assert!(matches!(
        pair.phone.engine.private_channel(),
        Err(EngineError::NoPrivateChannel)
    ));
}

#[test]
fn a_revoked_key_never_comes_back() {
    let pair = Pair::new();
    pair.send(&pair.phone, &pair.phone.offer());
    let answer = pair.answer();
    pair.confirm_on_phone(&answer);
    pair.approve_on_mac();
    assert_eq!(pair.waiting().len(), 0);
    let endorsed = pair
        .mac
        .engine
        .store
        .list_endorsed_owner_keys("ws")
        .unwrap();
    assert_eq!(endorsed[0].device_id, pair.phone.engine.device_id());

    let draft = pair.mac.engine.draft_revocation(&pair.phone.key()).unwrap();
    pair.send(&pair.mac, &pair.mac.sign(draft));
    assert_eq!(pair.progress(), OwnerKeyProgress::Revoked);
    assert!(!pair.mac_accepts_phone());
    pair.send(&pair.phone, &pair.phone.offer());
    assert_eq!(pair.waiting(), []);
    // Applying everything once more must not bring it back either.
    pair.confirm_on_phone(&answer);
    assert_eq!(pair.progress(), OwnerKeyProgress::Revoked);
}

#[test]
fn an_older_offer_shown_again_leads_to_the_same_number() {
    let pair = Pair::new();
    let channel = pair.phone.engine.private_channel().unwrap();
    let offer = pair.phone.offer();
    let sealed = pair.phone.engine.seal_message(&channel, &offer).unwrap();
    pair.deliver(sealed.clone(), Timestamp::now());
    pair.deliver(sealed, Timestamp::now());
    assert_eq!(pair.waiting().len(), 1);
}
