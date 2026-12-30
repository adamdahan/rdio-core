//! Trying to send a message again without sending it twice.
//!
//! When the relay's answer is lost, nobody knows whether it stored the message. Every attempt
//! therefore uses the same message ID, and the relay stores an ID only once. Each attempt is sealed
//! again, with a new nonce and the current key.

use rdio_protocol::{
    PublishEnvelopeRequest, WireEnvelope, ALREADY_SENT, KEY_REPLACED, MESSAGES_FULL,
    MESSAGE_DELETED,
};
use serde::Deserialize;

use super::SyncError;

#[derive(Deserialize)]
struct Refusal {
    code: String,
    envelope: Option<WireEnvelope>,
}

/// Turns the answer that this message was already sent into the message the relay has.
///
/// Older relays do not say whose message has the ID, so that stays an error.
pub(super) fn recognize_refusal(
    sent: &PublishEnvelopeRequest,
    error: SyncError,
) -> Result<WireEnvelope, SyncError> {
    let SyncError::RelayStatus { status, body } = &error else {
        return Err(error);
    };
    let refusal = serde_json::from_str::<Refusal>(body).ok();
    match refusal.as_ref().map(|refusal| refusal.code.as_str()) {
        Some(MESSAGE_DELETED) => return Err(SyncError::MessageDeleted),
        Some(MESSAGES_FULL) => return Err(SyncError::MessagesFull),
        Some(KEY_REPLACED) => return Err(SyncError::KeyReplaced),
        Some(ALREADY_SENT) => {
            let stored = refusal.and_then(|refusal| refusal.envelope);
            if let Some(stored) = stored.filter(|stored| is_same_message(sent, stored)) {
                return Ok(stored);
            }
        }
        _ => {}
    }
    Err(if *status == 409 {
        SyncError::MessageIdTaken
    } else {
        error
    })
}

/// Its signature, which covers these fields, is checked when the message is decrypted.
fn is_same_message(sent: &PublishEnvelopeRequest, stored: &WireEnvelope) -> bool {
    sent.workspace_id == stored.workspace_id
        && sent.channel_id == stored.channel_id
        && sent.message_id == stored.message_id
        && sent.sender_device_id == stored.sender_device_id
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use rdio_protocol::Timestamp;
    use serde_json::{json, Value};

    use super::*;

    fn sent() -> PublishEnvelopeRequest {
        PublishEnvelopeRequest {
            protocol_version: 1,
            workspace_id: "home".into(),
            channel_id: "general".into(),
            message_id: "m".into(),
            sender_device_id: "phone".into(),
            key_epoch: 1,
            nonce_b64: "new".into(),
            ciphertext_b64: "new".into(),
            signature_b64: "new".into(),
        }
    }

    fn already_sent(change: (&str, &str)) -> Value {
        let mut envelope = json!({
            "seq_id": 7, "protocol_version": 1, "workspace_id": "home", "channel_id": "general",
            "message_id": "m", "sender_device_id": "phone", "key_epoch": 0, "nonce_b64": "old",
            "ciphertext_b64": "old", "signature_b64": "old", "created_at": Timestamp::now(),
        });
        envelope[change.0] = change.1.into();
        json!({ "error": "e", "code": ALREADY_SENT, "envelope": envelope })
    }

    fn answer(status: u16, body: &Value) -> Result<WireEnvelope, SyncError> {
        let body = body.to_string();
        recognize_refusal(&sent(), SyncError::RelayStatus { status, body })
    }

    #[test]
    fn an_earlier_attempt_counts_as_sent() {
        let stored = answer(409, &already_sent(("nonce_b64", "old"))).unwrap();
        assert_eq!(stored.seq_id, 7);
    }

    #[test]
    fn an_answer_about_another_message_does_not_count_as_sent() {
        for field in [
            "workspace_id",
            "channel_id",
            "message_id",
            "sender_device_id",
        ] {
            let answer = answer(409, &already_sent((field, "other")));
            assert!(matches!(answer, Err(SyncError::MessageIdTaken)), "{field}");
        }
        for body in [
            json!({ "code": ALREADY_SENT }),
            json!({ "error": "old relay" }),
        ] {
            assert!(matches!(answer(409, &body), Err(SyncError::MessageIdTaken)));
        }
    }

    #[test]
    fn other_refusals_stay_as_they_are() {
        let deleted = answer(410, &json!({ "error": "e", "code": MESSAGE_DELETED }));
        assert!(matches!(deleted, Err(SyncError::MessageDeleted)));
        let replaced = answer(412, &json!({ "error": "e", "code": KEY_REPLACED }));
        assert!(matches!(replaced, Err(SyncError::KeyReplaced)));
        let full = answer(507, &json!({ "error": "e", "code": MESSAGES_FULL }));
        assert!(matches!(full, Err(SyncError::MessagesFull)));
        let other = answer(500, &json!({ "error": "e" }));
        assert!(matches!(
            other,
            Err(SyncError::RelayStatus { status: 500, .. })
        ));
    }
}
