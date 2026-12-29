//! Uses the Postgres server in `RDIO_TEST_POSTGRES_URL` if set, and SQLite otherwise.

#![allow(clippy::unwrap_used)]

use axum::{body::Body, http::Request};
use serde_json::json;

use super::*;
use crate::{
    blob_routes::tests::{Fixture, Reply},
    channel_keys::MAX_CHANNEL_KEYS,
};

fn key(channel_id: &str, generation: u32, ciphertext: &str) -> Value {
    json!({
        "channel_id": channel_id, "key_epoch": 0, "generation": generation,
        "sealed": { "nonce_b64": "n", "ciphertext_b64": ciphertext },
    })
}

async fn save(relay: &Fixture, token: &str, key: &Value) -> Reply {
    let request =
        Request::put(relay.url("channel-keys")).header("content-type", "application/json");
    let body = Body::from(key.to_string());
    relay.send(token, request, body).await
}

async fn delete_channel(relay: &Fixture, channel: &str) {
    let request = Request::delete(relay.url(&format!("channels/{channel}")));
    let reply = relay.send(&relay.owner, request, Body::empty()).await;
    assert_eq!(reply.status, StatusCode::OK);
}

async fn list(relay: &Fixture) -> ChannelKeyList {
    let reply = relay.get(&relay.owner, "channel-keys").await;
    assert_eq!(reply.status, StatusCode::OK);
    serde_json::from_value(reply.json()).unwrap()
}

#[tokio::test]
async fn only_full_members_can_read_or_store_keys() {
    let relay = Fixture::new().await;
    for token in [&relay.guest, &relay.stranger] {
        let listed = relay.get(token, "channel-keys").await;
        assert_eq!(listed.status, StatusCode::FORBIDDEN);
        let saved = save(&relay, token, &key("shared", 1, "theirs")).await;
        assert_eq!(saved.status, StatusCode::FORBIDDEN);
    }
    let saved = save(&relay, "nobody", &key("shared", 1, "theirs")).await;
    assert_eq!(saved.status, StatusCode::UNAUTHORIZED);
    assert_eq!(list(&relay).await.keys, []);
}

#[tokio::test]
async fn the_first_key_wins_and_the_loser_is_told() {
    let relay = Fixture::new().await;
    let first = key("shared", 1, "first");
    let replies = [
        &first,
        &key("shared", 1, "second"),
        &key("shared", 2, "third"),
    ];
    for offered in replies {
        assert_eq!(save(&relay, &relay.owner, offered).await.json(), first);
    }
    assert_eq!(json!(list(&relay).await.keys), json!([first]));
}

#[tokio::test(flavor = "multi_thread")]
async fn devices_racing_to_store_a_key_all_get_the_same_one() {
    let relay = std::sync::Arc::new(Fixture::new().await);
    let racers = (0..16).map(|n| {
        let relay = relay.clone();
        tokio::spawn(async move {
            let mine = key("shared", 1, &n.to_string());
            save(&relay, &relay.owner, &mine).await.json()
        })
    });
    let mut answers = Vec::new();
    for racer in racers.collect::<Vec<_>>() {
        answers.push(racer.await.unwrap());
    }
    answers.dedup();
    assert_eq!(answers.len(), 1);
    assert_eq!(json!(list(&relay).await.keys), json!(answers));
}

#[tokio::test]
async fn deleting_a_channel_removes_its_key_and_refuses_it_from_then_on() {
    let relay = Fixture::new().await;
    save(&relay, &relay.owner, &key("shared", 1, "old")).await;
    save(&relay, &relay.owner, &key("other", 1, "kept")).await;
    delete_channel(&relay, "shared").await;

    let deleted =
        json!({ "channel_id": "shared", "key_epoch": 0, "generation": 1, "sealed": null });
    let kept = key("other", 1, "kept");
    let listed = list(&relay).await;
    assert_eq!(json!(listed.keys), json!([kept, deleted]));
    assert_eq!(listed.shared_channels, []);

    let late = save(&relay, &relay.owner, &key("shared", 1, "old")).await;
    assert_eq!(late.json(), deleted);
    let again = key("shared", 2, "new");
    assert_eq!(save(&relay, &relay.owner, &again).await.json(), again);
}

#[tokio::test]
async fn clearing_a_channel_keeps_its_key() {
    let relay = Fixture::new().await;
    let kept = key("shared", 1, "kept");
    save(&relay, &relay.owner, &kept).await;
    let cleared = relay
        .post(&relay.owner, "channels/shared/clear", &json!({}))
        .await;
    assert_eq!(cleared.status, StatusCode::OK);
    assert_eq!(json!(list(&relay).await.keys), json!([kept]));
}

#[tokio::test]
async fn invites_reveal_that_a_channel_is_shared() {
    let relay = Fixture::new().await;
    let shared = list(&relay).await.shared_channels;
    assert_eq!(shared.len(), 1);
    assert_eq!(shared[0].channel_id, "shared");
    assert_eq!(shared[0].shared_by_device_id, "mac");
}

#[tokio::test]
async fn malformed_keys_are_refused() {
    let relay = Fixture::new().await;
    let mut unsealed = key("shared", 1, "c");
    unsealed["sealed"] = Value::Null;
    let bad = [
        key("", 1, "c"),
        key(&"c".repeat(MAX_CHANNEL_ID_BYTES + 1), 1, "c"),
        key("a\nb", 1, "c"),
        key("shared", 0, "c"),
        key("shared", 1, ""),
        key("shared", 1, &"c".repeat(MAX_FIELD_BYTES + 1)),
        unsealed,
    ];
    for offered in bad {
        let reply = save(&relay, &relay.owner, &offered).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{offered}");
    }
}

#[tokio::test]
async fn a_workspace_cannot_store_keys_without_end() {
    let relay = Fixture::new().await;
    for n in 0..MAX_CHANNEL_KEYS {
        let offered = serde_json::from_value(key(&format!("c{n}"), 1, "c")).unwrap();
        let saved = relay.db.save_channel_key(&relay.workspace, &offered).await;
        assert!(saved.is_ok());
    }
    let refused = save(&relay, &relay.owner, &key("one-more", 1, "c")).await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    // Channels that already have a key are not affected.
    let known = save(&relay, &relay.owner, &key("c0", 1, "c")).await;
    assert_eq!(known.status, StatusCode::OK);
}

fn grant(
    workspace_id: &str,
    channel_id: &str,
    key_epoch: u32,
    grantor: &str,
    recipient: &str,
) -> Value {
    json!({
        "workspace_id": workspace_id,
        "channel_id": channel_id,
        "key_epoch": key_epoch,
        "grantor_device_id": grantor,
        "recipient_device_id": recipient,
        "ephemeral_x25519_public_b64": "ephem",
        "nonce_b64": "nonce",
        "ciphertext_b64": "cipher",
        "signature_b64": "sig",
    })
}

async fn save_grant(relay: &Fixture, token: &str, body: &Value) -> Reply {
    let request =
        Request::put(relay.url("channel-key-grants")).header("content-type", "application/json");
    relay
        .send(token, request, Body::from(body.to_string()))
        .await
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn channel_key_grants_enforce_scope_ownership_and_channel_deletion() {
    let relay = Fixture::new().await;
    // Register the owner's inviter device and the guest's device on the relay.
    let reg_owner = relay
        .post(
            &relay.owner,
            "devices",
            &json!({
                "device_id": "mac",
                "label": "Mac",
                "ed25519_public_b64": "mac-ed",
                "x25519_public_b64": "mac-x",
                "kind": "mac"
            }),
        )
        .await;
    assert_eq!(reg_owner.status, StatusCode::CREATED);
    let reg_guest = relay
        .post(
            &relay.guest,
            "devices",
            &json!({
                "device_id": "guest-dev",
                "label": "Guest",
                "ed25519_public_b64": "g-ed",
                "x25519_public_b64": "g-x",
                "kind": "mac"
            }),
        )
        .await;
    assert_eq!(reg_guest.status, StatusCode::CREATED);

    let g1 = grant(&relay.workspace, "shared", 1, "mac", "guest-dev");
    let g2 = grant(&relay.workspace, "shared", 2, "mac", "guest-dev");
    let g_other_ch = grant(&relay.workspace, "private", 1, "mac", "guest-dev");
    let g_other_dev = grant(&relay.workspace, "shared", 1, "mac", "mac");

    // Guests and strangers cannot upload grants; spoofing another device is forbidden; epoch 0 is bad.
    assert_eq!(
        save_grant(&relay, &relay.guest, &g1).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        save_grant(&relay, &relay.stranger, &g1).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        save_grant(
            &relay,
            &relay.owner,
            &grant(&relay.workspace, "shared", 1, "guest-dev", "guest-dev"),
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        save_grant(
            &relay,
            &relay.owner,
            &grant(&relay.workspace, "shared", 0, "mac", "guest-dev"),
        )
        .await
        .status,
        StatusCode::BAD_REQUEST
    );

    // Owner uploads grants cleanly (and repeat is idempotent).
    for item in [&g1, &g1, &g2, &g_other_ch, &g_other_dev] {
        assert_eq!(
            save_grant(&relay, &relay.owner, item).await.status,
            StatusCode::NO_CONTENT
        );
    }

    // Stranger cannot read grants.
    assert_eq!(
        relay
            .get(&relay.stranger, "channel-key-grants")
            .await
            .status,
        StatusCode::FORBIDDEN
    );

    // Guest sees ONLY its own device's grants for #shared (never #private, never another device).
    let guest_all = relay
        .get(
            &relay.guest,
            "channel-key-grants?device_id=guest-dev&after_epoch=0",
        )
        .await;
    assert_eq!(guest_all.status, StatusCode::OK);
    assert_eq!(guest_all.json(), json!([g1, g2]));

    let guest_after_1 = relay
        .get(
            &relay.guest,
            "channel-key-grants?device_id=guest-dev&after_epoch=1",
        )
        .await;
    assert_eq!(guest_after_1.status, StatusCode::OK);
    assert_eq!(guest_after_1.json(), json!([g2]));

    // Asking for another account's device_id returns empty (no leak).
    let guest_for_mac = relay
        .get(
            &relay.guest,
            "channel-key-grants?device_id=mac&after_epoch=0",
        )
        .await;
    assert_eq!(guest_for_mac.status, StatusCode::OK);
    assert_eq!(guest_for_mac.json(), json!([]));

    // Deleting #shared wipes #shared's grants while leaving #private untouched.
    delete_channel(&relay, "shared").await;
    let guest_after_del = relay
        .get(
            &relay.guest,
            "channel-key-grants?device_id=guest-dev&after_epoch=0",
        )
        .await;
    assert_eq!(guest_after_del.json(), json!([]));
    let owner_remaining = relay
        .get(&relay.owner, "channel-key-grants?after_epoch=0")
        .await;
    assert_eq!(owner_remaining.json(), json!([g_other_ch]));
}
