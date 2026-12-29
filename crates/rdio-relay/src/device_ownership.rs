//! Which account each device belongs to.

/// Assigns devices registered before accounts were recorded: to the guest whose invite was granted
/// for that exact device, or else to the workspace owner. An unassigned device could be taken over
/// by the first account that names it.
pub(crate) const ASSIGN_UNOWNED_DEVICES: &str = "
UPDATE devices SET account_id = COALESCE(
    (SELECT MIN(i.joiner_account_id) FROM channel_invites i
     WHERE i.workspace_id = devices.workspace_id
       AND i.status = 'granted'
       AND i.joiner_device_id = devices.device_id
       AND i.joiner_ed25519_public_b64 = devices.ed25519_public_b64),
    (SELECT w.owner_account_id FROM workspaces w WHERE w.workspace_id = devices.workspace_id)
) WHERE account_id = ''";

/// Why a device could not be registered.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RegisterDeviceError {
    OwnedByAnotherAccount,
    /// Its owner removed it from this workspace.
    Removed,
    AccountDeleted,
    Database(String),
}

/// Why a device's receipt was not recorded.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ReceiptError {
    /// Message numbers start at 1.
    InvalidNumber,
    /// Not registered in this workspace, or registered to another account.
    NotYourDevice,
    Database(String),
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::path::PathBuf;

    use rdio_protocol::Timestamp;
    use rdio_protocol::{
        AcceptChannelInviteRequest, CreateChannelInviteRequest, DeviceKind, RegisterDeviceRequest,
        RelayChannelKeyGrant,
    };
    use time::Duration;
    use uuid::Uuid;

    use super::*;
    use crate::RelayDb;

    /// An owner with a Mac, and a guest whose iPhone was granted one shared channel.
    ///
    /// Uses the Postgres server in `RDIO_TEST_POSTGRES_URL` if set, and SQLite otherwise.
    struct Fixture {
        db: RelayDb,
        path: PathBuf,
        workspace: String,
        owner: String,
        guest: String,
    }

    fn postgres() -> Option<String> {
        std::env::var("RDIO_TEST_POSTGRES_URL").ok()
    }

    async fn open(path: &std::path::Path) -> RelayDb {
        match postgres() {
            Some(url) => RelayDb::connect_postgres(&url).await.unwrap(),
            None => RelayDb::open(path).unwrap(),
        }
    }

    fn device(id: &str) -> RegisterDeviceRequest {
        RegisterDeviceRequest {
            device_id: id.into(),
            label: id.into(),
            ed25519_public_b64: format!("{id}-ed"),
            x25519_public_b64: format!("{id}-x"),
            kind: DeviceKind::Unknown,
            keys_signature_b64: None,
        }
    }

    impl Fixture {
        async fn new() -> Self {
            let id = Uuid::now_v7();
            let path = std::env::temp_dir().join(format!("rdio-ownership-{id}.db"));
            let db = open(&path).await;
            let owner = db
                .create_account(&format!("owner-{id}@example.com"), "h", &format!("o-{id}"))
                .await
                .unwrap();
            let guest = db
                .create_account(&format!("guest-{id}@example.com"), "h", &format!("g-{id}"))
                .await
                .unwrap();
            let workspace = db
                .create_workspace(&owner, "Home")
                .await
                .unwrap()
                .workspace_id;
            let fixture = Self {
                db,
                path,
                workspace,
                owner,
                guest,
            };
            fixture.register(&fixture.owner, "mac").await.unwrap();
            fixture.invite_guest("phone").await;
            fixture
        }

        async fn register(&self, account: &str, id: &str) -> Result<(), RegisterDeviceError> {
            self.db
                .register_device(&self.workspace, account, &device(id))
                .await
                .map(|_| ())
        }

        async fn can_acknowledge(&self, account: &str, id: &str) -> bool {
            self.db
                .ack_device_delivery(&self.workspace, account, id, 1)
                .await
                .is_ok()
        }

        async fn invite_guest(&self, id: &str) {
            let invite = self
                .db
                .create_channel_invite(
                    &self.workspace,
                    "shared",
                    &CreateChannelInviteRequest {
                        inviter_device_id: "mac".into(),
                        inviter_label: "mac".into(),
                        inviter_ed25519_public_b64: "mac-ed".into(),
                        inviter_x25519_public_b64: "mac-x".into(),
                        wakeup_policy: "approve_first".into(),
                        max_turns: 10,
                    },
                )
                .await
                .unwrap();
            let joiner = device(id);
            self.db
                .accept_channel_invite(
                    &invite.invite_code,
                    &self.guest,
                    &AcceptChannelInviteRequest {
                        device_id: joiner.device_id,
                        label: joiner.label,
                        ed25519_public_b64: joiner.ed25519_public_b64,
                        x25519_public_b64: joiner.x25519_public_b64,
                        enrollment_nonce: "nonce".into(),
                        enrollment_expires_at: (Timestamp::now() + Duration::hours(1)).to_rfc3339(),
                        enrollment_signature_b64: "signature".into(),
                    },
                )
                .await
                .unwrap();
            self.db
                .grant_channel_invite(
                    &invite.invite_code,
                    &RelayChannelKeyGrant {
                        workspace_id: self.workspace.clone(),
                        channel_id: "shared".into(),
                        key_epoch: 0,
                        grantor_device_id: "mac".into(),
                        recipient_device_id: id.into(),
                        ephemeral_x25519_public_b64: "e".into(),
                        nonce_b64: "n".into(),
                        ciphertext_b64: "c".into(),
                        signature_b64: "s".into(),
                    },
                )
                .await
                .unwrap();
        }

        /// Makes the database look as it did before accounts were recorded, then restarts.
        async fn upgrade_from_before_accounts(&mut self) {
            if let Some(url) = postgres() {
                let pool = sqlx::PgPool::connect(&url).await.unwrap();
                sqlx::query("UPDATE devices SET account_id = '' WHERE workspace_id = $1")
                    .bind(&self.workspace)
                    .execute(&pool)
                    .await
                    .unwrap();
            } else {
                rusqlite::Connection::open(&self.path)
                    .unwrap()
                    .execute("UPDATE devices SET account_id = ''", [])
                    .unwrap();
            }
            self.db = open(&self.path).await;
        }

        async fn assert_each_account_controls_only_its_own_device(&self) {
            for (account, own, other) in
                [(&self.owner, "mac", "phone"), (&self.guest, "phone", "mac")]
            {
                assert_eq!(
                    self.register(account, other).await,
                    Err(RegisterDeviceError::OwnedByAnotherAccount)
                );
                assert!(!self.can_acknowledge(account, other).await);
                assert_eq!(self.register(account, own).await, Ok(()));
                assert!(self.can_acknowledge(account, own).await);
            }
        }
    }

    #[tokio::test]
    async fn a_guests_device_is_theirs_as_soon_as_the_invite_is_granted() {
        let fixture = Fixture::new().await;
        fixture
            .assert_each_account_controls_only_its_own_device()
            .await;
    }

    #[tokio::test]
    async fn upgrading_gives_existing_devices_to_the_right_account() {
        let mut fixture = Fixture::new().await;
        fixture.upgrade_from_before_accounts().await;
        fixture
            .assert_each_account_controls_only_its_own_device()
            .await;
    }

    #[tokio::test]
    async fn an_invite_cannot_claim_the_owners_device() {
        let mut fixture = Fixture::new().await;
        fixture.invite_guest("mac").await;
        fixture
            .assert_each_account_controls_only_its_own_device()
            .await;
        fixture.db = open(&fixture.path).await;
        fixture
            .assert_each_account_controls_only_its_own_device()
            .await;
    }

    #[tokio::test]
    async fn a_device_keeps_its_kind_when_an_older_version_registers_it_again() {
        let fixture = Fixture::new().await;
        for (sent, listed) in [
            (DeviceKind::Unknown, DeviceKind::Unknown),
            (DeviceKind::Agent, DeviceKind::Agent),
            (DeviceKind::Unknown, DeviceKind::Agent),
            (DeviceKind::Mac, DeviceKind::Mac),
        ] {
            let request = RegisterDeviceRequest {
                kind: sent,
                ..device("mac")
            };
            let registered = fixture
                .db
                .register_device(&fixture.workspace, &fixture.owner, &request)
                .await
                .unwrap();
            assert_eq!(registered.kind, listed);
            let devices = fixture.db.list_devices(&fixture.workspace).await.unwrap();
            let mac = devices.iter().find(|d| d.device_id == "mac").unwrap();
            assert_eq!(mac.kind, listed);
        }
    }

    #[tokio::test]
    async fn a_device_keeps_its_key_signature_when_an_older_version_registers_it_again() {
        let fixture = Fixture::new().await;
        for (sent, listed) in [
            (None, None),
            (Some("sig-v1"), Some("sig-v1")),
            (None, Some("sig-v1")),
            (Some("sig-v2"), Some("sig-v2")),
        ] {
            let request = RegisterDeviceRequest {
                keys_signature_b64: sent.map(str::to_owned),
                ..device("mac")
            };
            let registered = fixture
                .db
                .register_device(&fixture.workspace, &fixture.owner, &request)
                .await
                .unwrap();
            assert_eq!(registered.keys_signature_b64.as_deref(), listed);
            let devices = fixture.db.list_devices(&fixture.workspace).await.unwrap();
            let mac = devices.iter().find(|d| d.device_id == "mac").unwrap();
            assert_eq!(mac.keys_signature_b64.as_deref(), listed);
        }

        // Re-registering with mismatched public keys must never overwrite keys_signature_b64.
        for mismatched in [
            RegisterDeviceRequest {
                x25519_public_b64: "different-x".into(),
                keys_signature_b64: Some("forged-sig".into()),
                ..device("mac")
            },
            RegisterDeviceRequest {
                ed25519_public_b64: "different-ed".into(),
                keys_signature_b64: Some("forged-sig".into()),
                ..device("mac")
            },
        ] {
            let registered = fixture
                .db
                .register_device(&fixture.workspace, &fixture.owner, &mismatched)
                .await
                .unwrap();
            assert_eq!(registered.keys_signature_b64.as_deref(), Some("sig-v2"));
        }
    }

    #[test]
    fn an_unknown_kind_does_not_make_a_device_unreadable() {
        for (json, kind) in [
            (r#""mac""#, DeviceKind::Mac),
            (r#""iphone""#, DeviceKind::Iphone),
            (r#""agent""#, DeviceKind::Agent),
            (r#""fridge""#, DeviceKind::Unknown),
        ] {
            assert_eq!(serde_json::from_str::<DeviceKind>(json).unwrap(), kind);
            assert_eq!(DeviceKind::from_stored(kind.as_str()), kind);
        }
    }

    #[tokio::test]
    async fn only_one_account_wins_a_race_for_a_new_device() {
        let fixture = Fixture::new().await;
        let (owner, guest) = tokio::join!(
            fixture.register(&fixture.owner, "new"),
            fixture.register(&fixture.guest, "new")
        );
        assert!(owner.is_ok() != guest.is_ok(), "{owner:?} {guest:?}");
    }
}
