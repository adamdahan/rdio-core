//! Which owner keys an account has.
//!
//! They belong to the account and not to a workspace, and go with it.

pub(crate) const CREATE_OWNER_KEYS: &str = "CREATE TABLE IF NOT EXISTS owner_keys (
    account_id TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
    owner_pubkey_b64 TEXT NOT NULL,
    registered_at TEXT NOT NULL,
    withdrawn_at TEXT,
    PRIMARY KEY (account_id, owner_pubkey_b64)
)";

/// `$1` is the account, `$2` the key and `$3` the time. A withdrawn key counts as one here, or
/// removing the only device would let the next session name an owner.
pub(crate) const ADD_FIRST: &str =
    "INSERT INTO owner_keys (account_id, owner_pubkey_b64, registered_at)
     SELECT $1, $2, $3 WHERE NOT EXISTS (SELECT 1 FROM owner_keys WHERE account_id = $1)";

/// `$1` is the account and `$2` the key.
pub(crate) const IS_ACTIVE: &str = "SELECT EXISTS (SELECT 1 FROM owner_keys
     WHERE account_id = $1 AND owner_pubkey_b64 = $2 AND withdrawn_at IS NULL)";

/// `$1` is the account and `$2` the key.
pub(crate) const IS_WITHDRAWN: &str = "SELECT EXISTS (SELECT 1 FROM owner_keys
     WHERE account_id = $1 AND owner_pubkey_b64 = $2 AND withdrawn_at IS NOT NULL)";

/// `$1` is the account, `$2` the new key and `$3` the time.
pub(crate) const ADD_ENDORSED: &str =
    "INSERT INTO owner_keys (account_id, owner_pubkey_b64, registered_at)
     VALUES ($1, $2, $3)
     ON CONFLICT (account_id, owner_pubkey_b64) DO NOTHING";

/// Outcome of registering a second owner key endorsed by an already-registered owner key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EndorseOwnerKeyOutcome {
    Added,
    AlreadyActive,
    EndorserNotRegistered,
    KeyWithdrawn,
}

/// `$1` is the account.
pub(crate) const LIST: &str = "SELECT owner_pubkey_b64 FROM owner_keys
     WHERE account_id = $1 AND withdrawn_at IS NULL ORDER BY registered_at, owner_pubkey_b64";

/// Uses the Postgres server in `RDIO_TEST_POSTGRES_URL` if set, and `SQLite` otherwise.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::EndorseOwnerKeyOutcome;
    use crate::{auth::hash_token, blob_routes::tests::Fixture};

    async fn account(relay: &Fixture, token: &str) -> String {
        let account = relay.db.session_account(&hash_token(token)).await;
        account.unwrap().unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn one_key_is_first_even_if_several_arrive_at_once() {
        let relay = Fixture::new().await;
        let owner = account(&relay, &relay.owner).await;
        let attempts = (0..12).map(|n| {
            let (db, owner) = (&relay.db, &owner);
            async move { db.add_first_owner_key(owner, &format!("key-{n}")).await }
        });
        let added = futures_util::future::join_all(attempts).await;
        assert_eq!(
            added.into_iter().filter(|added| *added == Ok(true)).count(),
            1
        );
        assert_eq!(relay.db.owner_keys(&owner).await.unwrap().len(), 1);

        // Another account has its own.
        let guest = account(&relay, &relay.guest).await;
        assert_eq!(relay.db.add_first_owner_key(&guest, "key").await, Ok(true));
        assert_eq!(relay.db.owner_keys(&guest).await, Ok(vec!["key".into()]));
    }

    #[tokio::test]
    async fn owner_keys_go_with_their_account() {
        let relay = Fixture::new().await;
        let owner = account(&relay, &relay.owner).await;
        relay.db.add_first_owner_key(&owner, "key").await.unwrap();
        relay.db.delete_account(&owner).await.unwrap();
        assert_eq!(relay.db.owner_keys(&owner).await, Ok(vec![]));
    }

    #[tokio::test]
    async fn endorsed_owner_key_requires_active_endorser_and_rejects_withdrawn_keys() {
        let relay = Fixture::new().await;
        let owner = account(&relay, &relay.owner).await;
        // Without an active endorser, endorsing fails.
        assert_eq!(
            relay
                .db
                .add_endorsed_owner_key(&owner, "first", "second")
                .await,
            Ok(EndorseOwnerKeyOutcome::EndorserNotRegistered)
        );
        relay.db.add_first_owner_key(&owner, "first").await.unwrap();
        assert_eq!(
            relay
                .db
                .add_endorsed_owner_key(&owner, "first", "second")
                .await,
            Ok(EndorseOwnerKeyOutcome::Added)
        );
        // Repeating the same endorsement is idempotent.
        assert_eq!(
            relay
                .db
                .add_endorsed_owner_key(&owner, "first", "second")
                .await,
            Ok(EndorseOwnerKeyOutcome::AlreadyActive)
        );
        let keys = relay.db.owner_keys(&owner).await.unwrap();
        assert_eq!(keys.len(), 2);
        assert!(keys.contains(&"first".to_owned()));
        assert!(keys.contains(&"second".to_owned()));

        // A withdrawn key can neither endorse nor be endorsed again.
        relay
            .db
            .execute("UPDATE owner_keys SET withdrawn_at = '2026-12-28T00:00:00Z' WHERE owner_pubkey_b64 = 'second'")
            .await;
        assert_eq!(
            relay
                .db
                .add_endorsed_owner_key(&owner, "second", "third")
                .await,
            Ok(EndorseOwnerKeyOutcome::EndorserNotRegistered)
        );
        assert_eq!(
            relay
                .db
                .add_endorsed_owner_key(&owner, "first", "second")
                .await,
            Ok(EndorseOwnerKeyOutcome::KeyWithdrawn)
        );
    }
}
