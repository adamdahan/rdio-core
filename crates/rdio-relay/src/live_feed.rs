//! The events one open connection may receive, for as long as its session has access.

use std::time::Duration;

use rdio_protocol::RelayEvent;
use tokio::{
    sync::broadcast::{
        error::{RecvError, TryRecvError},
        Receiver,
    },
    time::{interval, Interval, MissedTickBehavior},
};

use crate::{
    db::{MemberScope, RelayDb},
    hub::WorkspaceHub,
};

/// How often an open connection checks for expired sessions and lost membership. Logging out does
/// not wait for this.
pub(crate) const RECHECK_INTERVAL: Duration = Duration::from_secs(20);

/// Who opened a connection, and what they were allowed to see at that moment.
#[derive(Clone, Debug)]
pub(crate) struct Access {
    pub(crate) token_hash: String,
    pub(crate) account_id: String,
    pub(crate) workspace_id: String,
    pub(crate) scope: MemberScope,
}

impl Access {
    /// Fails closed: a connection that cannot be checked is not trusted. Checking does not count as
    /// using the session, so an idle one still expires while connected.
    pub(crate) async fn is_current(&self, db: &RelayDb) -> bool {
        let Ok(Some(account_id)) = db.session_account(&self.token_hash).await else {
            return false;
        };
        if account_id != self.account_id {
            return false;
        }
        db.member_scope(&self.workspace_id, &account_id)
            .await
            .is_ok_and(|scope| scope.as_ref() == Some(&self.scope))
    }
}

/// Logouts seen since before a connection was authorized, so none can slip in between.
#[derive(Debug)]
pub(crate) struct Logouts(Receiver<String>);

impl Logouts {
    pub(crate) fn watch(hub: &WorkspaceHub) -> Self {
        Self(hub.watch_logouts())
    }
}

/// Why a connection must close.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FeedEnd {
    /// The session ended, or may no longer see what it saw when it connected.
    AccessEnded,
    /// Events were missed. The device must connect again to get them from storage, because
    /// receiving anything newer would make it believe that it has everything up to there.
    MissedEvents,
}

#[derive(Debug)]
pub(crate) struct LiveFeed {
    db: RelayDb,
    access: Access,
    channel_filter: Option<String>,
    events: Receiver<RelayEvent>,
    logouts: Receiver<String>,
    recheck: Interval,
    /// Survives cancellation of [`Self::next`], so a busy connection cannot skip a check.
    must_check: bool,
}

impl LiveFeed {
    pub(crate) fn new(
        db: RelayDb,
        hub: &WorkspaceHub,
        access: Access,
        logouts: Logouts,
        channel_filter: Option<String>,
        recheck_interval: Duration,
    ) -> Self {
        let mut recheck = interval(recheck_interval);
        recheck.set_missed_tick_behavior(MissedTickBehavior::Delay);
        recheck.reset();
        Self {
            events: hub.subscribe(&access.workspace_id),
            db,
            access,
            channel_filter,
            logouts: logouts.0,
            recheck,
            must_check: false,
        }
    }

    pub(crate) fn access(&self) -> &Access {
        &self.access
    }

    /// Whether this session has logged out. For sending stored messages, before [`Self::next`].
    pub(crate) fn has_logged_out(&mut self) -> bool {
        loop {
            match self.logouts.try_recv() {
                Ok(token_hash) if token_hash == self.access.token_hash => return true,
                Ok(_) => {}
                Err(TryRecvError::Empty) => return false,
                // Some logouts were missed, and this could be one of them.
                Err(TryRecvError::Lagged(_) | TryRecvError::Closed) => return true,
            }
        }
    }

    /// Returns the next visible event, or why the connection must close. Cancel safe.
    pub(crate) async fn next(&mut self) -> Result<RelayEvent, FeedEnd> {
        loop {
            if self.must_check {
                if !self.access.is_current(&self.db).await {
                    return Err(FeedEnd::AccessEnded);
                }
                self.must_check = false;
            }
            tokio::select! {
                // Logouts come first, so nothing queued behind one is delivered.
                biased;
                logout = self.logouts.recv() => match logout {
                    Ok(token_hash) if token_hash == self.access.token_hash => return Err(FeedEnd::AccessEnded),
                    Ok(_) => {}
                    Err(RecvError::Lagged(_)) => self.must_check = true,
                    Err(RecvError::Closed) => return Err(FeedEnd::AccessEnded),
                },
                _ = self.recheck.tick() => self.must_check = true,
                event = self.events.recv() => match event {
                    Ok(event) if self.shows(&event) => return Ok(event),
                    Ok(_) => {}
                    Err(RecvError::Lagged(_)) => return Err(FeedEnd::MissedEvents),
                    Err(RecvError::Closed) => return Err(FeedEnd::AccessEnded),
                },
            }
        }
    }

    fn shows(&self, event: &RelayEvent) -> bool {
        let scope = &self.access.scope;
        let in_channel = |channel_id: &str| {
            scope.allows_channel(channel_id)
                && self
                    .channel_filter
                    .as_deref()
                    .is_none_or(|only| only == channel_id)
        };
        match event {
            RelayEvent::Envelope(env) => in_channel(&env.channel_id),
            RelayEvent::ChannelCleared { channel_id, .. }
            | RelayEvent::ChannelDeleted { channel_id, .. }
            | RelayEvent::MessageDeleted { channel_id, .. } => in_channel(channel_id),
            RelayEvent::PairingRequested(_)
            | RelayEvent::PairingApproved(_)
            | RelayEvent::ControlPause { .. } => scope.is_full(),
            RelayEvent::ChannelInviteAccepted(inv) | RelayEvent::ChannelKeyGranted(inv) => {
                scope.allows_channel(&inv.channel_id)
            }
            RelayEvent::DeviceRegistered(_) => true,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use rdio_protocol::Timestamp;
    use tokio::time::timeout;

    use super::*;

    const SOON: Duration = Duration::from_secs(5);

    struct Fixture {
        db: RelayDb,
        hub: WorkspaceHub,
        account_id: String,
        workspace_id: String,
        token_hash: String,
    }

    async fn ending(feed: &mut LiveFeed) -> FeedEnd {
        timeout(SOON, feed.next()).await.unwrap().unwrap_err()
    }

    /// Uses the Postgres server in `RDIO_TEST_POSTGRES_URL` if set, and SQLite otherwise.
    async fn fixture() -> Fixture {
        let id = uuid::Uuid::now_v7().to_string();
        let db = match std::env::var("RDIO_TEST_POSTGRES_URL") {
            Ok(url) => RelayDb::connect_postgres(&url).await.unwrap(),
            Err(_) => {
                RelayDb::open(&std::env::temp_dir().join(format!("rdio-feed-{id}.db"))).unwrap()
            }
        };
        let account = db
            .create_account(&format!("{id}@example.com"), "hash", &id)
            .await
            .unwrap();
        let workspace_id = db
            .create_workspace(&account, "home")
            .await
            .unwrap()
            .workspace_id;
        Fixture {
            db,
            hub: WorkspaceHub::default(),
            account_id: account,
            workspace_id,
            token_hash: id,
        }
    }

    impl Fixture {
        fn feed(&self, scope: MemberScope, recheck: Duration) -> LiveFeed {
            let access = Access {
                token_hash: self.token_hash.clone(),
                account_id: self.account_id.clone(),
                workspace_id: self.workspace_id.clone(),
                scope,
            };
            let logouts = Logouts::watch(&self.hub);
            LiveFeed::new(self.db.clone(), &self.hub, access, logouts, None, recheck)
        }

        fn publish_cleared(&self, channel_id: &str) {
            self.hub.publish(
                &self.workspace_id,
                RelayEvent::ChannelCleared {
                    workspace_id: self.workspace_id.clone(),
                    channel_id: channel_id.into(),
                    deleted_messages: 0,
                },
            );
        }
    }

    #[tokio::test]
    async fn logout_wins_over_events_already_queued() {
        let relay = fixture().await;
        let mut feed = relay.feed(MemberScope::Full, SOON);
        relay.publish_cleared("general");
        relay.hub.announce_logout(&relay.token_hash);
        assert_eq!(ending(&mut feed).await, FeedEnd::AccessEnded);
    }

    #[tokio::test]
    async fn other_sessions_keep_receiving() {
        let relay = fixture().await;
        let mut feed = relay.feed(MemberScope::Full, SOON);
        relay.hub.announce_logout("someone else");
        relay.publish_cleared("general");
        assert!(timeout(SOON, feed.next()).await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn a_session_that_ended_elsewhere_is_noticed() {
        let relay = fixture().await;
        let mut feed = relay.feed(MemberScope::Full, Duration::from_millis(20));
        relay.db.delete_session(&relay.token_hash).await.unwrap();
        assert_eq!(ending(&mut feed).await, FeedEnd::AccessEnded);
    }

    #[tokio::test]
    async fn an_open_connection_does_not_keep_an_idle_session_alive() {
        let relay = fixture().await;
        let almost_expired =
            Timestamp::now() - time::Duration::days(30) + time::Duration::seconds(1);
        relay
            .db
            .set_session_last_use(&relay.token_hash, almost_expired)
            .await;
        let mut feed = relay.feed(MemberScope::Full, Duration::from_millis(20));
        assert!(feed.access.is_current(&relay.db).await);
        assert_eq!(ending(&mut feed).await, FeedEnd::AccessEnded);
    }

    #[tokio::test]
    async fn stored_messages_stop_at_logout() {
        let relay = fixture().await;
        let mut feed = relay.feed(MemberScope::Full, SOON);
        relay.hub.announce_logout("someone else");
        assert!(!feed.has_logged_out());
        relay.hub.announce_logout(&relay.token_hash);
        relay.hub.announce_logout("another one");
        assert!(feed.has_logged_out());
    }

    #[tokio::test]
    async fn a_changed_scope_ends_the_connection() {
        let relay = fixture().await;
        let old_scope = MemberScope::ChannelOnly("general".into());
        let mut feed = relay.feed(old_scope, Duration::from_millis(20));
        assert_eq!(ending(&mut feed).await, FeedEnd::AccessEnded);
    }

    #[tokio::test]
    async fn a_valid_session_survives_rechecks() {
        let relay = fixture().await;
        let mut feed = relay.feed(MemberScope::Full, Duration::from_millis(5));
        assert!(timeout(Duration::from_millis(100), feed.next())
            .await
            .is_err());
        relay.publish_cleared("general");
        assert!(timeout(SOON, feed.next()).await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn invitees_see_only_their_channel() {
        let relay = fixture().await;
        let mut feed = relay.feed(MemberScope::ChannelOnly("launch".into()), SOON);
        relay.publish_cleared("private");
        relay.publish_cleared("launch");
        let event = timeout(SOON, feed.next()).await.unwrap();
        assert!(matches!(
            event,
            Ok(RelayEvent::ChannelCleared { channel_id, .. }) if channel_id == "launch"
        ));
    }

    #[tokio::test]
    async fn a_connection_that_fell_behind_is_closed_instead_of_skipping_events() {
        let relay = fixture().await;
        let mut feed = relay.feed(MemberScope::Full, SOON);
        for _ in 0..1_000 {
            relay.publish_cleared("general");
        }
        assert_eq!(ending(&mut feed).await, FeedEnd::MissedEvents);
    }
}
