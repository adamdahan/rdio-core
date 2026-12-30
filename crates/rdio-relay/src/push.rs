//! Alerts phones about new messages.
//!
//! The relay cannot read messages, and neither may Apple: every alert has the same fixed text and
//! names no workspace, channel or sender.

use std::{collections::HashMap, fmt::Debug, sync::Arc, time::Duration};

use futures_util::future::BoxFuture;
use rdio_protocol::{Timestamp, WireEnvelope};
use serde::Deserialize;
use tokio::{
    sync::{mpsc, Semaphore},
    time::{sleep_until, Instant},
};
use tracing::warn;

use crate::{
    apns::{Apns, ApnsConfig, EXPIRY_SECS},
    auth,
    db::RelayDb,
};

/// Maximum encrypted envelopes returned for a single push notification ticket.
pub(crate) const MAX_TICKET_ENVELOPES: i64 = 20;

/// Agents can post many messages a second, so a phone is alerted at most this often.
const QUIET_PERIOD: Duration = Duration::from_secs(60);
/// Messages waiting to be matched with phones. Alerts are dropped beyond this, never messages.
const QUEUE: usize = 1024;
/// Alerts being delivered at once. The rest wait, so a busy moment cannot exhaust the relay's
/// connections or make Apple refuse them.
const DELIVERIES: usize = 32;

/// Which of Apple's servers issued a phone's token. Builds run from Xcode use the sandbox.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PushEnvironment {
    Sandbox,
    Production,
}

impl PushEnvironment {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Sandbox => "sandbox",
            Self::Production => "production",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PushTarget {
    pub(crate) token: String,
    pub(crate) environment: PushEnvironment,
}

impl PushTarget {
    pub(crate) fn from_row(token: String, environment: &str) -> Self {
        let environment = if environment == PushEnvironment::Sandbox.as_str() {
            PushEnvironment::Sandbox
        } else {
            PushEnvironment::Production
        };
        Self { token, environment }
    }
}

/// What is needed to find the phones that should hear about a message.
#[derive(Clone, Debug)]
pub(crate) struct NewMessage {
    pub(crate) workspace_id: String,
    pub(crate) channel_id: String,
    pub(crate) from_device: String,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PushError {
    /// The app was deleted or the token replaced, so the token must not be used again.
    Unregistered,
    Failed(String),
}

pub(crate) trait PushSender: Debug + Send + Sync + 'static {
    fn send<'a>(
        &'a self,
        target: &'a PushTarget,
        ticket: &'a str,
    ) -> BoxFuture<'a, Result<(), PushError>>;
}

/// Hands new messages to a background task, so delivery never waits for Apple.
#[derive(Clone, Debug)]
pub struct PushNotifier {
    queue: mpsc::Sender<NewMessage>,
}

impl PushNotifier {
    /// Returns `None` if no Apple push key is configured, and an error if it is incomplete.
    pub fn from_env(db: &RelayDb) -> Result<Option<Self>, String> {
        let Some(config) = ApnsConfig::from_vars(|name| std::env::var(name).ok())? else {
            return Ok(None);
        };
        Ok(Some(Self::start(db.clone(), Arc::new(Apns::new(config)?))))
    }

    pub(crate) fn start(db: RelayDb, sender: Arc<dyn PushSender>) -> Self {
        let (queue, messages) = mpsc::channel(QUEUE);
        tokio::spawn(run(db, sender, messages));
        Self { queue }
    }

    pub(crate) fn message_arrived(&self, envelope: &WireEnvelope) {
        let message = NewMessage {
            workspace_id: envelope.workspace_id.clone(),
            channel_id: envelope.channel_id.clone(),
            from_device: envelope.sender_device_id.clone(),
        };
        if self.queue.try_send(message).is_err() {
            warn!("push queue is full; skipped an alert");
        }
    }
}

/// Decides when each phone may be alerted: at once, or when its quiet period ends.
#[derive(Debug, Default)]
struct Schedule {
    last_alert: HashMap<String, Instant>,
    /// The message is kept so that access is checked again when the alert is due.
    due: HashMap<String, (Instant, NewMessage)>,
}

impl Schedule {
    fn add(&mut self, token: String, message: &NewMessage, now: Instant) {
        let at = self
            .last_alert
            .get(&token)
            .map_or(now, |last| now.max(*last + QUIET_PERIOD));
        let entry = self.due.entry(token).or_insert((at, message.clone()));
        entry.1 = message.clone();
    }

    fn next(&self) -> Option<Instant> {
        self.due.values().map(|(at, _)| *at).min()
    }

    fn take_due(&mut self, now: Instant) -> Vec<(String, NewMessage)> {
        self.last_alert
            .retain(|_, last| now.duration_since(*last) < QUIET_PERIOD);
        let ready: Vec<String> = self
            .due
            .iter()
            .filter(|(_, (at, _))| *at <= now)
            .map(|(token, _)| token.clone())
            .collect();
        ready
            .into_iter()
            .filter_map(|token| {
                let (_, message) = self.due.remove(&token)?;
                self.last_alert.insert(token.clone(), now);
                Some((token, message))
            })
            .collect()
    }
}

async fn run(db: RelayDb, sender: Arc<dyn PushSender>, mut messages: mpsc::Receiver<NewMessage>) {
    let mut schedule = Schedule::default();
    let deliveries = Arc::new(Semaphore::new(DELIVERIES));
    loop {
        let next = schedule.next();
        tokio::select! {
            message = messages.recv() => {
                let Some(message) = message else { return };
                match db.push_targets(&message).await {
                    Ok(targets) => for target in targets {
                        schedule.add(target.token, &message, Instant::now());
                    },
                    Err(error) => warn!(%error, "could not look up phones to alert"),
                }
            }
            () = sleep_until(next.unwrap_or_else(Instant::now)), if next.is_some() => {
                for (token, message) in schedule.take_due(Instant::now()) {
                    let (db, sender) = (db.clone(), Arc::clone(&sender));
                    let deliveries = Arc::clone(&deliveries);
                    tokio::spawn(async move {
                        // Never closed, so this only waits for a turn.
                        let Ok(_turn) = deliveries.acquire().await else { return };
                        alert(db, sender, token, message).await;
                    });
                }
            }
        }
    }
}

/// Looks the phone up again, because its owner may have signed out while the alert was waiting.
async fn alert(db: RelayDb, sender: Arc<dyn PushSender>, token: String, message: NewMessage) {
    let targets = db.push_targets(&message).await.unwrap_or_default();
    let Some(target) = targets.into_iter().find(|target| target.token == token) else {
        return;
    };
    let ticket = auth::random_secret();
    let ticket_hash = auth::hash_token(&ticket);
    let expires_at = Timestamp::now().timestamp() + i64::try_from(EXPIRY_SECS).unwrap_or(86_400);
    let issued = match db
        .issue_push_ticket(&target.token, &ticket_hash, expires_at)
        .await
    {
        Ok(Some(issued)) => issued,
        Ok(None) => return,
        Err(error) => {
            warn!(%error, "could not create push ticket");
            return;
        }
    };
    match sender.send(&target, &ticket).await {
        Ok(()) => {
            if let Err(error) = db
                .advance_push_alert_cursor(&issued.session_token_hash, issued.up_to_seq_id)
                .await
            {
                warn!(%error, "could not advance push alert cursor");
            }
        }
        Err(PushError::Unregistered) => {
            if let Err(error) = db.delete_push_token(&target.token).await {
                warn!(%error, "could not forget an unregistered phone");
            }
        }
        Err(PushError::Failed(reason)) => {
            let _ = db.delete_push_ticket(&ticket_hash).await;
            warn!(%reason, "push alert failed");
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Mutex,
    };

    use tokio::time::{advance, sleep};

    use super::*;

    #[derive(Debug, Default)]
    struct Recorder {
        sent: Mutex<Vec<String>>,
        tickets: Mutex<Vec<String>>,
        unregistered: bool,
    }

    impl PushSender for Recorder {
        fn send<'a>(
            &'a self,
            target: &'a PushTarget,
            ticket: &'a str,
        ) -> BoxFuture<'a, Result<(), PushError>> {
            self.sent.lock().unwrap().push(target.token.clone());
            self.tickets.lock().unwrap().push(ticket.to_owned());
            let result = if self.unregistered {
                Err(PushError::Unregistered)
            } else {
                Ok(())
            };
            Box::pin(async move { result })
        }
    }

    struct Fixture {
        db: RelayDb,
        account: String,
        workspace_id: String,
        session: String,
        recorder: Arc<Recorder>,
        push: PushNotifier,
    }

    /// Uses the Postgres server in `RDIO_TEST_POSTGRES_URL` if set, and SQLite otherwise.
    async fn fixture(unregistered: bool) -> Fixture {
        let session = uuid::Uuid::now_v7().to_string();
        let db = match std::env::var("RDIO_TEST_POSTGRES_URL") {
            Ok(url) => RelayDb::connect_postgres(&url).await.unwrap(),
            Err(_) => RelayDb::open(&std::env::temp_dir().join(format!("rdio-push-{session}.db")))
                .unwrap(),
        };
        let account = db
            .create_account(&format!("{session}@example.com"), "hash", &session)
            .await
            .unwrap();
        let workspace_id = db
            .create_workspace(&account, "home")
            .await
            .unwrap()
            .workspace_id;
        let recorder = Arc::new(Recorder {
            unregistered,
            ..Recorder::default()
        });
        let push = PushNotifier::start(db.clone(), recorder.clone());
        let fixture = Fixture {
            db,
            account,
            workspace_id,
            session,
            recorder,
            push,
        };
        fixture.subscribe("phone").await;
        fixture
    }

    impl Fixture {
        fn token(&self) -> String {
            format!("token-{}", self.session)
        }

        async fn subscribe(&self, device_id: &str) {
            let target = PushTarget::from_row(self.token(), "sandbox");
            self.db
                .save_push_subscription(&self.session, device_id, &target)
                .await
                .unwrap();
        }

        fn message(&self, from_device: &str) -> NewMessage {
            NewMessage {
                workspace_id: self.workspace_id.clone(),
                channel_id: "general".into(),
                from_device: from_device.into(),
            }
        }

        async fn arrives_from(&self, from_device: &str) {
            let message = self.message(from_device);
            self.push.queue.send(message).await.unwrap();
            settle().await;
        }

        fn alerts(&self) -> usize {
            self.recorder.sent.lock().unwrap().len()
        }
    }

    /// Real time, because database work is not driven by the paused test clock.
    async fn settle() {
        for _ in 0..20 {
            tokio::task::spawn_blocking(|| std::thread::sleep(Duration::from_millis(5)))
                .await
                .unwrap();
            tokio::task::yield_now().await;
        }
    }

    fn message() -> NewMessage {
        NewMessage {
            workspace_id: "w".into(),
            channel_id: "c".into(),
            from_device: "d".into(),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_burst_gives_one_alert_now_and_one_after_the_quiet_period() {
        let mut schedule = Schedule::default();
        schedule.add("phone".into(), &message(), Instant::now());
        assert_eq!(schedule.take_due(Instant::now()).len(), 1);

        for _ in 0..50 {
            advance(Duration::from_secs(1)).await;
            schedule.add("phone".into(), &message(), Instant::now());
            assert!(schedule.take_due(Instant::now()).is_empty());
        }
        sleep(QUIET_PERIOD).await;
        assert_eq!(schedule.take_due(Instant::now()).len(), 1);
        assert_eq!(schedule.next(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn phones_do_not_delay_each_other() {
        let mut schedule = Schedule::default();
        schedule.add("first".into(), &message(), Instant::now());
        schedule.take_due(Instant::now());
        schedule.add("second".into(), &message(), Instant::now());
        assert_eq!(schedule.take_due(Instant::now())[0].0, "second");
    }

    #[tokio::test]
    async fn a_new_message_alerts_the_other_phone() {
        let relay = fixture(false).await;
        relay.arrives_from("laptop").await;
        assert_eq!(*relay.recorder.sent.lock().unwrap(), [relay.token()]);
    }

    #[tokio::test]
    async fn publishing_through_the_hub_alerts_the_phone() {
        let relay = fixture(false).await;
        let hub = crate::WorkspaceHub::default().with_push(relay.push.clone());
        let envelope = relay
            .db
            .insert_envelope(
                &rdio_protocol::PublishEnvelopeRequest {
                    protocol_version: 1,
                    workspace_id: relay.workspace_id.clone(),
                    channel_id: "general".into(),
                    message_id: relay.session.clone(),
                    sender_device_id: "laptop".into(),
                    key_epoch: 0,
                    nonce_b64: "AAAA".into(),
                    ciphertext_b64: "BBBB".into(),
                    signature_b64: "CCCC".into(),
                },
                &relay.account,
            )
            .await
            .unwrap();
        let event = rdio_protocol::RelayEvent::Envelope(Box::new(envelope));
        hub.publish(&relay.workspace_id, event);
        settle().await;
        assert_eq!(relay.alerts(), 1);
    }

    #[tokio::test]
    async fn the_sending_phone_is_not_alerted() {
        let relay = fixture(false).await;
        relay.arrives_from("phone").await;
        assert_eq!(relay.alerts(), 0);
    }

    #[tokio::test]
    async fn signing_out_stops_alerts_including_waiting_ones() {
        let relay = fixture(false).await;
        relay.db.delete_session(&relay.session).await.unwrap();
        relay.arrives_from("laptop").await;
        assert_eq!(relay.alerts(), 0);

        let sender: Arc<dyn PushSender> = relay.recorder.clone();
        alert(
            relay.db.clone(),
            sender,
            relay.token(),
            relay.message("laptop"),
        )
        .await;
        assert_eq!(relay.alerts(), 0);
    }

    #[tokio::test]
    async fn other_workspaces_are_not_alerted() {
        let relay = fixture(false).await;
        let mut message = relay.message("laptop");
        message.workspace_id = "another workspace".into();
        relay.push.queue.send(message).await.unwrap();
        settle().await;
        assert_eq!(relay.alerts(), 0);
    }

    #[tokio::test]
    async fn a_phone_without_the_app_is_forgotten() {
        let relay = fixture(true).await;
        relay.arrives_from("laptop").await;
        assert_eq!(relay.alerts(), 1);
        let message = relay.message("laptop");
        assert_eq!(relay.db.push_targets(&message).await, Ok(vec![]));
    }

    #[tokio::test]
    async fn a_phone_follows_its_latest_session() {
        let relay = fixture(false).await;
        let id = uuid::Uuid::now_v7().to_string();
        relay
            .db
            .create_account(&format!("{id}@example.com"), "hash", &id)
            .await
            .unwrap();
        let target = PushTarget::from_row(relay.token(), "sandbox");
        relay
            .db
            .save_push_subscription(&id, "phone", &target)
            .await
            .unwrap();
        relay.arrives_from("laptop").await;
        assert_eq!(relay.alerts(), 0);
    }

    /// Counts how many alerts are being delivered at the same time.
    #[derive(Debug, Default)]
    struct SlowApple {
        now: AtomicUsize,
        most: AtomicUsize,
        delivered: AtomicUsize,
    }

    impl PushSender for SlowApple {
        fn send<'a>(
            &'a self,
            _: &'a PushTarget,
            _: &'a str,
        ) -> BoxFuture<'a, Result<(), PushError>> {
            Box::pin(async move {
                let now = self.now.fetch_add(1, Ordering::SeqCst) + 1;
                self.most.fetch_max(now, Ordering::SeqCst);
                sleep(Duration::from_millis(50)).await;
                self.now.fetch_sub(1, Ordering::SeqCst);
                self.delivered.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn many_phones_are_all_alerted_but_only_some_at_once() {
        let phones = DELIVERIES * 2 + 1;
        let fixture = fixture(false).await;
        let account = fixture.db.session_account(&fixture.session).await;
        let account = account.unwrap().unwrap();
        for n in 1..phones {
            let session = format!("{}-{n}", fixture.session);
            fixture.db.create_session(&account, &session).await.unwrap();
            let target = PushTarget::from_row(format!("token-{session}"), "sandbox");
            fixture
                .db
                .save_push_subscription(&session, &format!("phone-{n}"), &target)
                .await
                .unwrap();
        }

        let apple = Arc::new(SlowApple::default());
        let push = PushNotifier::start(fixture.db.clone(), apple.clone());
        push.queue.send(fixture.message("mac")).await.unwrap();
        tokio::time::timeout(Duration::from_secs(20), async {
            while apple.delivered.load(Ordering::SeqCst) < phones {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(apple.most.load(Ordering::SeqCst) <= DELIVERIES);
    }
}
