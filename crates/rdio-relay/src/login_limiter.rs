//! In-memory limits on signup and login attempts.
//!
//! Attempts are counted before the password is checked, so parallel guesses cannot slip past the
//! limit, and refunded when a login succeeds. The per-client limit is lower than the per-account
//! limit, so a single client cannot lock someone else out of their account.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr},
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

const WINDOW: Duration = Duration::from_secs(15 * 60);
const MAX_PER_CLIENT: u32 = 20;
const MAX_PER_ACCOUNT: u32 = 50;
/// Expired entries are swept once the table reaches this size.
const SWEEP_THRESHOLD: usize = 10_000;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Key {
    Client(IpAddr),
    Account(String),
}

impl Key {
    /// IPv6 clients usually control a whole /64, so all its addresses share one count.
    fn client(ip: IpAddr) -> Self {
        let ip = ip.to_canonical();
        Self::Client(match ip {
            IpAddr::V4(_) => ip,
            IpAddr::V6(v6) => {
                let [a, b, c, d, ..] = v6.segments();
                IpAddr::V6(Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0))
            }
        })
    }

    fn limit(&self) -> u32 {
        match self {
            Self::Client(_) => MAX_PER_CLIENT,
            Self::Account(_) => MAX_PER_ACCOUNT,
        }
    }
}

#[derive(Debug)]
struct Window {
    started: Instant,
    attempts: u32,
}

/// The caller has made too many attempts and may retry after this delay.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct TooManyAttempts {
    pub(crate) retry_after: Duration,
}

/// A counted login attempt. It stays counted unless [`LoginLimiter::refund`] is called.
#[derive(Debug)]
pub(crate) struct LoginAttempt([Key; 2]);

#[derive(Clone, Debug, Default)]
pub(crate) struct LoginLimiter {
    windows: Arc<Mutex<HashMap<Key, Window>>>,
}

impl LoginLimiter {
    /// Counts a signup, which is limited per client whether or not it succeeds.
    pub(crate) fn count_signup(&self, client: IpAddr, now: Instant) -> Result<(), TooManyAttempts> {
        self.count(&[Key::client(client)], now)
    }

    pub(crate) fn count_login(
        &self,
        client: IpAddr,
        email: &str,
        now: Instant,
    ) -> Result<LoginAttempt, TooManyAttempts> {
        let keys = [Key::client(client), Key::Account(email.to_owned())];
        self.count(&keys, now)?;
        Ok(LoginAttempt(keys))
    }

    /// Uncounts an attempt that turned out to be a successful login.
    pub(crate) fn refund(&self, attempt: &LoginAttempt) {
        let mut windows = self.windows.lock().unwrap_or_else(PoisonError::into_inner);
        for key in &attempt.0 {
            if let Some(window) = windows.get_mut(key) {
                window.attempts = window.attempts.saturating_sub(1);
            }
        }
    }

    /// Counts one attempt against every key, or against none if any key is at its limit.
    fn count(&self, keys: &[Key], now: Instant) -> Result<(), TooManyAttempts> {
        let mut windows = self.windows.lock().unwrap_or_else(PoisonError::into_inner);
        if windows.len() >= SWEEP_THRESHOLD {
            windows.retain(|_, window| !is_expired(window, now));
        }
        for key in keys {
            if let Some(window) = windows.get(key) {
                if !is_expired(window, now) && window.attempts >= key.limit() {
                    let elapsed = now.saturating_duration_since(window.started);
                    return Err(TooManyAttempts {
                        retry_after: WINDOW.saturating_sub(elapsed),
                    });
                }
            }
        }
        for key in keys {
            let window = windows.entry(key.clone()).or_insert(Window {
                started: now,
                attempts: 0,
            });
            if is_expired(window, now) {
                *window = Window {
                    started: now,
                    attempts: 0,
                };
            }
            window.attempts += 1;
        }
        Ok(())
    }
}

fn is_expired(window: &Window, now: Instant) -> bool {
    now.saturating_duration_since(window.started) >= WINDOW
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const EMAIL: &str = "owner@example.com";

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn numbered_ip(n: u32) -> IpAddr {
        IpAddr::V4(n.into())
    }

    #[test]
    fn client_is_blocked_at_its_limit_until_the_window_ends() {
        let limiter = LoginLimiter::default();
        let start = Instant::now();
        for _ in 0..MAX_PER_CLIENT {
            limiter.count_login(ip("192.0.2.1"), EMAIL, start).unwrap();
        }
        let later = start + Duration::from_secs(60);
        let blocked = limiter
            .count_login(ip("192.0.2.1"), "other@example.com", later)
            .unwrap_err();
        assert_eq!(
            blocked.retry_after,
            WINDOW.saturating_sub(Duration::from_secs(60))
        );
        assert!(limiter.count_signup(ip("192.0.2.1"), later).is_err());
        assert!(limiter
            .count_login(ip("192.0.2.1"), EMAIL, start + WINDOW)
            .is_ok());
    }

    #[test]
    fn one_client_cannot_lock_an_account_for_others() {
        let limiter = LoginLimiter::default();
        let now = Instant::now();
        while limiter.count_login(ip("192.0.2.1"), EMAIL, now).is_ok() {}
        assert!(limiter.count_login(ip("192.0.2.2"), EMAIL, now).is_ok());
    }

    #[test]
    fn many_clients_share_the_account_limit() {
        let limiter = LoginLimiter::default();
        let now = Instant::now();
        for n in 0..MAX_PER_ACCOUNT {
            limiter.count_login(numbered_ip(n), EMAIL, now).unwrap();
        }
        let new_client = numbered_ip(MAX_PER_ACCOUNT);
        assert!(limiter.count_login(new_client, EMAIL, now).is_err());
        assert!(limiter
            .count_login(new_client, "other@example.com", now)
            .is_ok());
    }

    #[test]
    fn successful_logins_are_not_counted() {
        let limiter = LoginLimiter::default();
        let now = Instant::now();
        for _ in 0..MAX_PER_ACCOUNT * 2 {
            let attempt = limiter.count_login(ip("192.0.2.1"), EMAIL, now).unwrap();
            limiter.refund(&attempt);
        }
    }

    #[test]
    fn ipv6_addresses_in_one_network_share_a_count() {
        assert_eq!(
            Key::client(ip("2001:db8:0:1::1")),
            Key::client(ip("2001:db8:0:1:ffff::2"))
        );
        assert_ne!(
            Key::client(ip("2001:db8:0:1::1")),
            Key::client(ip("2001:db8:0:2::1"))
        );
        assert_eq!(
            Key::client(ip("::ffff:192.0.2.1")),
            Key::client(ip("192.0.2.1"))
        );
    }

    #[test]
    fn expired_entries_are_swept() {
        let limiter = LoginLimiter::default();
        let start = Instant::now();
        for n in 0..u32::try_from(SWEEP_THRESHOLD).unwrap() {
            limiter.count_signup(numbered_ip(n), start).unwrap();
        }
        limiter
            .count_signup(ip("192.0.2.1"), start + WINDOW)
            .unwrap();
        assert_eq!(limiter.windows.lock().unwrap().len(), 1);
    }
}
