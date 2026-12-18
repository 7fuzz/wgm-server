use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

use argon2::{
    Argon2,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use axum::http::{HeaderMap, header::COOKIE};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

pub const SESSION_COOKIE: &str = "session";
pub const SESSION_TTL: Duration = Duration::from_secs(12 * 60 * 60);

pub fn hash_password(password: &str) -> anyhow::Result<String> {
    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|hash| hash.to_string())
        .map_err(|e| anyhow::anyhow!("hashing password: {e}"))
}

pub fn verify_password(password: &str, stored_hash: &str) -> bool {
    PasswordHash::new(stored_hash).is_ok_and(|hash| {
        Argon2::default()
            .verify_password(password.as_bytes(), &hash)
            .is_ok()
    })
}

struct Session {
    user_id: i64,
    expires: Instant,
}

#[derive(Default)]
pub struct Sessions {
    by_token: Mutex<HashMap<String, Session>>,
}

impl Sessions {
    pub fn create(&self, user_id: i64) -> String {
        let token = URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>());
        let mut sessions = self.by_token.lock().unwrap();
        let now = Instant::now();
        sessions.retain(|_, session| session.expires > now);
        sessions.insert(
            token.clone(),
            Session {
                user_id,
                expires: now + SESSION_TTL,
            },
        );
        token
    }

    pub fn user_id(&self, token: &str) -> Option<i64> {
        self.by_token
            .lock()
            .unwrap()
            .get(token)
            .filter(|session| session.expires > Instant::now())
            .map(|session| session.user_id)
    }

    pub fn revoke(&self, token: &str) {
        self.by_token.lock().unwrap().remove(token);
    }

    pub fn revoke_user(&self, user_id: i64, keep: Option<&str>) {
        self.by_token
            .lock()
            .unwrap()
            .retain(|token, session| session.user_id != user_id || Some(token.as_str()) == keep);
    }
}

const MAX_FAILURES: u32 = 5;
const LOCKOUT: Duration = Duration::from_secs(5 * 60);
const FORGET_AFTER: Duration = Duration::from_secs(15 * 60);

struct Attempts {
    failures: u32,
    last_failure: Instant,
    locked_until: Option<Instant>,
}

/// Throttles password guessing: five failures lock a key (a username, a client address) for five minutes.
#[derive(Default)]
pub struct LoginGuard {
    attempts: Mutex<HashMap<String, Attempts>>,
}

impl LoginGuard {
    pub fn check(&self, keys: &[&str]) -> Result<(), Duration> {
        self.check_at(keys, Instant::now())
    }

    pub fn failure(&self, keys: &[&str]) {
        self.failure_at(keys, Instant::now());
    }

    pub fn success(&self, key: &str) {
        self.attempts.lock().unwrap().remove(key);
    }

    fn check_at(&self, keys: &[&str], now: Instant) -> Result<(), Duration> {
        let attempts = self.attempts.lock().unwrap();
        let longest = keys
            .iter()
            .filter_map(|key| attempts.get(*key))
            .filter_map(|a| a.locked_until)
            .filter(|until| *until > now)
            .map(|until| until - now)
            .max();
        longest.map_or(Ok(()), Err)
    }

    fn failure_at(&self, keys: &[&str], now: Instant) {
        let mut attempts = self.attempts.lock().unwrap();
        attempts.retain(|_, a| {
            now.duration_since(a.last_failure) < FORGET_AFTER
                || a.locked_until.is_some_and(|u| u > now)
        });
        for key in keys {
            let entry = attempts.entry((*key).to_string()).or_insert(Attempts {
                failures: 0,
                last_failure: now,
                locked_until: None,
            });
            entry.failures += 1;
            entry.last_failure = now;
            if entry.failures >= MAX_FAILURES {
                entry.locked_until = Some(now + LOCKOUT);
                entry.failures = 0;
            }
        }
    }
}

pub fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_hash_verifies_only_the_right_password() {
        let hash = hash_password("correct horse").unwrap();
        assert!(verify_password("correct horse", &hash));
        assert!(!verify_password("wrong", &hash));
        assert!(!verify_password("correct horse", "not a hash"));
    }

    #[test]
    fn sessions_belong_to_a_user_until_revoked() {
        let sessions = Sessions::default();
        let token = sessions.create(7);
        assert_eq!(sessions.user_id(&token), Some(7));
        assert_eq!(sessions.user_id("other"), None);
        sessions.revoke(&token);
        assert_eq!(sessions.user_id(&token), None);
    }

    #[test]
    fn revoking_a_user_keeps_only_the_named_session() {
        let sessions = Sessions::default();
        let (a, b, other) = (sessions.create(1), sessions.create(1), sessions.create(2));
        sessions.revoke_user(1, Some(&a));
        assert_eq!(sessions.user_id(&a), Some(1));
        assert_eq!(sessions.user_id(&b), None);
        assert_eq!(
            sessions.user_id(&other),
            Some(2),
            "other users are untouched"
        );
        sessions.revoke_user(1, None);
        assert_eq!(sessions.user_id(&a), None);
    }

    #[test]
    fn five_failures_lock_a_key_for_five_minutes() {
        let guard = LoginGuard::default();
        let start = Instant::now();
        for _ in 0..4 {
            guard.failure_at(&["alice"], start);
        }
        assert!(
            guard.check_at(&["alice"], start).is_ok(),
            "four failures are tolerated"
        );
        guard.failure_at(&["alice"], start);
        let remaining = guard.check_at(&["alice"], start).unwrap_err();
        assert!(remaining > Duration::from_secs(290));
        assert!(
            guard.check_at(&["bob"], start).is_ok(),
            "other keys are unaffected"
        );
        assert!(
            guard.check_at(&["bob", "alice"], start).is_err(),
            "any locked key blocks the attempt"
        );
        assert!(
            guard
                .check_at(&["alice"], start + Duration::from_secs(301))
                .is_ok(),
            "the lock expires"
        );
    }

    #[test]
    fn success_clears_the_failure_count_and_old_failures_are_forgotten() {
        let guard = LoginGuard::default();
        let start = Instant::now();
        for _ in 0..4 {
            guard.failure_at(&["alice"], start);
        }
        guard.success("alice");
        guard.failure_at(&["alice"], start);
        assert!(
            guard.check_at(&["alice"], start).is_ok(),
            "the counter restarted"
        );

        for _ in 0..3 {
            guard.failure_at(&["carol"], start);
        }
        guard.failure_at(&["carol"], start + Duration::from_secs(16 * 60));
        assert!(
            guard
                .check_at(&["carol"], start + Duration::from_secs(16 * 60))
                .is_ok(),
            "stale failures expired"
        );
    }

    #[test]
    fn reads_a_named_cookie() {
        let mut headers = HeaderMap::new();
        headers.insert(COOKIE, "theme=dark; session=abc123; x=y".parse().unwrap());
        assert_eq!(cookie_value(&headers, "session").as_deref(), Some("abc123"));
        assert_eq!(cookie_value(&headers, "missing"), None);
    }
}
