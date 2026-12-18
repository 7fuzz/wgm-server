use std::{fmt, net::Ipv4Addr, str::FromStr};

use chrono::{DateTime, Utc};

use super::{allowed_ips::AllowedIps, key::PublicKey};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyMode {
    Client,
    Server,
}

impl KeyMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Client => "client",
            Self::Server => "server",
        }
    }
}

impl FromStr for KeyMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "client" => Ok(Self::Client),
            "server" => Ok(Self::Server),
            other => Err(format!("unknown key mode '{other}'")),
        }
    }
}

impl fmt::Display for KeyMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerStatus {
    Pending,
    Active,
    Disabled,
    Expired,
}

#[derive(Debug, Clone)]
pub struct Peer {
    pub id: i64,
    pub name: String,
    pub public_key: Option<PublicKey>,
    pub ip: Ipv4Addr,
    pub allowed_ips: AllowedIps,
    pub key_mode: KeyMode,
    pub enabled: bool,
    pub notes: String,
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

impl Peer {
    pub fn is_expired_at(&self, now: DateTime<Utc>) -> bool {
        self.expires_at.is_some_and(|expires| expires <= now)
    }

    pub fn status(&self) -> PeerStatus {
        self.status_at(Utc::now())
    }

    pub fn status_at(&self, now: DateTime<Utc>) -> PeerStatus {
        match (&self.public_key, self.enabled) {
            (None, _) => PeerStatus::Pending,
            (Some(_), false) => PeerStatus::Disabled,
            (Some(_), true) if self.is_expired_at(now) => PeerStatus::Expired,
            (Some(_), true) => PeerStatus::Active,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::key::generate_keypair;

    fn peer(public_key: Option<PublicKey>, enabled: bool) -> Peer {
        Peer {
            id: 1,
            name: "laptop".into(),
            public_key,
            ip: "10.8.0.2".parse().unwrap(),
            allowed_ips: "10.8.0.1/32".parse().unwrap(),
            key_mode: KeyMode::Client,
            enabled,
            notes: String::new(),
            expires_at: None,
            created_at: Utc::now(),
        }
    }

    #[test]
    fn peer_without_key_is_pending() {
        assert_eq!(peer(None, true).status(), PeerStatus::Pending);
    }

    #[test]
    fn peer_with_key_follows_enabled_flag() {
        let key = generate_keypair().public;
        assert_eq!(peer(Some(key.clone()), true).status(), PeerStatus::Active);
        assert_eq!(peer(Some(key), false).status(), PeerStatus::Disabled);
    }

    #[test]
    fn key_mode_round_trips() {
        for mode in [KeyMode::Client, KeyMode::Server] {
            assert_eq!(mode.as_str().parse::<KeyMode>().unwrap(), mode);
        }
        assert!("other".parse::<KeyMode>().is_err());
    }

    #[test]
    fn peers_expire_at_their_deadline() {
        let key = generate_keypair().public;
        let now = Utc::now();
        let mut peer = peer(Some(key), true);
        peer.expires_at = Some(now + chrono::Duration::hours(1));
        assert_eq!(peer.status_at(now), PeerStatus::Active);
        assert_eq!(
            peer.status_at(now + chrono::Duration::hours(2)),
            PeerStatus::Expired
        );
        assert!(
            peer.is_expired_at(now + chrono::Duration::hours(1)),
            "the deadline itself is expired"
        );
        peer.enabled = false;
        assert_eq!(
            peer.status_at(now + chrono::Duration::hours(2)),
            PeerStatus::Disabled
        );
    }
}
