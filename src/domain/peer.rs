use std::{fmt, net::Ipv4Addr, str::FromStr};

use chrono::{DateTime, Utc};

use super::{allowed_ips::AllowedIps, key::PublicKey};

pub fn valid_peer_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

pub const PEER_NAME_RULE: &str = "1–32 characters: letters, digits, '-', '_' or '.'";

pub const MAX_BULK_PEERS: usize = 50;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BulkPeerEntry {
    pub line: usize,
    pub name: String,
    pub public_key: Option<PublicKey>,
}

/// One peer per line: `name`, or `name,public_key` when `allow_keys` is set (comma, semicolon
/// or whitespace between them). Blank lines and lines starting with `#` are ignored.
/// Reports every problem at once.
pub fn parse_bulk_peers(input: &str, allow_keys: bool) -> Result<Vec<BulkPeerEntry>, Vec<String>> {
    let mut entries: Vec<BulkPeerEntry> = Vec::new();
    let mut errors = Vec::new();
    for (index, raw) in input.lines().enumerate() {
        let number = index + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line
            .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
            .filter(|part| !part.is_empty());
        let name = parts.next().expect("a non-empty line has a first part");
        let key_text = parts.next();
        if parts.next().is_some() {
            errors.push(format!(
                "Line {number}: expected `name`{}.",
                if allow_keys {
                    " or `name,public_key`"
                } else {
                    ""
                }
            ));
            continue;
        }
        if !valid_peer_name(name) {
            errors.push(format!(
                "Line {number}: '{name}': name must be {PEER_NAME_RULE}."
            ));
            continue;
        }
        let public_key = match (key_text, allow_keys) {
            (None, _) => None,
            (Some(_), false) => {
                errors.push(format!("Line {number}: public keys can only be given in client mode; here the keys are generated for you."));
                continue;
            }
            (Some(text), true) => match text.parse::<PublicKey>() {
                Ok(key) => Some(key),
                Err(e) => {
                    errors.push(format!("Line {number}: '{name}': public key: {e}."));
                    continue;
                }
            },
        };
        if let Some(first) = entries.iter().find(|e| e.name == name) {
            errors.push(format!(
                "Line {number}: '{name}' is already listed on line {}.",
                first.line
            ));
            continue;
        }
        if let Some(key) = &public_key
            && let Some(first) = entries.iter().find(|e| e.public_key.as_ref() == Some(key))
        {
            errors.push(format!(
                "Line {number}: that public key is already used on line {}.",
                first.line
            ));
            continue;
        }
        entries.push(BulkPeerEntry {
            line: number,
            name: name.to_string(),
            public_key,
        });
    }
    if entries.len() > MAX_BULK_PEERS {
        errors.push(format!(
            "At most {MAX_BULK_PEERS} peers at once; you listed {}.",
            entries.len()
        ));
    }
    if entries.is_empty() && errors.is_empty() {
        errors.push("Enter at least one peer name.".to_string());
    }
    if errors.is_empty() {
        Ok(entries)
    } else {
        Err(errors)
    }
}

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

    #[test]
    fn bulk_peer_lines_parse_names_and_optional_keys() {
        let key = generate_keypair().public;
        let input = format!("# team\nalice\nbob;{key}\n carol  \n");
        let entries = parse_bulk_peers(&input, true).unwrap();
        let summary: Vec<_> = entries
            .iter()
            .map(|e| (e.line, e.name.as_str(), e.public_key.is_some()))
            .collect();
        assert_eq!(
            summary,
            [(2, "alice", false), (3, "bob", true), (4, "carol", false)]
        );
        assert_eq!(entries[1].public_key.as_ref(), Some(&key));
    }

    #[test]
    fn bulk_peer_errors_name_the_line_and_the_problem() {
        let key = generate_keypair().public.to_string();
        let input = format!(
            "alice\nbad!name\nalice\nbob,not-a-key\ncarol,{key}\ndave,{key}\nerin,{key},extra"
        );
        let errors = parse_bulk_peers(&input, true).unwrap_err();
        assert_eq!(errors.len(), 5, "{errors:?}");
        assert!(errors[0].contains("Line 2") && errors[0].contains("name must be"));
        assert!(errors[1].contains("Line 3") && errors[1].contains("already listed on line 1"));
        assert!(errors[2].contains("Line 4") && errors[2].contains("public key"));
        assert!(errors[3].contains("Line 6") && errors[3].contains("already used on line 5"));
        assert!(errors[4].contains("Line 7") && errors[4].contains("expected"));
    }

    #[test]
    fn keys_are_refused_when_the_server_generates_them() {
        let key = generate_keypair().public;
        let errors = parse_bulk_peers(&format!("alice,{key}"), false).unwrap_err();
        assert!(errors[0].contains("only be given in client mode"));
        assert!(parse_bulk_peers("alice\nbob", false).is_ok());
    }

    #[test]
    fn bulk_peers_need_at_least_one_and_at_most_fifty() {
        assert_eq!(
            parse_bulk_peers("# nothing\n", true).unwrap_err(),
            ["Enter at least one peer name."]
        );
        let fifty: String = (0..50).map(|i| format!("peer{i}\n")).collect();
        assert_eq!(parse_bulk_peers(&fifty, true).unwrap().len(), 50);
        assert!(
            parse_bulk_peers(&format!("{fifty}peer50\n"), true).unwrap_err()[0]
                .contains("At most 50")
        );
    }
}
