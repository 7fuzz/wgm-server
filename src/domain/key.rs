use std::{fmt, str::FromStr};

use base64::{Engine, engine::general_purpose::STANDARD};
use x25519_dalek::{PublicKey as DalekPublic, StaticSecret};

const KEY_LEN: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey([u8; KEY_LEN]);

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("key is not valid base64")]
    Base64,
    #[error("key must decode to {KEY_LEN} bytes")]
    Length,
}

impl FromStr for PublicKey {
    type Err = KeyError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes = STANDARD.decode(s.trim()).map_err(|_| KeyError::Base64)?;
        let array = bytes.try_into().map_err(|_| KeyError::Length)?;
        Ok(Self(array))
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&STANDARD.encode(self.0))
    }
}

pub struct KeyPair {
    pub private: String,
    pub public: PublicKey,
}

pub fn generate_keypair() -> KeyPair {
    let secret = StaticSecret::from(rand::random::<[u8; KEY_LEN]>());
    let public = DalekPublic::from(&secret);
    KeyPair {
        private: STANDARD.encode(secret.to_bytes()),
        public: PublicKey(public.to_bytes()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_public_key_round_trips() {
        let pair = generate_keypair();
        let parsed: PublicKey = pair.public.to_string().parse().unwrap();
        assert_eq!(parsed, pair.public);
    }

    #[test]
    fn private_key_derives_the_public_key() {
        let pair = generate_keypair();
        let bytes: [u8; KEY_LEN] = STANDARD.decode(&pair.private).unwrap().try_into().unwrap();
        let derived = DalekPublic::from(&StaticSecret::from(bytes));
        assert_eq!(derived.to_bytes(), pair.public.0);
    }

    #[test]
    fn rejects_bad_input() {
        assert!(matches!(
            "not base64!".parse::<PublicKey>(),
            Err(KeyError::Base64)
        ));
        assert!(matches!("AAAA".parse::<PublicKey>(), Err(KeyError::Length)));
    }

    #[test]
    fn trims_whitespace_from_pasted_keys() {
        let pair = generate_keypair();
        let pasted = format!("  {}\n", pair.public);
        assert_eq!(pasted.parse::<PublicKey>().unwrap(), pair.public);
    }
}
