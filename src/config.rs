use std::{fs, net::SocketAddr, path::Path, path::PathBuf};

use ipnet::Ipv4Net;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct Config {
    pub server: ServerConfig,
    pub wireguard: WireguardConfig,
}

#[derive(Debug, Deserialize)]
pub struct ServerConfig {
    pub listen: SocketAddr,
    pub database: PathBuf,
    #[serde(default)]
    pub invite_listen: Option<SocketAddr>,
    #[serde(default)]
    pub public_url: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct WireguardConfig {
    pub interface: String,
    pub subnet: Ipv4Net,
}

impl ServerConfig {
    pub fn invite_base_url(&self) -> String {
        match &self.public_url {
            Some(url) => url.trim_end_matches('/').to_string(),
            None => format!("http://{}", self.invite_listen.unwrap_or(self.listen)),
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let raw = fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("reading {}: {e}", path.display()))?;
        Ok(toml::from_str(&raw)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_example_config() {
        let config: Config = toml::from_str(include_str!("../config.example.toml")).unwrap();
        assert_eq!(config.wireguard.interface, "wg0");
        assert_eq!(config.wireguard.subnet.to_string(), "10.8.0.0/24");
        assert!(config.server.listen.ip().is_loopback());
        assert!(config.server.invite_listen.is_none());
        assert_eq!(config.server.invite_base_url(), "http://127.0.0.1:8080");
    }

    #[test]
    fn invite_links_prefer_the_public_url() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "127.0.0.1:8080"
            invite_listen = "0.0.0.0:8081"
            public_url = "https://invite.example.com/"
            database = "x.db"
            [wireguard]
            interface = "wg0"
            subnet = "10.8.0.0/24"
            "#,
        )
        .unwrap();
        assert_eq!(
            config.server.invite_base_url(),
            "https://invite.example.com"
        );
    }
}
