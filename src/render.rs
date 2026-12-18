use std::collections::HashMap;

use ipnet::Ipv4Net;

use crate::domain::{allowed_ips::AllowedIps, ipam};

pub const PRIVATE_KEY_PLACEHOLDER: &str = "<paste your private key here>";
const DEFAULT_KEEPALIVE: u16 = 25;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientSettings {
    pub endpoint: String,
    pub dns: Option<String>,
    pub mtu: Option<u16>,
    pub keepalive: u16,
    pub served: Option<AllowedIps>,
}

impl ClientSettings {
    pub fn allowed_ips_for<'a>(&'a self, fallback: &'a AllowedIps) -> &'a AllowedIps {
        self.served.as_ref().unwrap_or(fallback)
    }

    pub fn from_map(map: &HashMap<String, String>) -> Option<Self> {
        let endpoint = map.get("endpoint").filter(|e| !e.is_empty())?.clone();
        Some(Self {
            endpoint,
            dns: map.get("dns").filter(|d| !d.is_empty()).cloned(),
            mtu: map.get("mtu").and_then(|m| m.parse().ok()),
            keepalive: map
                .get("keepalive")
                .and_then(|k| k.parse().ok())
                .unwrap_or(DEFAULT_KEEPALIVE),
            served: map
                .get("served_networks")
                .filter(|s| !s.trim().is_empty())
                .and_then(|s| s.parse::<AllowedIps>().ok()),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Preset {
    SshOnly,
    PrivateSubnet,
    FullTunnel,
    Custom,
}

impl Preset {
    pub fn from_form(value: &str) -> Option<Self> {
        match value {
            "ssh" => Some(Self::SshOnly),
            "subnet" => Some(Self::PrivateSubnet),
            "full" => Some(Self::FullTunnel),
            "custom" => Some(Self::Custom),
            _ => None,
        }
    }

    pub fn allowed_ips(self, subnet: Ipv4Net, custom: &str) -> Result<AllowedIps, String> {
        let spec = match self {
            Self::SshOnly => {
                let server = ipam::server_ip(subnet).ok_or("subnet has no usable addresses")?;
                format!("{server}/32")
            }
            Self::PrivateSubnet => subnet.to_string(),
            Self::FullTunnel => "0.0.0.0/0, ::/0".to_string(),
            Self::Custom => custom.to_string(),
        };
        spec.parse().map_err(|e| format!("{e}"))
    }
}

pub struct ClientConfig<'a> {
    pub private_key: &'a str,
    pub address: std::net::Ipv4Addr,
    pub server_public_key: &'a str,
    pub allowed_ips: &'a AllowedIps,
    pub settings: &'a ClientSettings,
}

pub fn client_config(config: &ClientConfig) -> String {
    let mut out = format!(
        "[Interface]\nPrivateKey = {}\nAddress = {}/32\n",
        config.private_key, config.address
    );
    if let Some(dns) = &config.settings.dns {
        out.push_str(&format!("DNS = {dns}\n"));
    }
    if let Some(mtu) = config.settings.mtu {
        out.push_str(&format!("MTU = {mtu}\n"));
    }
    out.push_str(&format!(
        "\n[Peer]\nPublicKey = {}\nEndpoint = {}\nAllowedIPs = {}\n",
        config.server_public_key, config.settings.endpoint, config.allowed_ips
    ));
    if config.settings.keepalive > 0 {
        out.push_str(&format!(
            "PersistentKeepalive = {}\n",
            config.settings.keepalive
        ));
    }
    out
}

pub fn qr_svg(text: &str) -> Option<String> {
    let code = qrcode::QrCode::new(text.as_bytes()).ok()?;
    Some(
        code.render::<qrcode::render::svg::Color>()
            .min_dimensions(240, 240)
            .build(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> ClientSettings {
        ClientSettings {
            endpoint: "vpn.example.com:51820".into(),
            dns: None,
            mtu: None,
            keepalive: 25,
            served: None,
        }
    }

    fn subnet() -> Ipv4Net {
        "10.8.0.0/24".parse().unwrap()
    }

    #[test]
    fn presets_map_to_the_expected_routes() {
        let ssh = Preset::SshOnly.allowed_ips(subnet(), "").unwrap();
        assert_eq!(ssh.to_string(), "10.8.0.1/32");
        let net = Preset::PrivateSubnet.allowed_ips(subnet(), "").unwrap();
        assert_eq!(net.to_string(), "10.8.0.0/24");
        let full = Preset::FullTunnel.allowed_ips(subnet(), "").unwrap();
        assert_eq!(full.to_string(), "0.0.0.0/0, ::/0");
        let custom = Preset::Custom
            .allowed_ips(subnet(), "192.168.1.0/24")
            .unwrap();
        assert_eq!(custom.to_string(), "192.168.1.0/24");
        assert!(Preset::Custom.allowed_ips(subnet(), "nope").is_err());
    }

    #[test]
    fn renders_a_complete_client_config() {
        let allowed: AllowedIps = "10.8.0.1/32".parse().unwrap();
        let text = client_config(&ClientConfig {
            private_key: "PRIV",
            address: "10.8.0.2".parse().unwrap(),
            server_public_key: "SERVERPUB",
            allowed_ips: &allowed,
            settings: &ClientSettings {
                dns: Some("10.8.0.1".into()),
                mtu: Some(1380),
                ..settings()
            },
        });
        assert_eq!(
            text,
            "[Interface]\nPrivateKey = PRIV\nAddress = 10.8.0.2/32\nDNS = 10.8.0.1\nMTU = 1380\n\n[Peer]\nPublicKey = SERVERPUB\nEndpoint = vpn.example.com:51820\nAllowedIPs = 10.8.0.1/32\nPersistentKeepalive = 25\n"
        );
    }

    #[test]
    fn omits_optional_lines_and_zero_keepalive() {
        let allowed: AllowedIps = "10.8.0.1/32".parse().unwrap();
        let text = client_config(&ClientConfig {
            private_key: "PRIV",
            address: "10.8.0.2".parse().unwrap(),
            server_public_key: "SERVERPUB",
            allowed_ips: &allowed,
            settings: &ClientSettings {
                keepalive: 0,
                ..settings()
            },
        });
        assert!(!text.contains("DNS"));
        assert!(!text.contains("MTU"));
        assert!(!text.contains("PersistentKeepalive"));
    }

    #[test]
    fn settings_require_an_endpoint() {
        let mut map = HashMap::new();
        assert!(ClientSettings::from_map(&map).is_none());
        map.insert("endpoint".into(), "vpn.example.com:51820".into());
        assert_eq!(ClientSettings::from_map(&map).unwrap().keepalive, 25);
    }

    #[test]
    fn qr_code_renders_as_svg() {
        assert!(qr_svg("hello").unwrap().contains("<svg"));
    }
}
