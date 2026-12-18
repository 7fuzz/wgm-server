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

pub fn qr_png(text: &str) -> Option<Vec<u8>> {
    let code = qrcode::QrCode::new(text.as_bytes()).ok()?;
    let image = code
        .render::<image::Luma<u8>>()
        .min_dimensions(640, 640)
        .quiet_zone(true)
        .build();
    let mut bytes = Vec::new();
    image::DynamicImage::ImageLuma8(image)
        .write_to(
            &mut std::io::Cursor::new(&mut bytes),
            image::ImageFormat::Png,
        )
        .ok()?;
    Some(bytes)
}

/// Bundles files into an uncompressed ZIP (configs and PNGs are tiny, so no compression is needed).
pub fn zip_files(files: &[(String, Vec<u8>)]) -> Option<Vec<u8>> {
    use std::io::Write;

    let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let options =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    for (name, bytes) in files {
        writer.start_file(name.as_str(), options).ok()?;
        writer.write_all(bytes).ok()?;
    }
    Some(writer.finish().ok()?.into_inner())
}

/// Escapes everything except RFC 3986 unreserved characters, for use in a `data:` URL.
pub fn percent_encode(text: &str) -> String {
    text.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            other => format!("%{other:02X}"),
        })
        .collect()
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

    #[test]
    fn the_png_qr_code_decodes_back_to_the_config() {
        let config = "[Interface]\nPrivateKey = abc\nAddress = 10.8.0.2/32\n\n[Peer]\nEndpoint = 1.2.3.4:51820\n";
        let png = qr_png(config).unwrap();
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
        let gray = image::load_from_memory(&png).unwrap().to_luma8();
        assert!(gray.width() >= 640);
        let mut prepared = rqrr::PreparedImage::prepare(gray);
        let mut grids = prepared.detect_grids();
        assert_eq!(grids.len(), 1, "exactly one QR code");
        let (_, decoded) = grids.remove(0).decode().unwrap();
        assert_eq!(decoded, config, "scanning the image gives the same config");
    }

    #[test]
    fn percent_encoding_keeps_only_safe_characters() {
        assert_eq!(percent_encode("a b\n=+/"), "a%20b%0A%3D%2B%2F");
        assert_eq!(percent_encode("Az09-_.~"), "Az09-_.~");
    }

    #[test]
    fn zip_files_round_trip() {
        let files = vec![
            ("alice.conf".to_string(), b"[Interface]\n".to_vec()),
            ("bob.conf".to_string(), b"[Peer]\n".to_vec()),
        ];
        let bytes = zip_files(&files).unwrap();
        let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes)).unwrap();
        assert_eq!(archive.len(), 2);
        let mut text = String::new();
        std::io::Read::read_to_string(&mut archive.by_name("bob.conf").unwrap(), &mut text)
            .unwrap();
        assert_eq!(text, "[Peer]\n");
    }
}
