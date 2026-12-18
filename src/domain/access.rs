use std::{fmt, str::FromStr};

use ipnet::Ipv4Net;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Any,
    Tcp,
    Udp,
    Icmp,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Icmp => "icmp",
        }
    }
}

impl FromStr for Protocol {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "any" => Ok(Self::Any),
            "tcp" => Ok(Self::Tcp),
            "udp" => Ok(Self::Udp),
            "icmp" => Ok(Self::Icmp),
            other => Err(format!("unknown protocol '{other}'")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortSpec(Vec<(u16, u16)>);

const MAX_PORT_RANGES: usize = 32;

impl PortSpec {
    pub fn nft_set(&self) -> String {
        format!("{{ {} }}", self)
    }
}

impl FromStr for PortSpec {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let parse = |text: &str| {
            text.trim()
                .parse::<u16>()
                .ok()
                .filter(|p| *p >= 1)
                .ok_or_else(|| format!("'{}' is not a port between 1 and 65535", text.trim()))
        };
        let mut ranges = Vec::new();
        for part in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let (start, end) = match part.split_once('-') {
                Some((a, b)) => (parse(a)?, parse(b)?),
                None => (parse(part)?, parse(part)?),
            };
            if start > end {
                return Err(format!("port range '{part}' is backwards"));
            }
            ranges.push((start, end));
        }
        if ranges.is_empty() {
            return Err("give at least one port".into());
        }
        ranges.sort_unstable();
        ranges.dedup();
        if ranges.len() > MAX_PORT_RANGES {
            return Err(format!("at most {MAX_PORT_RANGES} ports or ranges"));
        }
        Ok(Self(ranges))
    }
}

impl fmt::Display for PortSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let parts: Vec<String> = self
            .0
            .iter()
            .map(|(a, b)| {
                if a == b {
                    a.to_string()
                } else {
                    format!("{a}-{b}")
                }
            })
            .collect();
        f.write_str(&parts.join(", "))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resource {
    pub id: i64,
    pub name: String,
    pub destination: Ipv4Net,
    pub protocol: Protocol,
    pub ports: Option<PortSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewResource {
    pub name: String,
    pub destination: Ipv4Net,
    pub protocol: Protocol,
    pub ports: Option<PortSpec>,
}

pub fn valid_name(name: &str) -> bool {
    (1..=48).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

pub const NAME_RULE: &str = "1–48 characters: letters, digits, '-', '_' or '.'";

impl NewResource {
    pub fn parse(
        name: &str,
        destination: &str,
        protocol: &str,
        ports: &str,
    ) -> Result<Self, String> {
        let name = name.trim();
        if !valid_name(name) {
            return Err(format!("Name must be {NAME_RULE}."));
        }
        let destination = destination
            .trim()
            .parse::<Ipv4Net>()
            .or_else(|_| {
                destination
                    .trim()
                    .parse::<std::net::Ipv4Addr>()
                    .map(Ipv4Net::from)
            })
            .map_err(|_| {
                "Destination must be an IPv4 address or CIDR, e.g. 10.20.1.5 or 10.20.0.0/16."
                    .to_string()
            })?
            .trunc();
        let protocol = protocol.parse::<Protocol>()?;
        let ports = match (protocol, ports.trim()) {
            (_, "") => None,
            (Protocol::Tcp | Protocol::Udp, text) => Some(text.parse::<PortSpec>()?),
            _ => return Err("Ports can only be set for tcp or udp.".into()),
        };
        Ok(Self {
            name: name.to_string(),
            destination,
            protocol,
            ports,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_normalizes_port_lists() {
        let ports: PortSpec = "443, 80,8000-8100, 80".parse().unwrap();
        assert_eq!(ports.to_string(), "80, 443, 8000-8100");
        assert_eq!(ports.nft_set(), "{ 80, 443, 8000-8100 }");
    }

    #[test]
    fn rejects_bad_ports() {
        for bad in ["", "0", "65536", "abc", "90-80", "1-", "80;drop"] {
            assert!(bad.parse::<PortSpec>().is_err(), "{bad}");
        }
        let many = (1..=40)
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(",");
        assert!(many.parse::<PortSpec>().is_err());
    }

    #[test]
    fn resources_validate_every_field() {
        let ok = NewResource::parse("db-staging", "10.20.1.5", "tcp", "5432").unwrap();
        assert_eq!(ok.destination.to_string(), "10.20.1.5/32");
        assert_eq!(ok.ports.unwrap().to_string(), "5432");
        let net = NewResource::parse("lan", "10.20.1.77/24", "any", "").unwrap();
        assert_eq!(net.destination.to_string(), "10.20.1.0/24");

        assert!(NewResource::parse("bad name!", "10.0.0.1", "any", "").is_err());
        assert!(NewResource::parse("x", "not-an-ip", "any", "").is_err());
        assert!(
            NewResource::parse("x", "fd00::1", "any", "").is_err(),
            "IPv6 is not supported yet"
        );
        assert!(NewResource::parse("x", "10.0.0.1", "gre", "").is_err());
        assert!(NewResource::parse("x", "10.0.0.1", "icmp", "80").is_err());
        assert!(NewResource::parse("x", "10.0.0.1", "any", "80").is_err());
    }
}
