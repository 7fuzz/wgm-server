use std::{fmt, str::FromStr};

use ipnet::IpNet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedIps(Vec<IpNet>);

#[derive(Debug, thiserror::Error)]
pub enum AllowedIpsError {
    #[error("at least one network is required")]
    Empty,
    #[error("invalid network '{0}'")]
    Invalid(String),
}

impl AllowedIps {
    pub fn nets(&self) -> &[IpNet] {
        &self.0
    }
}

impl FromStr for AllowedIps {
    type Err = AllowedIpsError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let nets = s
            .split(',')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(|part| {
                part.parse::<IpNet>()
                    .map_err(|_| AllowedIpsError::Invalid(part.to_string()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        if nets.is_empty() {
            return Err(AllowedIpsError::Empty);
        }
        Ok(Self(nets))
    }
}

impl fmt::Display for AllowedIps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let joined: Vec<String> = self.0.iter().map(ToString::to_string).collect();
        f.write_str(&joined.join(", "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_displays_comma_separated_networks() {
        let ips: AllowedIps = "10.8.0.0/24,192.168.50.0/24".parse().unwrap();
        assert_eq!(ips.to_string(), "10.8.0.0/24, 192.168.50.0/24");
    }

    #[test]
    fn accepts_full_tunnel() {
        assert!("0.0.0.0/0, ::/0".parse::<AllowedIps>().is_ok());
    }

    #[test]
    fn rejects_empty_and_invalid() {
        assert!(matches!(
            "".parse::<AllowedIps>(),
            Err(AllowedIpsError::Empty)
        ));
        assert!(matches!(
            "10.8.0.0/99".parse::<AllowedIps>(),
            Err(AllowedIpsError::Invalid(_))
        ));
        assert!(matches!(
            "hello".parse::<AllowedIps>(),
            Err(AllowedIpsError::Invalid(_))
        ));
    }
}
