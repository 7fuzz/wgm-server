use std::{collections::HashSet, net::Ipv4Addr};

use ipnet::Ipv4Net;

/// Lowest free host address in `subnet`. The first host is reserved for the server.
pub fn next_free(subnet: Ipv4Net, used: &[Ipv4Addr]) -> Option<Ipv4Addr> {
    let used: HashSet<_> = used.iter().collect();
    subnet.hosts().skip(1).find(|ip| !used.contains(ip))
}

pub fn server_ip(subnet: Ipv4Net) -> Option<Ipv4Addr> {
    subnet.hosts().next()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn subnet(s: &str) -> Ipv4Net {
        s.parse().unwrap()
    }

    #[test]
    fn first_peer_gets_the_address_after_the_server() {
        assert_eq!(
            next_free(subnet("10.8.0.0/24"), &[]),
            Some("10.8.0.2".parse().unwrap())
        );
    }

    #[test]
    fn fills_gaps_before_extending() {
        let used = ["10.8.0.2", "10.8.0.4"].map(|s| s.parse().unwrap());
        assert_eq!(
            next_free(subnet("10.8.0.0/24"), &used),
            Some("10.8.0.3".parse().unwrap())
        );
    }

    #[test]
    fn returns_none_when_exhausted() {
        let used = ["10.8.0.2"].map(|s| s.parse().unwrap());
        assert_eq!(next_free(subnet("10.8.0.0/30"), &used), None);
    }

    #[test]
    fn server_takes_the_first_host() {
        assert_eq!(
            server_ip(subnet("10.8.0.0/24")),
            Some("10.8.0.1".parse().unwrap())
        );
    }
}
