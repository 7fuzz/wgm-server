use std::{
    io::{self, Write},
    net::Ipv4Addr,
    process::{Command, Stdio},
};

use ipnet::Ipv4Net;

use crate::domain::access::{Protocol, Resource};

pub const TABLE: &str = "wgmgr";

pub struct GroupRules {
    pub id: i64,
    pub members: Vec<Ipv4Addr>,
    pub resources: Vec<Resource>,
}

pub struct Model {
    pub interface: String,
    pub subnet: Ipv4Net,
    pub nat: bool,
    pub groups: Vec<GroupRules>,
}

fn valid_interface(name: &str) -> bool {
    (1..=15).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn rule(group_id: i64, resource: &Resource) -> String {
    let mut parts = vec![format!("ip saddr @g{group_id}")];
    if resource.destination.prefix_len() > 0 {
        parts.push(format!("ip daddr {}", resource.destination));
    }
    match (resource.protocol, &resource.ports) {
        (Protocol::Any, _) => {}
        (Protocol::Icmp, _) => parts.push("ip protocol icmp".into()),
        (Protocol::Tcp, None) => parts.push("meta l4proto tcp".into()),
        (Protocol::Tcp, Some(ports)) => parts.push(format!("tcp dport {}", ports.nft_set())),
        (Protocol::Udp, None) => parts.push("meta l4proto udp".into()),
        (Protocol::Udp, Some(ports)) => parts.push(format!("udp dport {}", ports.nft_set())),
    }
    parts.push("accept".into());
    parts.join(" ")
}

pub fn render(model: &Model) -> Result<String, String> {
    if !valid_interface(&model.interface) {
        return Err(format!(
            "interface name '{}' is not safe to use in firewall rules",
            model.interface
        ));
    }
    let wg = &model.interface;
    let mut out =
        format!("add table inet {TABLE}\ndelete table inet {TABLE}\ntable inet {TABLE} {{\n");

    let active: Vec<&GroupRules> = model
        .groups
        .iter()
        .filter(|g| !g.members.is_empty() && !g.resources.is_empty())
        .collect();
    for group in &active {
        let mut members = group.members.clone();
        members.sort();
        members.dedup();
        let elements: Vec<String> = members.iter().map(ToString::to_string).collect();
        out.push_str(&format!(
            "\tset g{} {{\n\t\ttype ipv4_addr\n\t\telements = {{ {} }}\n\t}}\n",
            group.id,
            elements.join(", ")
        ));
    }

    out.push_str(&format!(
        "\tchain forward {{\n\t\ttype filter hook forward priority -10; policy accept;\n\t\tiifname \"{wg}\" jump from_peers\n\t\toifname \"{wg}\" ct state established,related accept\n\t\toifname \"{wg}\" drop\n\t}}\n"
    ));
    // Packets from peers are matched against the current rules without a conntrack shortcut, so
    // removing a peer or a rule also cuts connections that are already open.
    out.push_str("\tchain from_peers {\n\t\tct state invalid drop\n");
    for group in &active {
        for resource in &group.resources {
            out.push_str(&format!("\t\t{}\n", rule(group.id, resource)));
        }
    }
    out.push_str("\t\tdrop\n\t}\n");

    if model.nat {
        out.push_str(&format!(
            "\tchain postrouting {{\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n\t\tip saddr {} oifname != \"{wg}\" masquerade\n\t}}\n",
            model.subnet
        ));
    }
    out.push_str("}\n");
    Ok(out)
}

pub trait Firewall: Send + Sync + 'static {
    fn apply(&self, ruleset: &str) -> io::Result<()>;
    fn is_loaded(&self) -> bool;
}

pub struct Nft;

impl Firewall for Nft {
    fn apply(&self, ruleset: &str) -> io::Result<()> {
        let mut child = Command::new("nft")
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("running `nft` (is nftables installed?): {e}"),
                )
            })?;
        child
            .stdin
            .take()
            .expect("stdin was piped")
            .write_all(ruleset.as_bytes())?;
        let output = child.wait_with_output()?;
        if output.status.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "nft rejected the ruleset: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )))
        }
    }

    fn is_loaded(&self) -> bool {
        Command::new("nft")
            .args(["list", "table", "inet", TABLE])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
}

pub fn forwarding_enabled() -> Option<bool> {
    std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
        .ok()
        .map(|v| v.trim() == "1")
}

#[cfg(test)]
pub mod mock {
    use std::sync::Mutex;

    use super::*;

    #[derive(Default)]
    pub struct MockFirewall {
        pub applied: Mutex<Vec<String>>,
        pub fail: Mutex<bool>,
    }

    impl Firewall for MockFirewall {
        fn apply(&self, ruleset: &str) -> io::Result<()> {
            if *self.fail.lock().unwrap() {
                return Err(io::Error::other("mock failure"));
            }
            self.applied.lock().unwrap().push(ruleset.to_string());
            Ok(())
        }

        fn is_loaded(&self) -> bool {
            !self.applied.lock().unwrap().is_empty()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::access::NewResource;

    fn resource(id: i64, destination: &str, protocol: &str, ports: &str) -> Resource {
        let new = NewResource::parse("r", destination, protocol, ports).unwrap();
        Resource {
            id,
            name: new.name,
            destination: new.destination,
            protocol: new.protocol,
            ports: new.ports,
        }
    }

    fn model(groups: Vec<GroupRules>, nat: bool) -> Model {
        Model {
            interface: "wg0".into(),
            subnet: "10.8.0.0/24".parse().unwrap(),
            nat,
            groups,
        }
    }

    #[test]
    fn renders_the_expected_ruleset() {
        let groups = vec![GroupRules {
            id: 3,
            members: vec!["10.8.0.3".parse().unwrap(), "10.8.0.2".parse().unwrap()],
            resources: vec![
                resource(1, "10.20.1.5", "tcp", "5432, 6379"),
                resource(2, "10.20.0.0/16", "icmp", ""),
                resource(3, "10.30.0.9", "any", ""),
            ],
        }];
        let text = render(&model(groups, true)).unwrap();
        assert!(
            text.starts_with("add table inet wgmgr\ndelete table inet wgmgr\ntable inet wgmgr {\n")
        );
        assert!(
            text.contains("elements = { 10.8.0.2, 10.8.0.3 }"),
            "members are sorted"
        );
        assert!(
            text.contains("ip saddr @g3 ip daddr 10.20.1.5/32 tcp dport { 5432, 6379 } accept")
        );
        assert!(text.contains("ip saddr @g3 ip daddr 10.20.0.0/16 ip protocol icmp accept"));
        assert!(text.contains("ip saddr @g3 ip daddr 10.30.0.9/32 accept"));
        assert!(text.contains("iifname \"wg0\" jump from_peers"));
        assert!(text.contains("ip saddr 10.8.0.0/24 oifname != \"wg0\" masquerade"));
        assert!(text.trim_end().ends_with('}'));
    }

    #[test]
    fn default_is_deny_for_peers_without_rules() {
        let text = render(&model(vec![], false)).unwrap();
        assert!(!text.contains("set g"), "no sets without groups");
        assert!(!text.contains("masquerade"), "nat can be switched off");
        let from_peers = text.split("chain from_peers").nth(1).unwrap();
        assert!(
            from_peers
                .trim_start()
                .starts_with("{\n\t\tct state invalid drop")
        );
        assert!(
            !from_peers.contains("established"),
            "no conntrack shortcut: revoking access must also cut open connections"
        );
        assert!(from_peers.contains("\t\tdrop\n\t}"));
    }

    #[test]
    fn groups_without_members_or_resources_emit_nothing() {
        let groups = vec![
            GroupRules {
                id: 1,
                members: vec![],
                resources: vec![resource(1, "10.1.1.1", "any", "")],
            },
            GroupRules {
                id: 2,
                members: vec!["10.8.0.2".parse().unwrap()],
                resources: vec![],
            },
        ];
        let text = render(&model(groups, true)).unwrap();
        assert!(!text.contains("@g1") && !text.contains("@g2") && !text.contains("set g"));
    }

    #[test]
    fn refuses_unsafe_interface_names() {
        let mut m = model(vec![], true);
        m.interface = "wg0\"; flush ruleset; \"".into();
        assert!(render(&m).is_err());
    }

    #[test]
    fn nft_accepts_the_generated_ruleset() {
        let groups = vec![GroupRules {
            id: 1,
            members: vec!["10.8.0.2".parse().unwrap()],
            resources: vec![
                resource(1, "10.20.1.5", "tcp", "22, 8000-8100"),
                resource(2, "10.21.0.0/16", "udp", ""),
                resource(3, "10.22.0.1", "icmp", ""),
            ],
        }];
        let text = render(&model(groups, true)).unwrap();
        let checked = Command::new("nft")
            .args(["-c", "-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                child.stdin.take().unwrap().write_all(text.as_bytes())?;
                child.wait_with_output()
            });
        match checked {
            Ok(output) if output.status.success() => {}
            Ok(output)
                if String::from_utf8_lossy(&output.stderr).contains("Operation not permitted") =>
            {
                eprintln!("skipping: nft needs privileges (run inside `unshare -Urn`)");
            }
            Ok(output) => panic!(
                "nft rejected the ruleset:\n{}\n{text}",
                String::from_utf8_lossy(&output.stderr)
            ),
            Err(e) => eprintln!("skipping: nft not available: {e}"),
        }
    }
}
