use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
    time::SystemTime,
};

use wireguard_control::{Backend, Device, DeviceUpdate, InterfaceName, Key, PeerConfigBuilder};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerStats {
    pub last_handshake: Option<SystemTime>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LivePeer {
    pub public_key: String,
    pub allowed_ips: Vec<String>,
    pub stats: PeerStats,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesiredPeer {
    pub public_key: String,
    pub ip: Ipv4Addr,
}

impl DesiredPeer {
    fn allowed_ip(&self) -> String {
        format!("{}/32", self.ip)
    }
}

pub trait WireGuard: Send + Sync + 'static {
    fn server_public_key(&self) -> io::Result<String>;
    fn live_peers(&self) -> io::Result<Vec<LivePeer>>;
    fn upsert_peer(&self, peer: &DesiredPeer) -> io::Result<()>;
    fn remove_peer(&self, public_key: &str) -> io::Result<()>;
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub upsert: Vec<DesiredPeer>,
    pub remove: Vec<String>,
}

pub fn plan(desired: &[DesiredPeer], live: &[LivePeer]) -> Plan {
    let live_by_key: HashMap<_, _> = live.iter().map(|p| (p.public_key.as_str(), p)).collect();
    let desired_keys: HashSet<_> = desired.iter().map(|p| p.public_key.as_str()).collect();

    let upsert = desired
        .iter()
        .filter(|want| {
            live_by_key
                .get(want.public_key.as_str())
                .is_none_or(|have| have.allowed_ips != [want.allowed_ip()])
        })
        .cloned()
        .collect();
    let remove = live
        .iter()
        .filter(|have| !desired_keys.contains(have.public_key.as_str()))
        .map(|have| have.public_key.clone())
        .collect();
    Plan { upsert, remove }
}

pub async fn reconcile(wg: Arc<dyn WireGuard>, desired: Vec<DesiredPeer>) -> anyhow::Result<()> {
    tokio::task::spawn_blocking(move || {
        let plan = plan(&desired, &wg.live_peers()?);
        for peer in &plan.upsert {
            wg.upsert_peer(peer)?;
        }
        for key in &plan.remove {
            wg.remove_peer(key)?;
        }
        if !plan.upsert.is_empty() || !plan.remove.is_empty() {
            tracing::info!(
                added_or_updated = plan.upsert.len(),
                removed = plan.remove.len(),
                "reconciled peers"
            );
        }
        Ok(())
    })
    .await?
}

pub struct KernelWireGuard {
    interface: InterfaceName,
}

impl KernelWireGuard {
    pub fn new(interface: &str) -> anyhow::Result<Self> {
        let interface = interface
            .parse()
            .map_err(|e| anyhow::anyhow!("invalid interface name '{interface}': {e}"))?;
        Ok(Self { interface })
    }

    fn device(&self) -> io::Result<Device> {
        Device::get(&self.interface, Backend::Kernel)
    }

    fn update(&self, update: DeviceUpdate) -> io::Result<()> {
        update.apply(&self.interface, Backend::Kernel)
    }
}

fn parse_key(key: &str) -> io::Result<Key> {
    Key::from_base64(key).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))
}

impl WireGuard for KernelWireGuard {
    fn server_public_key(&self) -> io::Result<String> {
        self.device()?
            .public_key
            .map(|key| key.to_base64())
            .ok_or_else(|| io::Error::other("interface has no private key configured"))
    }

    fn live_peers(&self) -> io::Result<Vec<LivePeer>> {
        Ok(self
            .device()?
            .peers
            .into_iter()
            .map(|peer| LivePeer {
                public_key: peer.config.public_key.to_base64(),
                allowed_ips: peer
                    .config
                    .allowed_ips
                    .iter()
                    .map(|ip| format!("{}/{}", ip.address, ip.cidr))
                    .collect(),
                stats: PeerStats {
                    last_handshake: peer.stats.last_handshake_time,
                    rx_bytes: peer.stats.rx_bytes,
                    tx_bytes: peer.stats.tx_bytes,
                },
            })
            .collect())
    }

    fn upsert_peer(&self, peer: &DesiredPeer) -> io::Result<()> {
        let key = parse_key(&peer.public_key)?;
        let config = PeerConfigBuilder::new(&key)
            .replace_allowed_ips()
            .add_allowed_ip(IpAddr::V4(peer.ip), 32);
        self.update(DeviceUpdate::new().add_peer(config))
    }

    fn remove_peer(&self, public_key: &str) -> io::Result<()> {
        let key = parse_key(public_key)?;
        self.update(DeviceUpdate::new().remove_peer_by_key(&key))
    }
}

#[cfg(test)]
pub mod mock {
    use std::{collections::BTreeMap, sync::Mutex};

    use super::*;

    #[derive(Default)]
    pub struct MockWireGuard {
        pub peers: Mutex<BTreeMap<String, Ipv4Addr>>,
    }

    impl WireGuard for MockWireGuard {
        fn server_public_key(&self) -> io::Result<String> {
            Ok("c2VydmVyLXB1YmxpYy1rZXktZm9yLXRlc3RzLTEyMzQ=".into())
        }

        fn live_peers(&self) -> io::Result<Vec<LivePeer>> {
            Ok(self
                .peers
                .lock()
                .unwrap()
                .iter()
                .map(|(key, ip)| LivePeer {
                    public_key: key.clone(),
                    allowed_ips: vec![format!("{ip}/32")],
                    stats: PeerStats::default(),
                })
                .collect())
        }

        fn upsert_peer(&self, peer: &DesiredPeer) -> io::Result<()> {
            self.peers
                .lock()
                .unwrap()
                .insert(peer.public_key.clone(), peer.ip);
            Ok(())
        }

        fn remove_peer(&self, public_key: &str) -> io::Result<()> {
            self.peers.lock().unwrap().remove(public_key);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;
    use crate::domain::key::generate_keypair;

    fn desired(key: &str, ip: &str) -> DesiredPeer {
        DesiredPeer {
            public_key: key.into(),
            ip: ip.parse().unwrap(),
        }
    }

    fn live(key: &str, ips: &[&str]) -> LivePeer {
        LivePeer {
            public_key: key.into(),
            allowed_ips: ips.iter().map(ToString::to_string).collect(),
            stats: PeerStats::default(),
        }
    }

    #[test]
    fn plan_adds_missing_peers() {
        let plan = plan(&[desired("a", "10.8.0.2")], &[]);
        assert_eq!(plan.upsert, vec![desired("a", "10.8.0.2")]);
        assert!(plan.remove.is_empty());
    }

    #[test]
    fn plan_removes_unknown_peers() {
        let plan = plan(&[], &[live("a", &["10.8.0.2/32"])]);
        assert_eq!(plan.remove, vec!["a".to_string()]);
        assert!(plan.upsert.is_empty());
    }

    #[test]
    fn plan_updates_peers_whose_ip_changed() {
        let plan = plan(&[desired("a", "10.8.0.3")], &[live("a", &["10.8.0.2/32"])]);
        assert_eq!(plan.upsert, vec![desired("a", "10.8.0.3")]);
    }

    #[test]
    fn plan_is_empty_when_in_sync() {
        let plan = plan(&[desired("a", "10.8.0.2")], &[live("a", &["10.8.0.2/32"])]);
        assert_eq!(plan, Plan::default());
    }

    #[test]
    fn kernel_backend_manages_peers_on_a_real_interface() {
        let iface = "wgtest0";
        let created = Command::new("ip")
            .args(["link", "add", iface, "type", "wireguard"])
            .status()
            .is_ok_and(|s| s.success());
        if !created {
            eprintln!("skipping: cannot create a wireguard interface (run inside `unshare -Urn`)");
            return;
        }

        let server = generate_keypair();
        let name: InterfaceName = iface.parse().unwrap();
        let private = Key::from_base64(&server.private).unwrap();
        DeviceUpdate::new()
            .set_private_key(private)
            .apply(&name, Backend::Kernel)
            .unwrap();

        let wg = KernelWireGuard::new(iface).unwrap();
        assert_eq!(wg.server_public_key().unwrap(), server.public.to_string());

        let alice = generate_keypair().public.to_string();
        let bob = generate_keypair().public.to_string();
        wg.upsert_peer(&desired(&alice, "10.8.0.2")).unwrap();
        wg.upsert_peer(&desired(&bob, "10.8.0.3")).unwrap();

        let peers = wg.live_peers().unwrap();
        assert_eq!(peers.len(), 2);
        let alice_live = peers.iter().find(|p| p.public_key == alice).unwrap();
        assert_eq!(alice_live.allowed_ips, ["10.8.0.2/32"]);

        wg.upsert_peer(&desired(&alice, "10.8.0.9")).unwrap();
        let peers = wg.live_peers().unwrap();
        let alice_live = peers.iter().find(|p| p.public_key == alice).unwrap();
        assert_eq!(alice_live.allowed_ips, ["10.8.0.9/32"]);

        wg.remove_peer(&bob).unwrap();
        let remaining: Vec<_> = wg
            .live_peers()
            .unwrap()
            .into_iter()
            .map(|p| p.public_key)
            .collect();
        assert_eq!(remaining, [alice]);
    }
}
