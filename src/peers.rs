use crate::ap::{ApSnapshot, ApStatus, SharedApState};
use crate::collector::{parse_conntrack_line, DeviceLiveRate, SharedDeviceRates};
use crate::config::FwConfig;
use crate::oui::{infer_category, is_randomized_mac, lookup_vendor};
use crate::store::{now_unix, Store};
use serde::Serialize;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::process::Command;

#[derive(Debug, Clone, Serialize)]
pub struct InsideDevice {
    pub ip: String,
    pub mac: String,
    pub hostname: String,
    pub alias: String,
    pub category: String,
    pub notes: String,
    pub vendor: String,
    pub randomized_mac: bool,
    pub connection: String, // "5 GHz" | "2.4 GHz" | "Wired" | ""
    pub signal_dbm: Option<i32>,
    pub rx_mbps: Option<f32>,
    pub tx_mbps: Option<f32>,
    pub iface: String,
    pub neigh_state: String,
    pub paused: bool,
    pub exempt_from_internet_block: bool,
    pub active_flows: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub live_rx_bps: u64,
    pub live_tx_bps: u64,
    pub last_seen: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct WanNeighbor {
    pub ip: String,
    pub mac: String,
    pub iface: String,
    pub state: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct OutsidePeer {
    pub ip: String,
    pub direction: String,
    pub protocols: Vec<String>,
    pub ports: Vec<u16>,
    pub active_flows: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub local_clients: Vec<String>,
    pub blocked: bool,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct WanDropStats {
    pub wan_input_packets: u64,
    pub wan_input_bytes: u64,
    pub forward_dropped_packets: u64,
    pub forward_dropped_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct NetworkPeersSnapshot {
    pub ts: u64,
    pub wan_iface: String,
    pub inside: Vec<InsideDevice>,
    pub wan_neighbors: Vec<WanNeighbor>,
    pub outside_peers: Vec<OutsidePeer>,
    pub wan_drops: WanDropStats,
    pub ap_status: Option<ApStatus>,
}

#[derive(Debug, Clone)]
pub struct RawNeighbor {
    pub ip: String,
    pub mac: String,
    pub iface: String,
    pub state: String,
}

pub fn is_private_ipv4(ip: &str) -> bool {
    let mut parts = ip.split('.');
    let (Some(a), Some(b)) = (
        parts.next().and_then(|v| v.parse::<u8>().ok()),
        parts.next().and_then(|v| v.parse::<u8>().ok()),
    ) else {
        return false;
    };
    a == 10
        || a == 127
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 169 && b == 254)
}

pub fn parse_all_ipv4_neighbors(output: &str) -> Vec<RawNeighbor> {
    let mut out = Vec::new();
    for line in output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        let ip = parts[0];
        if ip.contains(':') {
            continue;
        }
        let mut iface = None;
        let mut mac = None;
        let mut i = 1;
        while i + 1 < parts.len() {
            match parts[i] {
                "dev" => {
                    iface = Some(parts[i + 1]);
                    i += 2;
                }
                "lladdr" => {
                    mac = Some(parts[i + 1].to_lowercase());
                    i += 2;
                }
                _ => i += 1,
            }
        }
        let state = parts.last().copied().unwrap_or("UNKNOWN").to_string();
        if matches!(state.as_str(), "FAILED" | "INCOMPLETE") {
            continue;
        }
        if let (Some(dev), Some(lladdr)) = (iface, mac) {
            out.push(RawNeighbor {
                ip: ip.to_string(),
                mac: lladdr,
                iface: dev.to_string(),
                state,
            });
        }
    }
    out
}

pub fn parse_nft_drop_counters(output: &str) -> WanDropStats {
    let mut stats = WanDropStats::default();
    for line in output.lines() {
        let is_wan_in = line.contains("\"wan_input_dropped\"");
        let is_fwd = line.contains("\"forward_dropped\"");
        if !is_wan_in && !is_fwd {
            continue;
        }
        let toks: Vec<&str> = line.split_whitespace().collect();
        let mut pkts = 0u64;
        let mut bytes = 0u64;
        for w in toks.windows(2) {
            if w[0] == "packets" {
                pkts = w[1].parse().unwrap_or(0);
            } else if w[0] == "bytes" {
                bytes = w[1].parse().unwrap_or(0);
            }
        }
        if is_wan_in {
            stats.wan_input_packets = pkts;
            stats.wan_input_bytes = bytes;
        } else if is_fwd {
            stats.forward_dropped_packets = pkts;
            stats.forward_dropped_bytes = bytes;
        }
    }
    stats
}

#[derive(Default)]
struct PeerAgg {
    inbound: bool,
    protocols: BTreeSet<String>,
    ports: BTreeSet<u16>,
    active_flows: u64,
    bytes_tx: u64,
    bytes_rx: u64,
    local_clients: BTreeSet<String>,
}

pub fn aggregate_conntrack(
    conntrack_out: &str,
    blocked_ips: &HashSet<String>,
) -> (HashMap<String, (u64, u64, u64)>, Vec<OutsidePeer>) {
    let ts = now_unix();
    // inside_ip -> (flows, tx_bytes, rx_bytes)
    let mut inside_stats: HashMap<String, (u64, u64, u64)> = HashMap::new();
    let mut outside_map: HashMap<String, PeerAgg> = HashMap::new();

    for line in conntrack_out.lines() {
        let Some(f) = parse_conntrack_line(line, ts) else {
            continue;
        };
        let src_priv = is_private_ipv4(&f.src_ip);
        let dst_priv = is_private_ipv4(&f.dst_ip);

        if src_priv {
            let e = inside_stats.entry(f.src_ip.clone()).or_insert((0, 0, 0));
            e.0 += 1;
            e.1 = e.1.saturating_add(f.bytes_orig);
            e.2 = e.2.saturating_add(f.bytes_reply);
        }

        if src_priv && !dst_priv {
            let p = outside_map.entry(f.dst_ip.clone()).or_default();
            p.protocols.insert(f.proto);
            if f.dst_port > 0 {
                p.ports.insert(f.dst_port);
            }
            p.active_flows += 1;
            p.bytes_tx = p.bytes_tx.saturating_add(f.bytes_orig);
            p.bytes_rx = p.bytes_rx.saturating_add(f.bytes_reply);
            p.local_clients.insert(f.src_ip);
        } else if !src_priv && dst_priv {
            let p = outside_map.entry(f.src_ip.clone()).or_default();
            p.inbound = true;
            p.protocols.insert(f.proto);
            if f.dst_port > 0 {
                p.ports.insert(f.dst_port);
            }
            p.active_flows += 1;
            p.bytes_rx = p.bytes_rx.saturating_add(f.bytes_orig);
            p.bytes_tx = p.bytes_tx.saturating_add(f.bytes_reply);
            p.local_clients.insert(f.dst_ip);
        }
    }

    let mut outside_peers: Vec<OutsidePeer> = outside_map
        .into_iter()
        .map(|(ip, agg)| OutsidePeer {
            blocked: blocked_ips.contains(&ip),
            ip,
            direction: if agg.inbound {
                "inbound".into()
            } else {
                "outbound".into()
            },
            protocols: agg.protocols.into_iter().collect(),
            ports: agg.ports.into_iter().take(6).collect(),
            active_flows: agg.active_flows,
            bytes_tx: agg.bytes_tx,
            bytes_rx: agg.bytes_rx,
            local_clients: agg.local_clients.into_iter().collect(),
        })
        .collect();

    // Sort inbound first, then by total bytes descending
    outside_peers.sort_by(|a, b| {
        let a_in = a.direction == "inbound";
        let b_in = b.direction == "inbound";
        b_in.cmp(&a_in)
            .then_with(|| (b.bytes_tx + b.bytes_rx).cmp(&(a.bytes_tx + a.bytes_rx)))
            .then_with(|| b.active_flows.cmp(&a.active_flows))
    });

    (inside_stats, outside_peers)
}

/// Collect a live snapshot of inside devices, WAN L2 neighbors, outside remote peers, and WAN drops.
pub fn collect_network_peers(
    cfg: &FwConfig,
    store: &Store,
    ap_state: Option<&SharedApState>,
    device_rates: Option<&SharedDeviceRates>,
    dry_run: bool,
) -> NetworkPeersSnapshot {
    let ts = now_unix();
    let paused: HashSet<String> = cfg.paused_macs.iter().map(|m| m.to_lowercase()).collect();
    let exempt: HashSet<String> = cfg
        .internet_block
        .exempt_macs
        .iter()
        .map(|m| m.to_lowercase())
        .collect();
    let blocked_ips: HashSet<String> = cfg.blocked_ips.iter().cloned().collect();
    let meta_map = store.list_device_meta_map().unwrap_or_default();
    let ap_snap: ApSnapshot = ap_state
        .and_then(|s| s.read().ok().map(|g| g.clone()))
        .unwrap_or_default();
    let rates_snap: HashMap<String, DeviceLiveRate> = device_rates
        .and_then(|r| r.read().ok().map(|g| g.clone()))
        .unwrap_or_default();
    let ap_online = ap_snap.status.as_ref().map(|s| s.ok).unwrap_or(false);

    let neigh_out = if dry_run {
        String::new()
    } else {
        Command::new("ip")
            .args(["neigh", "show"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default()
    };

    let conntrack_out = if dry_run {
        String::new()
    } else {
        Command::new("conntrack")
            .arg("-L")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default()
    };

    let nft_out = if dry_run {
        String::new()
    } else {
        Command::new("nft")
            .args(["list", "table", "inet", "nulkast_fw"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default()
    };

    let raw_neighs = parse_all_ipv4_neighbors(&neigh_out);
    let (inside_stats, outside_peers) = aggregate_conntrack(&conntrack_out, &blocked_ips);
    let wan_drops = parse_nft_drop_counters(&nft_out);

    let mut wan_neighbors = Vec::new();
    let mut neigh_by_mac: HashMap<String, RawNeighbor> = HashMap::new();
    for n in raw_neighs {
        if n.iface == cfg.interfaces.wan {
            wan_neighbors.push(WanNeighbor {
                ip: n.ip,
                mac: n.mac,
                iface: n.iface,
                state: n.state,
            });
        } else {
            neigh_by_mac.insert(n.mac.clone(), n);
        }
    }

    let stored_devices = store.list_devices(512).unwrap_or_default();
    let mut inside_by_mac: HashMap<String, InsideDevice> = HashMap::new();

    let build_inside = |ip: String,
                        mac: String,
                        hostname: String,
                        iface: String,
                        neigh_state: String,
                        last_seen: u64|
     -> InsideDevice {
        let (flows, tx, rx) = inside_stats.get(&ip).copied().unwrap_or((0, 0, 0));
        let (live_rx_bps, live_tx_bps) = rates_snap
            .get(&ip)
            .filter(|r| ts.saturating_sub(r.updated_ts) <= 10)
            .map(|r| (r.rx_bps, r.tx_bps))
            .unwrap_or((0, 0));
        let clean_host = if hostname == "*" { String::new() } else { hostname };
        let vendor = lookup_vendor(&mac);
        let randomized = is_randomized_mac(&mac);
        let meta = meta_map.get(&mac);
        let alias = meta.map(|m| m.alias.clone()).unwrap_or_default();
        let notes = meta.map(|m| m.notes.clone()).unwrap_or_default();
        let category = meta
            .filter(|m| !m.category.is_empty())
            .map(|m| m.category.clone())
            .unwrap_or_else(|| {
                let name = if !alias.is_empty() { &alias } else { &clean_host };
                infer_category(name, &vendor).to_string()
            });
        let wifi = ap_snap.stations.get(&mac);
        let connection = if let Some(w) = wifi {
            w.band.clone()
        } else if ap_online {
            "Wired".to_string()
        } else {
            String::new()
        };
        InsideDevice {
            ip,
            paused: paused.contains(&mac),
            exempt_from_internet_block: exempt.contains(&mac),
            mac,
            hostname: clean_host,
            alias,
            category,
            notes,
            vendor,
            randomized_mac: randomized,
            connection,
            signal_dbm: wifi.map(|w| w.signal_dbm),
            rx_mbps: wifi.map(|w| w.rx_mbps),
            tx_mbps: wifi.map(|w| w.tx_mbps),
            iface,
            neigh_state,
            active_flows: flows,
            bytes_tx: tx,
            bytes_rx: rx,
            live_rx_bps,
            live_tx_bps,
            last_seen,
        }
    };

    for d in stored_devices {
        let mac = d.mac.to_lowercase();
        let neigh = neigh_by_mac.remove(&mac);
        let iface = neigh
            .as_ref()
            .map(|n| n.iface.clone())
            .unwrap_or_else(|| cfg.interfaces.lan.first().cloned().unwrap_or_else(|| "br0".into()));
        let neigh_state = neigh.map(|n| n.state).unwrap_or_else(|| "LEASE".into());
        inside_by_mac.insert(
            mac.clone(),
            build_inside(d.ip, mac, d.hostname, iface, neigh_state, d.last_seen),
        );
    }

    // Add any live LAN neighbors not yet in SQLite
    for (mac, n) in neigh_by_mac {
        inside_by_mac.insert(
            mac.clone(),
            build_inside(n.ip, mac, String::new(), n.iface, n.state, ts),
        );
    }

    let mut inside: Vec<InsideDevice> = inside_by_mac.into_values().collect();
    inside.sort_by(|a, b| {
        (b.live_rx_bps + b.live_tx_bps)
            .cmp(&(a.live_rx_bps + a.live_tx_bps))
            .then_with(|| b.active_flows.cmp(&a.active_flows))
            .then_with(|| a.ip.cmp(&b.ip))
    });

    NetworkPeersSnapshot {
        ts,
        wan_iface: cfg.interfaces.wan.clone(),
        inside,
        wan_neighbors,
        outside_peers,
        wan_drops,
        ap_status: ap_snap.status,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_neighbors_and_nft_counters_and_conntrack_peers() {
        let neigh = "\
198.51.100.1 dev wan0 lladdr 02:00:00:00:01:03 REACHABLE
10.100.0.71 dev br0 lladdr 02:00:00:00:02:04 REACHABLE
10.100.0.99 dev br0 FAILED
";
        let ns = parse_all_ipv4_neighbors(neigh);
        assert_eq!(ns.len(), 2);
        assert_eq!(ns[0].iface, "wan0");
        assert_eq!(ns[1].mac, "02:00:00:00:02:04");

        let nft = r#"
		counter packets 91 bytes 4499 comment "wan_input_dropped"
		counter packets 3 bytes 180 comment "forward_dropped"
"#;
        let drops = parse_nft_drop_counters(nft);
        assert_eq!(drops.wan_input_packets, 91);
        assert_eq!(drops.wan_input_bytes, 4499);
        assert_eq!(drops.forward_dropped_packets, 3);

        let ct = "\
tcp      6 431999 ESTABLISHED src=10.100.0.71 dst=1.1.1.1 sport=51234 dport=443 packets=10 bytes=1200 src=1.1.1.1 dst=198.51.100.42 sport=443 dport=51234 packets=12 bytes=8400 [ASSURED]
tcp      6 120 SYN_RECV src=203.0.113.55 dst=10.100.0.50 sport=44444 dport=22 packets=2 bytes=120 src=10.100.0.50 dst=203.0.113.55 sport=22 dport=44444 packets=1 bytes=60
";
        let blocked = HashSet::from(["203.0.113.55".to_string()]);
        let (inside, outside) = aggregate_conntrack(ct, &blocked);
        assert_eq!(inside.get("10.100.0.71").unwrap().0, 1);
        assert_eq!(outside.len(), 2);
        // Inbound sorted first
        assert_eq!(outside[0].ip, "203.0.113.55");
        assert_eq!(outside[0].direction, "inbound");
        assert!(outside[0].blocked);
        assert_eq!(outside[1].ip, "1.1.1.1");
        assert_eq!(outside[1].direction, "outbound");
        assert_eq!(outside[1].ports, vec![443]);
    }
}
