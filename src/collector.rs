use crate::api::WsEvent;
use crate::config::FwConfig;
use crate::dns;
use crate::peers::is_private_ipv4;
use crate::store::{now_unix, NewDnsQuery, NewFlow, StoreEvent, StoreWriter};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::broadcast;

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct DeviceLiveRate {
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub active_flows: u64,
    pub updated_ts: u64,
}

pub type SharedDeviceRates = Arc<RwLock<HashMap<String, DeviceLiveRate>>>;

pub fn new_shared_device_rates() -> SharedDeviceRates {
    Arc::new(RwLock::new(HashMap::new()))
}

/// Compute per-LAN-device live WAN Rx/Tx rates (bits/sec) by diffing conntrack flow byte counters
/// across consecutive 2s collector ticks. Zero extra syscalls or DB writes.
pub fn compute_device_rates(
    flows: &[NewFlow],
    prev_flows: &HashMap<String, (u64, u64)>,
    dt_secs: f64,
    ts: u64,
) -> (HashMap<String, DeviceLiveRate>, HashMap<String, (u64, u64)>) {
    let dt = dt_secs.max(0.25);
    let has_prev = !prev_flows.is_empty();
    let mut next_flows: HashMap<String, (u64, u64)> = HashMap::with_capacity(flows.len());
    // ip -> (delta_rx_bytes, delta_tx_bytes, active_flows)
    let mut agg: HashMap<String, (u64, u64, u64)> = HashMap::new();

    for f in flows {
        let key = format!(
            "{}:{}:{}:{}:{}",
            f.proto, f.src_ip, f.src_port, f.dst_ip, f.dst_port
        );
        let (d_orig, d_reply) = if has_prev {
            match prev_flows.get(&key) {
                Some((po, pr)) => (
                    f.bytes_orig.saturating_sub(*po),
                    f.bytes_reply.saturating_sub(*pr),
                ),
                None => (f.bytes_orig, f.bytes_reply),
            }
        } else {
            (0, 0)
        };
        next_flows.insert(key, (f.bytes_orig, f.bytes_reply));

        let src_priv = is_private_ipv4(&f.src_ip);
        let dst_priv = is_private_ipv4(&f.dst_ip);
        if src_priv && !dst_priv {
            let e = agg.entry(f.src_ip.clone()).or_insert((0, 0, 0));
            e.0 = e.0.saturating_add(d_reply); // WAN reply -> LAN device download (Rx)
            e.1 = e.1.saturating_add(d_orig);  // LAN orig -> WAN upload (Tx)
            e.2 += 1;
        } else if !src_priv && dst_priv {
            let e = agg.entry(f.dst_ip.clone()).or_insert((0, 0, 0));
            e.0 = e.0.saturating_add(d_orig);
            e.1 = e.1.saturating_add(d_reply);
            e.2 += 1;
        }
    }

    let rates = agg
        .into_iter()
        .map(|(ip, (rx_b, tx_b, active_flows))| {
            let rx_bps = ((rx_b as f64) * 8.0 / dt).round() as u64;
            let tx_bps = ((tx_b as f64) * 8.0 / dt).round() as u64;
            (
                ip,
                DeviceLiveRate {
                    rx_bps,
                    tx_bps,
                    active_flows,
                    updated_ts: ts,
                },
            )
        })
        .collect();

    (rates, next_flows)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedNeighbor {
    pub ip: String,
    pub mac: String,
    pub iface: String,
}

/// Parse `ip neigh show` output to discover active LAN devices even when DHCP is disabled.
pub fn parse_ip_neigh(output: &str, lan_ifaces: &HashSet<String>) -> Vec<ParsedNeighbor> {
    let mut out = Vec::new();
    for line in output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 5 {
            continue;
        }
        let ip = parts[0];
        if ip.contains(':') {
            continue; // IPv4 focus in Phase 2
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
        let state = parts.last().copied().unwrap_or("");
        if matches!(state, "FAILED" | "INCOMPLETE") {
            continue;
        }
        if let (Some(dev), Some(lladdr)) = (iface, mac) {
            if lan_ifaces.is_empty() || lan_ifaces.contains(dev) {
                out.push(ParsedNeighbor {
                    ip: ip.to_string(),
                    mac: lladdr,
                    iface: dev.to_string(),
                });
            }
        }
    }
    out
}

/// Parse a single line of `conntrack -L` output into a `NewFlow`.
pub fn parse_conntrack_line(line: &str, ts: u64) -> Option<NewFlow> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 6 {
        return None;
    }
    let proto = tokens[0].to_string();
    if !matches!(proto.as_str(), "tcp" | "udp" | "icmp") {
        return None;
    }

    let mut state = String::from("ACTIVE");
    let mut src_ip = None;
    let mut dst_ip = None;
    let mut src_port: u16 = 0;
    let mut dst_port: u16 = 0;
    let mut bytes_orig: u64 = 0;
    let mut bytes_reply: u64 = 0;
    let mut seen_first_src = false;
    let mut bytes_seen = 0;

    for tok in &tokens[2..] {
        if !tok.contains('=') && !tok.starts_with('[') && tok.chars().all(|c| c.is_ascii_uppercase() || c == '_') {
            state = (*tok).to_string();
            continue;
        }
        if let Some((k, v)) = tok.split_once('=') {
            match k {
                "src" => {
                    if !seen_first_src {
                        src_ip = Some(v.to_string());
                        seen_first_src = true;
                    }
                }
                "dst" => {
                    if dst_ip.is_none() {
                        dst_ip = Some(v.to_string());
                    }
                }
                "sport" => {
                    if src_port == 0 {
                        src_port = v.parse().unwrap_or(0);
                    }
                }
                "dport" => {
                    if dst_port == 0 {
                        dst_port = v.parse().unwrap_or(0);
                    }
                }
                "bytes" => {
                    let b = v.parse::<u64>().unwrap_or(0);
                    if bytes_seen == 0 {
                        bytes_orig = b;
                    } else if bytes_seen == 1 {
                        bytes_reply = b;
                    }
                    bytes_seen += 1;
                }
                _ => {}
            }
        }
    }

    let src = src_ip?;
    let dst = dst_ip?;
    // Skip loopback noise
    if src.starts_with("127.") && dst.starts_with("127.") {
        return None;
    }

    Some(NewFlow {
        ts,
        proto,
        src_ip: src,
        src_port,
        dst_ip: dst,
        dst_port,
        bytes_orig,
        bytes_reply,
        state,
    })
}

/// Parse a dnsmasq `query[TYPE] <domain> from <client_ip>` log line.
pub fn parse_dnsmasq_query_line(
    line: &str,
    ts: u64,
    blocked_domains: &HashSet<String>,
) -> Option<NewDnsQuery> {
    let idx = line.find("query[")?;
    let rest = &line[idx + "query[".len()..];
    let close = rest.find(']')?;
    let qtype = rest[..close].trim().to_string();
    let after = rest[close + 1..].trim();
    // Expected: "<domain> from <client_ip>"
    let mut parts = after.split_whitespace();
    let domain = parts.next()?.to_lowercase();
    let kw = parts.next()?;
    if kw != "from" {
        return None;
    }
    let client_ip = parts.next()?.to_string();
    let action = if is_domain_blocked(&domain, blocked_domains) {
        "sinkholed".to_string()
    } else {
        "allowed".to_string()
    };

    Some(NewDnsQuery {
        ts,
        client_ip,
        domain,
        qtype,
        action,
    })
}

fn is_domain_blocked(domain: &str, blocked: &HashSet<String>) -> bool {
    if blocked.contains(domain) {
        return true;
    }
    let mut s = domain;
    while let Some((_, parent)) = s.split_once('.') {
        if blocked.contains(parent) {
            return true;
        }
        s = parent;
    }
    false
}

/// Spawn async background collector for devices (leases + ip neigh), conntrack flows, and dnsmasq queries.
pub fn spawn_collectors(
    config_path: PathBuf,
    state_dir: PathBuf,
    writer: StoreWriter,
    events_tx: broadcast::Sender<WsEvent>,
    device_rates: SharedDeviceRates,
) {
    // 1. Device + Flow collector (every 2 seconds; DB writes throttled to avoid row bloat)
    let cfg_path_1 = config_path.clone();
    let st_dir_1 = state_dir.clone();
    let writer_1 = writer.clone();
    let ev_tx_1 = events_tx.clone();
    tokio::spawn(async move {
        // Key -> (bytes_orig, bytes_reply, last_recorded_ts, last_state)
        let mut seen_flows: HashMap<String, (u64, u64, u64, String)> = HashMap::new();
        let mut prev_rate_flows: HashMap<String, (u64, u64)> = HashMap::new();
        let mut prev_rate_at = Instant::now();
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        loop {
            tick.tick().await;
            let cfg = FwConfig::load(&cfg_path_1).ok();
            let lan_ifaces: HashSet<String> = cfg
                .as_ref()
                .map(|c| c.interfaces.lan.iter().cloned().collect())
                .unwrap_or_default();
            let ts = now_unix();

            // Read DHCP leases
            let leases = dns::read_leases(&st_dir_1);
            for l in leases {
                writer_1.try_send(StoreEvent::UpsertDevice {
                    mac: l.mac.clone(),
                    ip: l.ip.clone(),
                    hostname: l.hostname.clone(),
                    ts,
                });
            }

            // Read `ip neigh show` in blocking pool
            let lan_clone = lan_ifaces.clone();
            let neighs = tokio::task::spawn_blocking(move || {
                Command::new("ip")
                    .args(["neigh", "show"])
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .map(|o| parse_ip_neigh(&String::from_utf8_lossy(&o.stdout), &lan_clone))
                    .unwrap_or_default()
            })
            .await
            .unwrap_or_default();

            for n in neighs {
                writer_1.try_send(StoreEvent::UpsertDevice {
                    mac: n.mac,
                    ip: n.ip,
                    hostname: String::new(),
                    ts,
                });
            }

            // Read `conntrack -L` in blocking pool
            let flows = tokio::task::spawn_blocking(move || {
                Command::new("conntrack")
                    .arg("-L")
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .map(|o| {
                        String::from_utf8_lossy(&o.stdout)
                            .lines()
                            .filter_map(|line| parse_conntrack_line(line, ts))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default()
            })
            .await
            .unwrap_or_default();

            let now_inst = Instant::now();
            let dt = now_inst.duration_since(prev_rate_at).as_secs_f64();
            prev_rate_at = now_inst;
            let (next_rates, next_rate_flows) =
                compute_device_rates(&flows, &prev_rate_flows, dt, ts);
            prev_rate_flows = next_rate_flows;
            if let Ok(mut guard) = device_rates.write() {
                *guard = next_rates;
            }

            for f in flows {
                let key = format!(
                    "{}:{}:{}:{}:{}",
                    f.proto, f.src_ip, f.src_port, f.dst_ip, f.dst_port
                );
                let should_record = match seen_flows.get(&key) {
                    None => true, // Brand-new flow: record immediately
                    Some((bo, br, last_ts, last_state)) => {
                        let bytes_changed = *bo != f.bytes_orig || *br != f.bytes_reply;
                        let delta_bytes = f.bytes_orig.saturating_sub(*bo)
                            + f.bytes_reply.saturating_sub(*br);
                        let state_changed = *last_state != f.state;
                        state_changed
                            || (bytes_changed
                                && (ts.saturating_sub(*last_ts) >= 30 || delta_bytes >= 1_048_576))
                    }
                };
                if should_record {
                    seen_flows.insert(key, (f.bytes_orig, f.bytes_reply, ts, f.state.clone()));
                    let _ = ev_tx_1.send(WsEvent::Flow(f.clone()));
                    writer_1.try_send(StoreEvent::RecordFlow(f));
                }
            }
            if seen_flows.len() > 2048 {
                seen_flows.retain(|_, (_, _, last_ts, _)| ts.saturating_sub(*last_ts) <= 300);
                if seen_flows.len() > 8192 {
                    seen_flows.clear();
                }
            }
        }
    });

    // 2. DNS log tailer (every 1 second; starts at EOF & reads bounded 256 KiB chunks so restarts never bloat RAM or duplicate rows)
    tokio::spawn(async move {
        let log_path = state_dir.join("dnsmasq.log");
        let mut offset: u64 = std::fs::metadata(&log_path).map(|m| m.len()).unwrap_or(0);
        let mut sinkhole_dedup: HashMap<(String, String, String), u64> = HashMap::new();
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        loop {
            tick.tick().await;
            let (new_offset, lines) = read_new_lines(&log_path, offset);
            offset = new_offset;
            if lines.is_empty() {
                continue;
            }
            let blocked: HashSet<String> = FwConfig::load(&config_path)
                .map(|c| c.blocked_domains.into_iter().map(|d| d.to_lowercase()).collect())
                .unwrap_or_default();
            let ts = now_unix();
            for line in lines {
                if let Some(q) = parse_dnsmasq_query_line(&line, ts, &blocked) {
                    if q.action == "sinkholed" {
                        let dkey = (q.client_ip.clone(), q.domain.clone(), q.qtype.clone());
                        if let Some(&prev_ts) = sinkhole_dedup.get(&dkey) {
                            if ts.saturating_sub(prev_ts) < 10 {
                                continue;
                            }
                        }
                        sinkhole_dedup.insert(dkey, ts);
                    }
                    let _ = events_tx.send(WsEvent::DnsQuery(q.clone()));
                    writer.try_send(StoreEvent::RecordDnsQuery(q));
                }
            }
            if sinkhole_dedup.len() > 2048 {
                sinkhole_dedup.retain(|_, last_ts| ts.saturating_sub(*last_ts) < 30);
            }
        }
    });
}

fn read_new_lines(path: &Path, mut offset: u64) -> (u64, Vec<String>) {
    const MAX_CHUNK_BYTES: u64 = 256 * 1024;
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return (0, Vec::new()),
    };
    let len = match file.metadata() {
        Ok(m) => m.len(),
        Err(_) => return (offset, Vec::new()),
    };
    if len < offset {
        offset = 0; // log rotated/truncated
    }
    if len == offset {
        return (offset, Vec::new());
    }
    if file.seek(SeekFrom::Start(offset)).is_err() {
        return (offset, Vec::new());
    }
    let to_read = (len - offset).min(MAX_CHUNK_BYTES) as usize;
    let mut raw = vec![0u8; to_read];
    let n = match file.read(&mut raw) {
        Ok(0) | Err(_) => return (offset, Vec::new()),
        Ok(n) => n,
    };
    raw.truncate(n);
    // Stop on the last newline boundary so we never split a partial log line across ticks
    let usable = if offset + (n as u64) < len {
        match raw.iter().rposition(|&b| b == b'\n') {
            Some(pos) => pos + 1,
            None => n,
        }
    } else {
        n
    };
    let text = String::from_utf8_lossy(&raw[..usable]);
    let new_offset = offset + usable as u64;
    let lines = text.lines().map(|l| l.to_string()).collect();
    (new_offset, lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_conntrack_tcp_line() {
        let line = "tcp      6 431999 ESTABLISHED src=10.100.0.20 dst=10.200.0.2 sport=54321 dport=8080 packets=5 bytes=412 src=10.200.0.2 dst=10.200.0.10 sport=8080 dport=54321 packets=4 bytes=980 [ASSURED] mark=0 use=1";
        let f = parse_conntrack_line(line, 12345).expect("must parse");
        assert_eq!(f.proto, "tcp");
        assert_eq!(f.state, "ESTABLISHED");
        assert_eq!(f.src_ip, "10.100.0.20");
        assert_eq!(f.src_port, 54321);
        assert_eq!(f.dst_ip, "10.200.0.2");
        assert_eq!(f.dst_port, 8080);
        assert_eq!(f.bytes_orig, 412);
        assert_eq!(f.bytes_reply, 980);
    }

    #[test]
    fn parses_dnsmasq_query_and_sinkhole_match() {
        let mut blocked = HashSet::new();
        blocked.insert("bad.test".to_string());

        let q1 = parse_dnsmasq_query_line(
            "Nov 22 19:55:01 dnsmasq[42]: query[A] sub.bad.test from 10.100.0.20",
            100,
            &blocked,
        )
        .unwrap();
        assert_eq!(q1.domain, "sub.bad.test");
        assert_eq!(q1.qtype, "A");
        assert_eq!(q1.client_ip, "10.100.0.20");
        assert_eq!(q1.action, "sinkholed");

        let q2 = parse_dnsmasq_query_line(
            "Nov 22 19:55:01 dnsmasq[42]: query[AAAA] good.test from 10.100.0.20",
            101,
            &blocked,
        )
        .unwrap();
        assert_eq!(q2.action, "allowed");
    }

    #[test]
    fn parses_ip_neigh_lan_devices() {
        let sample = "10.100.0.20 dev lan0 lladdr 02:42:ac:11:00:02 REACHABLE\n10.200.0.2 dev wan0 lladdr aa:bb:cc:dd:ee:01 STALE\n";
        let mut lan = HashSet::new();
        lan.insert("lan0".to_string());
        let parsed = parse_ip_neigh(sample, &lan);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].ip, "10.100.0.20");
        assert_eq!(parsed[0].mac, "02:42:ac:11:00:02");
    }

    #[test]
    fn read_new_lines_respects_offset_and_truncation() {
        let path = std::env::temp_dir().join(format!("nulkast-fw-tail-{}.log", now_unix()));
        std::fs::write(&path, "line1\nline2\n").unwrap();
        let eof = std::fs::metadata(&path).unwrap().len();
        // Starting at EOF returns nothing
        let (off1, lines1) = read_new_lines(&path, eof);
        assert_eq!(off1, eof);
        assert!(lines1.is_empty());
        // Appending returns only new line
        let mut f = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
        use std::io::Write;
        writeln!(f, "line3").unwrap();
        drop(f);
        let (off2, lines2) = read_new_lines(&path, off1);
        assert_eq!(lines2, vec!["line3".to_string()]);
        assert!(off2 > off1);
        // Log rotation (smaller file) resets to 0 cleanly
        std::fs::write(&path, "rotated1\n").unwrap();
        let (off3, lines3) = read_new_lines(&path, off2);
        assert_eq!(lines3, vec!["rotated1".to_string()]);
        assert_eq!(off3, "rotated1\n".len() as u64);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn computes_per_device_live_wan_rates_from_conntrack_deltas() {
        let f1 = NewFlow {
            ts: 100,
            proto: "tcp".into(),
            src_ip: "10.100.0.102".into(),
            src_port: 50000,
            dst_ip: "1.1.1.1".into(),
            dst_port: 443,
            bytes_orig: 1000,
            bytes_reply: 10_000,
            state: "ESTABLISHED".into(),
        };
        // First tick seeds counters without spiking
        let (rates1, prev1) = compute_device_rates(&[f1.clone()], &HashMap::new(), 2.0, 100);
        assert_eq!(rates1["10.100.0.102"].rx_bps, 0);
        assert_eq!(rates1["10.100.0.102"].tx_bps, 0);

        // Second tick: +250_000 bytes download (1 Mbps over 2s), +25_000 bytes upload (100 Kbps over 2s)
        let f2 = NewFlow {
            bytes_orig: 26_000,
            bytes_reply: 260_000,
            ts: 102,
            ..f1
        };
        let (rates2, _) = compute_device_rates(&[f2], &prev1, 2.0, 102);
        assert_eq!(rates2["10.100.0.102"].rx_bps, 1_000_000);
        assert_eq!(rates2["10.100.0.102"].tx_bps, 100_000);
        assert_eq!(rates2["10.100.0.102"].active_flows, 1);
    }
}
