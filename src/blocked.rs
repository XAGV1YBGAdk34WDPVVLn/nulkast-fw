use crate::services::classify_domain;
use crate::store::{now_unix, Store};
use serde::Serialize;
use std::collections::HashMap;
use std::process::Command;

#[derive(Debug, Clone, Serialize, Default)]
pub struct CounterPair {
    pub packets: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct NftDropCounters {
    pub wan_input_dropped: CounterPair,
    pub blocked_dst_ip_drop: CounterPair,
    pub blocked_src_ip_drop: CounterPair,
    pub dot_bypass_drop: CounterPair,
    pub paused_device_drop: CounterPair,
    pub forward_dropped: CounterPair,
}

#[derive(Debug, Clone, Serialize)]
pub struct TopBlockedDomain {
    pub domain: String,
    pub hits: u64,
    pub service: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct BlockedEvent {
    pub ts: u64,
    pub kind: String,
    pub source: String,
    pub target: String,
    pub service: String,
    pub detail: String,
    pub unblock_domain: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BlockedOverview {
    pub ts: u64,
    pub nft_counters: NftDropCounters,
    pub recent_sinkholed_count: u64,
    pub top_domains: Vec<TopBlockedDomain>,
    pub recent_events: Vec<BlockedEvent>,
}

fn extract_pkt_bytes(line: &str) -> (u64, u64) {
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
    (pkts, bytes)
}

pub fn parse_all_nft_drop_counters(output: &str) -> NftDropCounters {
    let mut c = NftDropCounters::default();
    for line in output.lines() {
        let (p, b) = extract_pkt_bytes(line);
        if line.contains("\"wan_input_dropped\"") {
            c.wan_input_dropped = CounterPair { packets: p, bytes: b };
        } else if line.contains("\"blocked_dst_ip_drop\"") {
            c.blocked_dst_ip_drop = CounterPair { packets: p, bytes: b };
        } else if line.contains("\"blocked_src_ip_drop\"") {
            c.blocked_src_ip_drop = CounterPair { packets: p, bytes: b };
        } else if line.contains("\"dot_bypass_drop_tcp\"") || line.contains("\"dot_bypass_drop_udp\"") {
            c.dot_bypass_drop.packets = c.dot_bypass_drop.packets.saturating_add(p);
            c.dot_bypass_drop.bytes = c.dot_bypass_drop.bytes.saturating_add(b);
        } else if line.contains("\"paused_device_drop\"") {
            c.paused_device_drop = CounterPair { packets: p, bytes: b };
        } else if line.contains("\"forward_dropped\"") {
            c.forward_dropped = CounterPair { packets: p, bytes: b };
        }
    }
    c
}

/// Collect unified blocked traffic overview: kernel nftables drop counters + sinkholed DNS + blocked IDS events.
pub fn collect_blocked_overview(store: &Store, dry_run: bool) -> BlockedOverview {
    let ts = now_unix();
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
    let nft_counters = parse_all_nft_drop_counters(&nft_out);

    let mut recent_events: Vec<BlockedEvent> = Vec::new();
    let mut top_map: HashMap<String, u64> = HashMap::new();
    let mut recent_sinkholed_count: u64 = 0;

    for q in store.list_dns_queries(2500).unwrap_or_default() {
        if q.action != "sinkholed" {
            continue;
        }
        recent_sinkholed_count += 1;
        let dom = q.domain.to_ascii_lowercase();
        *top_map.entry(dom.clone()).or_insert(0) += 1;
        if recent_events.len() < 150 {
            let (_, svc_name, _) = classify_domain(&dom);
            recent_events.push(BlockedEvent {
                ts: q.ts,
                kind: "dns_sinkhole".into(),
                source: q.client_ip,
                target: dom.clone(),
                service: svc_name.into(),
                detail: format!("DNS {} -> 0.0.0.0", q.qtype),
                unblock_domain: Some(dom),
            });
        }
    }

    for a in store.list_alerts(300).unwrap_or_default() {
        if a.action == "dropped" || a.category == "tls_sni_block" || a.category == "ja4_malware" {
            let (_, svc_name, _) = classify_domain(&a.indicator);
            recent_events.push(BlockedEvent {
                ts: a.ts,
                kind: if a.action == "dropped" {
                    "ids_drop".into()
                } else {
                    a.category.clone()
                },
                source: a.src_ip,
                target: format!("{}:{} ({})", a.dst_ip, a.dst_port, a.indicator),
                service: svc_name.into(),
                detail: a.detail,
                unblock_domain: if a.category == "tls_sni_block" {
                    Some(a.indicator.to_ascii_lowercase())
                } else {
                    None
                },
            });
        }
    }

    recent_events.sort_by(|a, b| b.ts.cmp(&a.ts));
    recent_events.truncate(150);

    let mut top_domains: Vec<TopBlockedDomain> = top_map
        .into_iter()
        .map(|(domain, hits)| {
            let (_, svc, _) = classify_domain(&domain);
            TopBlockedDomain {
                domain,
                hits,
                service: svc.into(),
            }
        })
        .collect();
    top_domains.sort_by(|a, b| b.hits.cmp(&a.hits).then_with(|| a.domain.cmp(&b.domain)));
    top_domains.truncate(25);

    BlockedOverview {
        ts,
        nft_counters,
        recent_sinkholed_count,
        top_domains,
        recent_events,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_nft_drop_counters() {
        let sample = r#"
        counter packets 120 bytes 6000 comment "wan_input_dropped"
        ip daddr @blocked_ips counter packets 14 bytes 840 drop comment "blocked_dst_ip_drop"
        ip saddr @blocked_ips counter packets 3 bytes 180 drop comment "blocked_src_ip_drop"
        iifname "br0" oifname "wan0" tcp dport 853 counter packets 5 bytes 300 drop comment "dot_bypass_drop_tcp"
        iifname "br0" oifname "wan0" udp dport 853 counter packets 2 bytes 120 drop comment "dot_bypass_drop_udp"
        iifname "br0" ether saddr @paused_macs counter packets 9 bytes 540 drop comment "paused_device_drop"
        counter packets 1 bytes 60 comment "forward_dropped"
"#;
        let c = parse_all_nft_drop_counters(sample);
        assert_eq!(c.wan_input_dropped.packets, 120);
        assert_eq!(c.blocked_dst_ip_drop.packets, 14);
        assert_eq!(c.blocked_src_ip_drop.packets, 3);
        assert_eq!(c.dot_bypass_drop.packets, 7);
        assert_eq!(c.dot_bypass_drop.bytes, 420);
        assert_eq!(c.paused_device_drop.packets, 9);
        assert_eq!(c.forward_dropped.packets, 1);
    }
}
