use crate::config::FwConfig;
use crate::peers::aggregate_conntrack;
use crate::store::{now_unix, Store};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone, Serialize)]
pub struct ServiceDomainItem {
    pub domain: String,
    pub queries: u64,
    pub sinkholed: u64,
    pub blocked_rule: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ServiceIpItem {
    pub ip: String,
    pub ports: Vec<u16>,
    pub active_flows: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub blocked: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ServiceGroup {
    pub id: String,
    pub name: String,
    pub category: String,
    pub active_flows: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub dns_allowed: u64,
    pub dns_sinkholed: u64,
    pub blocked_domains_count: usize,
    pub blocked_ips_count: usize,
    pub domains: Vec<ServiceDomainItem>,
    pub live_ips: Vec<ServiceIpItem>,
    pub blocked_ips_sample: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ServicesOverview {
    pub ts: u64,
    pub total_services: usize,
    pub services: Vec<ServiceGroup>,
}

struct ServiceDef {
    id: &'static str,
    name: &'static str,
    category: &'static str,
    domains: &'static [&'static str],
    ip_prefixes: &'static [&'static str],
}

const CATALOG: &[ServiceDef] = &[
    ServiceDef {
        id: "trackers",
        name: "Ad-Tech & Trackers",
        category: "Trackers & Ads",
        domains: &[
            "pubmatic.com",
            "rubiconproject.com",
            "adsrvr.org",
            "mfadsrvr.com",
            "bidswitch.net",
            "criteo.com",
            "demdex.net",
            "outbrain.com",
            "teads.tv",
            "yieldmo.com",
            "id5-tech.io",
            "appsflyersdk.com",
            "adjust.com",
            "adjust.io",
            "scorecardresearch.com",
            "app-analytics-services.com",
            "doubleclick.net",
            "taboola.com",
            "femetrics.grammarly.io",
            "telemetry.data.nvidia.com",
            "analytics.yahoo.com",
            "collector.yahoo.net",
            "google-analytics.com",
            "app-measurement.com",
            "mail-ads.google.com",
            "analytics.google.com",
        ],
        ip_prefixes: &[],
    },
    ServiceDef {
        id: "doh_dns",
        name: "Public DNS & DoH",
        category: "VPN & Network",
        domains: &[
            "use-application-dns.net",
            "dns.google",
            "cloudflare-dns.com",
            "dns.quad9.net",
            "doh.opendns.com",
            "dns.nextdns.io",
        ],
        ip_prefixes: &["1.1.1.1", "1.0.0.1", "9.9.9.9", "8.8.8.8", "8.8.4.4"],
    },
    ServiceDef {
        id: "samsung",
        name: "Samsung TV & IoT",
        category: "Smart Home & TV",
        domains: &[
            "samsungacr.com",
            "samsungads.com",
            "samsungqbe.com",
            "samsungcloud.tv",
            "samsungosp.com",
            "samsungcloudsolution.net",
            "samsungcloudsolution.com",
            "samsung.com",
        ],
        ip_prefixes: &[],
    },
    ServiceDef {
        id: "microsoft",
        name: "Microsoft & Windows",
        category: "OS & Cloud",
        domains: &[
            "microsoft.com",
            "msedge.net",
            "office365.us",
            "office365.com",
            "office.com",
            "windows.com",
            "windowsupdate.com",
            "live.com",
            "bing.com",
            "msn.com",
            "xboxlive.com",
            "gamepass.com",
            "msftconnecttest.com",
            "azureedge.net",
            "skype.com",
        ],
        ip_prefixes: &["20.", "40.", "13.107.", "52.96.", "52.97.", "52.98.", "52.109.", "52.113."],
    },
    ServiceDef {
        id: "google",
        name: "Google / YouTube / Nest",
        category: "OS & Cloud",
        domains: &[
            "google.com",
            "googleapis.com",
            "gstatic.com",
            "youtube.com",
            "ytimg.com",
            "googlevideo.com",
            "googleusercontent.com",
            "ggpht.com",
            "nest.com",
            "gvt1.com",
            "gvt2.com",
            "1e100.net",
        ],
        ip_prefixes: &[
            "142.250.",
            "142.251.",
            "172.217.",
            "172.253.",
            "216.239.",
            "74.125.",
            "173.194.",
        ],
    },
    ServiceDef {
        id: "tiktok",
        name: "TikTok",
        category: "Social",
        domains: &[
            "tiktok.com",
            "tiktokv.us",
            "tiktokv.com",
            "tiktokw.us",
            "tiktokcdn-us.com",
            "tiktokcdn.com",
            "byteoversea.com",
            "ibytedtos.com",
        ],
        ip_prefixes: &[],
    },
    ServiceDef {
        id: "apple",
        name: "Apple & iCloud",
        category: "OS & Cloud",
        domains: &[
            "apple.com",
            "icloud.com",
            "mzstatic.com",
            "cdn-apple.com",
            "aaplimg.com",
            "apple-dns.net",
        ],
        ip_prefixes: &["17."],
    },
    ServiceDef {
        id: "meta",
        name: "Meta / Facebook / Instagram",
        category: "Social",
        domains: &[
            "facebook.com",
            "fbcdn.net",
            "instagram.com",
            "whatsapp.net",
            "whatsapp.com",
            "meta.com",
            "messenger.com",
            "fbsbx.com",
        ],
        ip_prefixes: &["157.240.", "31.13."],
    },
    ServiceDef {
        id: "amazon",
        name: "Amazon / Ring / Prime",
        category: "Smart Home & TV",
        domains: &[
            "amazon.com",
            "amazon.dev",
            "amazonaws.com",
            "ring.com",
            "rings.solutions",
            "a2z.com",
            "primevideo.com",
            "media-amazon.com",
        ],
        ip_prefixes: &[],
    },
    ServiceDef {
        id: "gaming_media",
        name: "Gaming & Media (Discord / Spotify / Epic)",
        category: "Gaming & Media",
        domains: &[
            "epicgames.dev",
            "epicgames.com",
            "discord.com",
            "discordapp.com",
            "discord.gg",
            "spotify.com",
            "scdn.co",
            "medal.tv",
            "steampowered.com",
            "steamstatic.com",
            "twitch.tv",
            "netflix.com",
            "nflxvideo.net",
        ],
        ip_prefixes: &["162.159.13"],
    },
    ServiceDef {
        id: "vpn",
        name: "VPN & WireGuard",
        category: "VPN & Network",
        domains: &[],
        ip_prefixes: &[],
    },
];

fn domain_matches_suffix(domain: &str, suffix: &str) -> bool {
    domain == suffix || domain.ends_with(&format!(".{}", suffix))
}

pub fn classify_domain(domain: &str) -> (&'static str, &'static str, &'static str) {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    for def in CATALOG {
        if def.domains.iter().any(|s| domain_matches_suffix(&d, s)) {
            return (def.id, def.name, def.category);
        }
    }
    ("uncategorized", "Uncategorized", "Other")
}

pub fn classify_ip(ip: &str, ports: &[u16]) -> (&'static str, &'static str, &'static str) {
    if ports.contains(&51820) {
        return ("vpn", "Work VPN & WireGuard", "VPN & Network");
    }
    for def in CATALOG {
        if def
            .ip_prefixes
            .iter()
            .any(|p| ip == *p || (p.ends_with('.') && ip.starts_with(p)))
        {
            return (def.id, def.name, def.category);
        }
    }
    ("uncategorized", "Uncategorized", "Other")
}

struct GroupBuilder {
    id: String,
    name: String,
    category: String,
    active_flows: u64,
    bytes_tx: u64,
    bytes_rx: u64,
    dns_allowed: u64,
    dns_sinkholed: u64,
    domains: HashMap<String, (u64, u64, bool)>, // domain -> (queries, sinkholed, blocked_rule)
    live_ips: Vec<ServiceIpItem>,
    blocked_ips: Vec<String>,
}

impl GroupBuilder {
    fn new(id: &str, name: &str, category: &str) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            category: category.into(),
            active_flows: 0,
            bytes_tx: 0,
            bytes_rx: 0,
            dns_allowed: 0,
            dns_sinkholed: 0,
            domains: HashMap::new(),
            live_ips: Vec::new(),
            blocked_ips: Vec::new(),
        }
    }
}

/// Build an on-demand grouped Services & Vendors overview from live conntrack, DNS, and rules.
/// Zero packet-path overhead; runs in <5ms when `/services` is opened.
pub fn collect_services_overview(
    cfg: &FwConfig,
    store: &Store,
    state_dir: &Path,
    dry_run: bool,
) -> ServicesOverview {
    let ts = now_unix();
    let mut groups: HashMap<String, GroupBuilder> = HashMap::new();

    let get_group = |groups: &mut HashMap<String, GroupBuilder>,
                         id: &str,
                         name: &str,
                         cat: &str| {
        groups
            .entry(id.to_string())
            .or_insert_with(|| GroupBuilder::new(id, name, cat));
    };

    // 1. Classify configured blocked domains
    let blocked_dom_set: HashSet<String> = cfg
        .blocked_domains
        .iter()
        .map(|d| d.to_ascii_lowercase())
        .collect();
    for d in &blocked_dom_set {
        let (id, name, cat) = classify_domain(d);
        get_group(&mut groups, id, name, cat);
        let g = groups.get_mut(id).unwrap();
        let e = g.domains.entry(d.clone()).or_insert((0, 0, false));
        e.2 = true;
    }

    // 2. Classify recent DNS queries (last 2,000)
    let recent_dns = store.list_dns_queries(2000).unwrap_or_default();
    for q in recent_dns {
        let dom = q.domain.to_ascii_lowercase();
        let (id, name, cat) = classify_domain(&dom);
        get_group(&mut groups, id, name, cat);
        let g = groups.get_mut(id).unwrap();
        let is_sink = q.action == "sinkholed";
        if is_sink {
            g.dns_sinkholed += 1;
        } else {
            g.dns_allowed += 1;
        }
        let e = g.domains.entry(dom.clone()).or_insert((0, 0, false));
        e.0 += 1;
        if is_sink {
            e.1 += 1;
        }
        if blocked_dom_set.contains(&dom) {
            e.2 = true;
        }
    }

    // 3. Classify live outside conntrack peers
    let blocked_ip_set: HashSet<String> = cfg.blocked_ips.iter().cloned().collect();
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
    let (_inside, outside_peers) = aggregate_conntrack(&conntrack_out, &blocked_ip_set);
    for p in outside_peers {
        let (id, name, cat) = classify_ip(&p.ip, &p.ports);
        get_group(&mut groups, id, name, cat);
        let g = groups.get_mut(id).unwrap();
        g.active_flows += p.active_flows;
        g.bytes_tx = g.bytes_tx.saturating_add(p.bytes_tx);
        g.bytes_rx = g.bytes_rx.saturating_add(p.bytes_rx);
        g.live_ips.push(ServiceIpItem {
            ip: p.ip,
            ports: p.ports,
            active_flows: p.active_flows,
            bytes_tx: p.bytes_tx,
            bytes_rx: p.bytes_rx,
            blocked: p.blocked,
        });
    }

    // 4. Classify blocked IPs / threat feeds using ip_metadata.json if present
    let meta_map: HashMap<String, serde_json::Value> = fs::read_to_string(state_dir.join("ip_metadata.json"))
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();

    for cidr in &cfg.blocked_ips {
        let source = meta_map
            .get(cidr)
            .and_then(|v| v.get("source"))
            .and_then(|s| s.as_str())
            .unwrap_or("");
        let (id, name, cat) = if source == "Spamhaus DROP" || source == "Feodo C2" {
            ("threat_feeds", "Threat Feeds (Spamhaus / Feodo)", "Security")
        } else {
            let base = cidr.split('/').next().unwrap_or(cidr);
            classify_ip(base, &[])
        };
        get_group(&mut groups, id, name, cat);
        groups.get_mut(id).unwrap().blocked_ips.push(cidr.clone());
    }

    let mut services: Vec<ServiceGroup> = groups
        .into_values()
        .map(|mut g| {
            let mut domains: Vec<ServiceDomainItem> = g
                .domains
                .into_iter()
                .map(|(domain, (queries, sinkholed, blocked_rule))| ServiceDomainItem {
                    domain,
                    queries,
                    sinkholed,
                    blocked_rule,
                })
                .collect();
            domains.sort_by(|a, b| {
                b.sinkholed
                    .cmp(&a.sinkholed)
                    .then_with(|| b.queries.cmp(&a.queries))
                    .then_with(|| a.domain.cmp(&b.domain))
            });
            let blocked_domains_count = domains.iter().filter(|d| d.blocked_rule).count();
            domains.truncate(60);

            g.live_ips.sort_by(|a, b| {
                (b.bytes_tx + b.bytes_rx)
                    .cmp(&(a.bytes_tx + a.bytes_rx))
                    .then_with(|| b.active_flows.cmp(&a.active_flows))
            });
            g.live_ips.truncate(40);

            let blocked_ips_count = g.blocked_ips.len();
            let blocked_ips_sample: Vec<String> = g.blocked_ips.into_iter().take(25).collect();

            ServiceGroup {
                id: g.id,
                name: g.name,
                category: g.category,
                active_flows: g.active_flows,
                bytes_tx: g.bytes_tx,
                bytes_rx: g.bytes_rx,
                dns_allowed: g.dns_allowed,
                dns_sinkholed: g.dns_sinkholed,
                blocked_domains_count,
                blocked_ips_count,
                domains,
                live_ips: g.live_ips,
                blocked_ips_sample,
            }
        })
        .collect();

    // Sort: categorized active services first (by activity), Threat Feeds & Uncategorized at bottom
    services.sort_by(|a, b| {
        let a_tail = a.id == "uncategorized" || a.id == "threat_feeds";
        let b_tail = b.id == "uncategorized" || b.id == "threat_feeds";
        a_tail.cmp(&b_tail).then_with(|| {
            let a_score = a.active_flows * 10 + a.dns_allowed + a.dns_sinkholed + a.blocked_domains_count as u64;
            let b_score = b.active_flows * 10 + b.dns_allowed + b.dns_sinkholed + b.blocked_domains_count as u64;
            b_score.cmp(&a_score)
        })
    });

    ServicesOverview {
        ts,
        total_services: services.len(),
        services,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_domains_and_ips_accurately() {
        assert_eq!(classify_domain("tb.events.data.microsoft.com").0, "microsoft");
        assert_eq!(classify_domain("im-api.tiktok.com").0, "tiktok");
        assert_eq!(classify_domain("log-ingestion.samsungacr.com").0, "samsung");
        assert_eq!(classify_domain("b1sync.outbrain.com").0, "trackers");
        assert_eq!(classify_domain("unknown-example-device.xyz").0, "uncategorized");

        assert_eq!(classify_ip("17.57.144.38", &[5223]).0, "apple");
        assert_eq!(classify_ip("142.251.155.119", &[443]).0, "google");
        assert_eq!(classify_ip("198.51.100.10", &[51820]).0, "vpn");
        assert_eq!(classify_ip("203.0.113.55", &[443]).0, "uncategorized");
    }
}
