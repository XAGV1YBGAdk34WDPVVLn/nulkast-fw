use serde::{Deserialize, Serialize};
use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InterfacesConfig {
    pub wan: String,
    pub lan: Vec<String>,
    pub mgmt: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DhcpConfig {
    pub enabled: bool,
    pub range_start: String,
    pub range_end: String,
    pub lease_time: String,
    pub upstream_dns: Vec<String>,
    pub local_domain: String,
    #[serde(default)]
    pub redirect_dns: bool,
    #[serde(default)]
    pub block_dot: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AllowedPort {
    pub proto: String,
    pub port: u16,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StaticLease {
    pub mac: String,
    pub ip: String,
    pub hostname: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IdsConfig {
    pub enabled: bool,
    pub mode: String, // "alert" or "drop"
    pub queues: u16,
    pub detect_dns_bypass: bool,
    pub port_scan_threshold: u16,
}

impl Default for IdsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: "alert".to_string(),
            queues: 4,
            detect_dns_bypass: true,
            port_scan_threshold: 12,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SqmConfig {
    pub enabled: bool,
    pub download_mbps: u32,
    pub upload_mbps: u32,
    pub overhead: String, // "docsis" | "ethernet" | "pppoe-ptm"
    pub ifb_dev: String,
}

impl Default for SqmConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            download_mbps: 950,
            upload_mbps: 35,
            overhead: "docsis".to_string(),
            ifb_dev: "ifb-dl".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ApConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_ap_ssh_user")]
    pub ssh_user: String,
    #[serde(default)]
    pub ssh_key: String,
    #[serde(default = "default_ap_poll_secs")]
    pub poll_interval_secs: u64,
}

fn default_ap_ssh_user() -> String {
    "root".to_string()
}

fn default_ap_poll_secs() -> u64 {
    15
}

impl Default for ApConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            host: String::new(),
            ssh_user: default_ap_ssh_user(),
            ssh_key: String::new(),
            poll_interval_secs: default_ap_poll_secs(),
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IsolatedVlanConfig {
    pub name: String,
    pub iface: String,
    pub range_start: String,
    pub range_end: String,
    pub lease_time: String,
    #[serde(default = "default_true")]
    pub allow_lan_to_vlan: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InternetBlockSchedule {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Days of week when the schedule starts: "mon".."sun". Empty = every day.
    #[serde(default)]
    pub days: Vec<String>,
    /// Start time in 24h "HH:MM" (00:00..=23:59), local firewall time.
    pub start: String,
    /// End time in 24h "HH:MM" (00:00..=23:59). If end < start, wraps overnight.
    pub end: String,
    /// Optional additional MAC addresses excluded during this schedule (unioned with global exempt_macs).
    #[serde(default)]
    pub exempt_macs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct InternetBlockConfig {
    /// Manual instant override: when true, internet is blocked immediately (except exempt_macs).
    #[serde(default)]
    pub block_now: bool,
    /// Optional Unix timestamp until which scheduled blocking is temporarily snoozed/allowed.
    #[serde(default)]
    pub allow_until_unix: Option<u64>,
    /// Optional IANA timezone override (e.g. "America/New_York"). None/empty uses OS local time.
    #[serde(default)]
    pub timezone: Option<String>,
    /// Always-excluded device MAC addresses that retain WAN internet access during any block.
    #[serde(default)]
    pub exempt_macs: Vec<String>,
    /// Scheduled internet block windows.
    #[serde(default)]
    pub schedules: Vec<InternetBlockSchedule>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FwConfig {
    pub interfaces: InterfacesConfig,
    pub dhcp: DhcpConfig,
    #[serde(default)]
    pub ids: IdsConfig,
    #[serde(default)]
    pub sqm: SqmConfig,
    #[serde(default)]
    pub ap: ApConfig,
    #[serde(default)]
    pub internet_block: InternetBlockConfig,
    #[serde(default)]
    pub vlans: Vec<IsolatedVlanConfig>,
    #[serde(default)]
    pub blocked_ips: Vec<String>,
    #[serde(default)]
    pub blocked_domains: Vec<String>,
    #[serde(default)]
    pub paused_macs: Vec<String>,
    #[serde(default)]
    pub allowed_ports: Vec<AllowedPort>,
    #[serde(default)]
    pub static_leases: Vec<StaticLease>,
    #[serde(default)]
    pub local_hosts: Vec<(String, String)>,
}

impl Default for FwConfig {
    fn default() -> Self {
        Self {
            interfaces: InterfacesConfig {
                wan: "eth0".to_string(),
                lan: vec!["eth1".to_string()],
                mgmt: None,
            },
            dhcp: DhcpConfig {
                enabled: false,
                range_start: "10.100.0.50".to_string(),
                range_end: "10.100.0.200".to_string(),
                lease_time: "12h".to_string(),
                upstream_dns: vec!["1.1.1.1".to_string(), "9.9.9.9".to_string()],
                local_domain: "lan".to_string(),
                redirect_dns: false,
                block_dot: false,
            },
            ids: IdsConfig::default(),
            sqm: SqmConfig::default(),
            ap: ApConfig::default(),
            internet_block: InternetBlockConfig::default(),
            vlans: Vec::new(),
            blocked_ips: Vec::new(),
            blocked_domains: Vec::new(),
            paused_macs: Vec::new(),
            allowed_ports: Vec::new(),
            static_leases: Vec::new(),
            local_hosts: Vec::new(),
        }
    }
}

impl FwConfig {
    pub fn load(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read config {}: {}", path.display(), e))?;
        let cfg: Self = toml::from_str(&raw)
            .map_err(|e| format!("failed to parse TOML {}: {}", path.display(), e))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        self.validate()?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create dir {}: {}", parent.display(), e))?;
        }
        let body = toml::to_string_pretty(self)
            .map_err(|e| format!("failed to serialize config: {}", e))?;
        let tmp = path.with_extension("toml.tmp");
        fs::write(&tmp, body)
            .map_err(|e| format!("failed to write temp config {}: {}", tmp.display(), e))?;
        fs::rename(&tmp, path)
            .map_err(|e| format!("failed to atomically replace {}: {}", path.display(), e))?;
        Ok(())
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_iface(&self.interfaces.wan)?;
        if self.interfaces.lan.is_empty() {
            return Err("interfaces.lan must contain at least one interface".into());
        }
        for iface in &self.interfaces.lan {
            validate_iface(iface)?;
            if iface == &self.interfaces.wan {
                return Err(format!("interface '{}' cannot be both WAN and LAN", iface));
            }
        }
        if let Some(mgmt) = &self.interfaces.mgmt {
            validate_iface(mgmt)?;
        }
        for v in &self.vlans {
            validate_iface(&v.iface)?;
            if v.name.is_empty()
                || v.name.len() > 24
                || !v.name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            {
                return Err(format!("invalid vlan name '{}'", v.name));
            }
            validate_ipv4(&v.range_start)?;
            validate_ipv4(&v.range_end)?;
            if v.iface == self.interfaces.wan || self.interfaces.lan.contains(&v.iface) {
                return Err(format!("vlan iface '{}' overlaps wan or lan", v.iface));
            }
        }
        for ip in &self.blocked_ips {
            validate_ipv4_or_cidr(ip)?;
        }
        for dom in &self.blocked_domains {
            validate_domain(dom)?;
        }
        for mac in &self.paused_macs {
            validate_mac(mac)?;
        }
        for ap in &self.allowed_ports {
            validate_proto(&ap.proto)?;
            if ap.port == 0 {
                return Err("allowed_ports port must be 1..=65535".into());
            }
        }
        for dns in &self.dhcp.upstream_dns {
            validate_ipv4(dns)?;
        }
        for lease in &self.static_leases {
            validate_mac(&lease.mac)?;
            validate_ipv4(&lease.ip)?;
            validate_domain(&lease.hostname)?;
        }
        for (domain, ip) in &self.local_hosts {
            validate_domain(domain)?;
            validate_ipv4(ip)?;
        }
        if !matches!(self.ids.mode.as_str(), "alert" | "drop") {
            return Err(format!(
                "invalid ids.mode '{}' (expected 'alert' or 'drop')",
                self.ids.mode
            ));
        }
        if self.ids.queues == 0 || self.ids.queues > 16 {
            return Err("ids.queues must be 1..=16".into());
        }
        validate_iface(&self.sqm.ifb_dev)?;
        if !matches!(self.sqm.overhead.as_str(), "docsis" | "ethernet" | "pppoe-ptm") {
            return Err(format!(
                "invalid sqm.overhead '{}' (expected docsis, ethernet, or pppoe-ptm)",
                self.sqm.overhead
            ));
        }
        if self.sqm.enabled && (self.sqm.download_mbps == 0 || self.sqm.upload_mbps == 0) {
            return Err("sqm download_mbps and upload_mbps must be > 0 when enabled".into());
        }
        self.internet_block.validate()?;
        Ok(())
    }
}

impl InternetBlockConfig {
    pub fn validate(&self) -> Result<(), String> {
        if let Some(ref tz) = self.timezone {
            if !tz.trim().is_empty() {
                validate_timezone(tz.trim())?;
            }
        }
        for mac in &self.exempt_macs {
            validate_mac(mac)?;
        }
        let mut seen_ids = std::collections::HashSet::new();
        for sched in &self.schedules {
            validate_schedule_id(&sched.id)?;
            if !seen_ids.insert(sched.id.to_ascii_lowercase()) {
                return Err(format!("duplicate schedule id '{}'", sched.id));
            }
            if sched.name.trim().is_empty() || sched.name.len() > 64 {
                return Err(format!("invalid schedule name '{}' (1..=64 chars)", sched.name));
            }
            validate_hhmm(&sched.start)?;
            validate_hhmm(&sched.end)?;
            for d in &sched.days {
                validate_weekday(d)?;
            }
            for mac in &sched.exempt_macs {
                validate_mac(mac)?;
            }
        }
        Ok(())
    }
}

pub fn validate_hhmm(s: &str) -> Result<u16, String> {
    let bytes = s.as_bytes();
    if bytes.len() != 5 || bytes[2] != b':' {
        return Err(format!("invalid time '{}' (expected HH:MM 24h)", s));
    }
    let h: u16 = s[0..2]
        .parse()
        .map_err(|_| format!("invalid hour in '{}'", s))?;
    let m: u16 = s[3..5]
        .parse()
        .map_err(|_| format!("invalid minute in '{}'", s))?;
    if h > 23 || m > 59 {
        return Err(format!("time '{}' out of range (00:00..=23:59)", s));
    }
    Ok(h * 60 + m)
}

pub fn validate_weekday(s: &str) -> Result<u8, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "mon" => Ok(1),
        "tue" => Ok(2),
        "wed" => Ok(3),
        "thu" => Ok(4),
        "fri" => Ok(5),
        "sat" => Ok(6),
        "sun" => Ok(7),
        _ => Err(format!(
            "invalid weekday '{}' (expected mon, tue, wed, thu, fri, sat, or sun)",
            s
        )),
    }
}

pub fn validate_schedule_id(s: &str) -> Result<(), String> {
    if s.is_empty()
        || s.len() > 48
        || !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(format!(
            "invalid schedule id '{}' (1..=48 chars of a-z, 0-9, _, -)",
            s
        ));
    }
    Ok(())
}

pub fn validate_timezone(s: &str) -> Result<(), String> {
    if s.is_empty()
        || s.len() > 64
        || s.starts_with('/')
        || s.contains("..")
        || !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '+'))
    {
        return Err(format!("invalid timezone '{}'", s));
    }
    Ok(())
}

pub fn validate_iface(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 15 {
        return Err(format!("invalid interface name '{}': length must be 1..=15", name));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(format!("invalid interface name '{}': illegal character", name));
    }
    Ok(())
}

pub fn validate_ipv4(s: &str) -> Result<(), String> {
    s.parse::<Ipv4Addr>()
        .map(|_| ())
        .map_err(|_| format!("invalid IPv4 address '{}'", s))
}

pub fn validate_ipv4_or_cidr(s: &str) -> Result<(), String> {
    if let Some((ip_part, prefix_part)) = s.split_once('/') {
        validate_ipv4(ip_part)?;
        let prefix: u8 = prefix_part
            .parse()
            .map_err(|_| format!("invalid CIDR prefix in '{}'", s))?;
        if prefix > 32 {
            return Err(format!("CIDR prefix out of range (0..=32) in '{}'", s));
        }
        Ok(())
    } else {
        validate_ipv4(s)
    }
}

pub fn validate_mac(s: &str) -> Result<(), String> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6
        || !parts
            .iter()
            .all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
    {
        return Err(format!(
            "invalid MAC address '{}' (expected aa:bb:cc:dd:ee:ff)",
            s
        ));
    }
    Ok(())
}

pub fn validate_domain(s: &str) -> Result<(), String> {
    if s.is_empty() || s.len() > 253 || s.starts_with('.') || s.ends_with('.') {
        return Err(format!("invalid domain '{}'", s));
    }
    for label in s.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err(format!("invalid domain label '{}' in '{}'", label, s));
        }
    }
    Ok(())
}

pub fn validate_proto(s: &str) -> Result<(), String> {
    match s {
        "tcp" | "udp" => Ok(()),
        _ => Err(format!("invalid protocol '{}' (expected tcp or udp)", s)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_valid() {
        assert!(FwConfig::default().validate().is_ok());
    }

    #[test]
    fn rejects_command_injection_inputs() {
        assert!(validate_iface("eth0; rm -rf /").is_err());
        assert!(validate_ipv4_or_cidr("1.2.3.4; drop").is_err());
        assert!(validate_ipv4_or_cidr("10.0.0.0/33").is_err());
        assert!(validate_mac("aa:bb:cc:dd:ee:gg").is_err());
        assert!(validate_domain("bad.test/0.0.0.0\nserver=1.2.3.4").is_err());
        assert!(validate_domain("-leading.test").is_err());
    }

    #[test]
    fn accepts_valid_network_inputs() {
        assert!(validate_iface("enp1s0").is_ok());
        assert!(validate_ipv4_or_cidr("10.200.0.2").is_ok());
        assert!(validate_ipv4_or_cidr("192.168.1.0/24").is_ok());
        assert!(validate_mac("02:42:ac:11:00:02").is_ok());
        assert!(validate_domain("ads.example-site.test").is_ok());
        assert_eq!(validate_hhmm("00:00").unwrap(), 0);
        assert_eq!(validate_hhmm("22:30").unwrap(), 22 * 60 + 30);
        assert_eq!(validate_hhmm("23:59").unwrap(), 23 * 60 + 59);
        assert!(validate_hhmm("24:00").is_err());
        assert!(validate_hhmm("22:60").is_err());
        assert!(validate_hhmm("9:30").is_err());
        assert_eq!(validate_weekday("mon").unwrap(), 1);
        assert_eq!(validate_weekday("SUN").unwrap(), 7);
        assert!(validate_weekday("funday").is_err());
        assert!(validate_timezone("America/New_York").is_ok());
        assert!(validate_timezone("../etc/passwd").is_err());
        assert!(validate_schedule_id("weeknight-bedtime_1").is_ok());
        assert!(validate_schedule_id("bad id; rm").is_err());
    }
}
