use crate::config::FwConfig;
use crate::scheduler::{self, EffectiveInternetBlock};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingRollback {
    pub token: String,
    pub expires_at_unix: u64,
    pub previous_config_path: String,
}

/// Generate a complete, self-contained atomic nftables ruleset.
/// Only touches our own `inet nulkast_fw` and `ip nulkast_nat` tables.
pub fn render_ruleset(cfg: &FwConfig) -> Result<String, String> {
    let effective_block = scheduler::evaluate_now(&cfg.internet_block);
    render_ruleset_with_block(cfg, &effective_block)
}

/// Generate a complete atomic nftables ruleset with an explicit evaluated internet-block state.
pub fn render_ruleset_with_block(
    cfg: &FwConfig,
    internet_block: &EffectiveInternetBlock,
) -> Result<String, String> {
    cfg.validate()?;

    let wan = &cfg.interfaces.wan;
    let lan_set = cfg
        .interfaces
        .lan
        .iter()
        .map(|i| format!("\"{}\"", i))
        .collect::<Vec<_>>()
        .join(", ");

    let all_client_set = cfg
        .interfaces
        .lan
        .iter()
        .chain(cfg.vlans.iter().map(|v| &v.iface))
        .map(|i| format!("\"{}\"", i))
        .collect::<Vec<_>>()
        .join(", ");

    let mut vlan_input_rules = String::new();
    let mut vlan_forward_rules = String::new();
    for v in &cfg.vlans {
        vlan_input_rules.push_str(&format!(
            "        iifname \"{}\" udp dport 67 accept comment \"vlan_{}_dhcp\"\n        iifname \"{}\" udp dport 53 accept comment \"vlan_{}_dns_udp\"\n        iifname \"{}\" tcp dport 53 accept comment \"vlan_{}_dns_tcp\"\n        iifname \"{}\" counter drop comment \"vlan_{}_input_drop\"\n",
            v.iface, v.name, v.iface, v.name, v.iface, v.name, v.iface, v.name
        ));
        vlan_forward_rules.push_str(&format!(
            "        iifname \"{}\" oifname \"{}\" counter accept comment \"vlan_{}_to_wan\"\n",
            v.iface, wan, v.name
        ));
        if v.allow_lan_to_vlan {
            vlan_forward_rules.push_str(&format!(
                "        iifname {{ {} }} oifname \"{}\" counter accept comment \"lan_to_vlan_{}\"\n",
                lan_set, v.iface, v.name
            ));
        }
    }

    let blocked_ips_elems = if cfg.blocked_ips.is_empty() {
        String::new()
    } else {
        format!("        elements = {{ {} }}\n", cfg.blocked_ips.join(", "))
    };

    let paused_macs_elems = if cfg.paused_macs.is_empty() {
        String::new()
    } else {
        format!(
            "        elements = {{ {} }}\n",
            cfg.paused_macs
                .iter()
                .map(|m| m.to_lowercase())
                .collect::<Vec<_>>()
                .join(", ")
        )
    };

    let exempt_macs_elems = if internet_block.exempt_macs.is_empty() {
        String::new()
    } else {
        format!(
            "        elements = {{ {} }}\n",
            internet_block
                .exempt_macs
                .iter()
                .map(|m| m.to_lowercase())
                .collect::<Vec<_>>()
                .join(", ")
        )
    };

    let internet_block_rule = if internet_block.active {
        if internet_block.exempt_macs.is_empty() {
            format!(
                "        iifname {{ {all_client_set} }} oifname \"{wan}\" counter drop comment \"internet_block_drop\"\n"
            )
        } else {
            format!(
                "        iifname {{ {all_client_set} }} oifname \"{wan}\" ether saddr != @internet_block_exempt_macs counter drop comment \"internet_block_drop\"\n"
            )
        }
    } else {
        String::new()
    };

    let mgmt_rule = match &cfg.interfaces.mgmt {
        Some(m) => format!(
            "        iifname \"{}\" accept comment \"dedicated mgmt rescue port\"\n",
            m
        ),
        None => String::new(),
    };

    let mut wan_allowed = String::new();
    for ap in &cfg.allowed_ports {
        wan_allowed.push_str(&format!(
            "        iifname \"{}\" {} dport {} accept\n",
            wan, ap.proto, ap.port
        ));
    }

    let ids_rules = if cfg.ids.enabled {
        let q_spec = if cfg.ids.queues <= 1 {
            "0".to_string()
        } else {
            format!("0-{}", cfg.ids.queues - 1)
        };
        format!(
            "        iifname {{ {all_client_set} }} oifname \"{wan}\" tcp flags & (fin|syn|rst|ack) == syn ct state new queue num {q_spec} bypass comment \"ids_syn_scan_inspect\"\n        iifname {{ {all_client_set} }} oifname \"{wan}\" tcp dport 443 ct bytes < 8192 queue num {q_spec} bypass comment \"ids_tls_inspect\"\n        iifname {{ {all_client_set} }} oifname \"{wan}\" udp dport 53 queue num {q_spec} bypass comment \"ids_dns_bypass_inspect\"\n"
        )
    } else {
        String::new()
    };

    let dot_block_rules = if cfg.dhcp.block_dot {
        format!(
            "        iifname {{ {all_client_set} }} oifname \"{wan}\" tcp dport 853 counter reject with tcp reset comment \"dot_bypass_drop_tcp\"\n        iifname {{ {all_client_set} }} oifname \"{wan}\" udp dport 853 counter reject with icmpx type port-unreachable comment \"dot_bypass_drop_udp\"\n"
        )
    } else {
        String::new()
    };

    let dns_redirect_chain = if cfg.dhcp.redirect_dns {
        format!(
            r#"    chain prerouting {{
        type nat hook prerouting priority -100; policy accept;
        iifname {{ {all_client_set} }} udp dport 53 counter redirect to :53 comment "transparent_dns_redirect_udp"
        iifname {{ {all_client_set} }} tcp dport 53 counter redirect to :53 comment "transparent_dns_redirect_tcp"
    }}
"#
        )
    } else {
        String::new()
    };

    let ruleset = format!(
        r#"#!/usr/sbin/nft -f
# Generated by nulkast-fw — DO NOT EDIT MANUALLY

table inet nulkast_fw
delete table inet nulkast_fw

table inet nulkast_fw {{
    set blocked_ips {{
        type ipv4_addr
        flags interval
        auto-merge
{blocked_ips_elems}    }}

    set paused_macs {{
        type ether_addr
{paused_macs_elems}    }}

    set internet_block_exempt_macs {{
        type ether_addr
{exempt_macs_elems}    }}

    chain input {{
        type filter hook input priority 0; policy drop;

        iif "lo" accept
        ct state established,related accept
        ct state invalid drop
        ip protocol icmp accept
        ip6 nexthdr ipv6-icmp accept
{mgmt_rule}        iifname {{ {lan_set} }} accept comment "trusted LAN to router"
{vlan_input_rules}{wan_allowed}        counter comment "wan_input_dropped"
    }}

    chain forward {{
        type filter hook forward priority 0; policy drop;

        ct state invalid drop

        iifname {{ {all_client_set} }} ether saddr @paused_macs counter drop comment "paused_device_drop"
{internet_block_rule}        ip daddr @blocked_ips counter drop comment "blocked_dst_ip_drop"
        ip saddr @blocked_ips counter drop comment "blocked_src_ip_drop"
{dot_block_rules}{ids_rules}
        ct state established,related accept
        iifname {{ {lan_set} }} oifname "{wan}" counter accept comment "lan_to_wan"
{vlan_forward_rules}        counter comment "forward_dropped"
    }}

    chain output {{
        type filter hook output priority 0; policy accept;
    }}
}}

table ip nulkast_nat
delete table ip nulkast_nat

table ip nulkast_nat {{
{dns_redirect_chain}    chain postrouting {{
        type nat hook postrouting priority 100; policy accept;
        oifname "{wan}" masquerade comment "wan_masquerade"
    }}
}}
"#
    );

    Ok(ruleset)
}

/// Validate an nftables ruleset using `nft -c -f` without modifying kernel state.
pub fn validate_with_nft(ruleset: &str, state_dir: &Path) -> Result<(), String> {
    fs::create_dir_all(state_dir)
        .map_err(|e| format!("failed to create state dir {}: {}", state_dir.display(), e))?;
    let candidate = state_dir.join("candidate.nft");
    fs::write(&candidate, ruleset)
        .map_err(|e| format!("failed to write {}: {}", candidate.display(), e))?;

    let out = Command::new("nft")
        .arg("-c")
        .arg("-f")
        .arg(&candidate)
        .output()
        .map_err(|e| format!("failed to execute `nft -c -f`: {}", e))?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!("nftables validation failed:\n{}", stderr.trim()));
    }
    Ok(())
}

/// Atomically validate and apply an nftables ruleset to the kernel.
pub fn apply_ruleset(ruleset: &str, state_dir: &Path) -> Result<PathBuf, String> {
    validate_with_nft(ruleset, state_dir)?;
    let active = state_dir.join("active.nft");
    fs::write(&active, ruleset)
        .map_err(|e| format!("failed to write {}: {}", active.display(), e))?;

    let out = Command::new("nft")
        .arg("-f")
        .arg(&active)
        .output()
        .map_err(|e| format!("failed to execute `nft -f`: {}", e))?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!("nftables apply failed:\n{}", stderr.trim()));
    }
    Ok(active)
}

pub fn pending_rollback_path(state_dir: &Path) -> PathBuf {
    state_dir.join("pending_rollback.json")
}

pub fn last_good_config_path(state_dir: &Path) -> PathBuf {
    state_dir.join("last_good.toml")
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn read_pending_rollback(state_dir: &Path) -> Option<PendingRollback> {
    let raw = fs::read_to_string(pending_rollback_path(state_dir)).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn clear_pending_rollback(state_dir: &Path) -> Result<bool, String> {
    let p = pending_rollback_path(state_dir);
    if p.exists() {
        fs::remove_file(&p).map_err(|e| format!("failed to clear rollback marker: {}", e))?;
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Spawn detached dead-man rollback watchdog that reverts if not confirmed in `seconds`.
pub fn arm_rollback_watchdog(
    config_path: &Path,
    state_dir: &Path,
    seconds: u64,
) -> Result<PendingRollback, String> {
    let token = format!("rb-{}", now_unix());
    let pending = PendingRollback {
        token: token.clone(),
        expires_at_unix: now_unix() + seconds,
        previous_config_path: last_good_config_path(state_dir).to_string_lossy().into(),
    };
    let json = serde_json::to_string_pretty(&pending)
        .map_err(|e| format!("serialize rollback marker: {}", e))?;
    fs::write(pending_rollback_path(state_dir), json)
        .map_err(|e| format!("write rollback marker: {}", e))?;

    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {}", e))?;
    Command::new(exe)
        .arg("--config")
        .arg(config_path)
        .arg("--state-dir")
        .arg(state_dir)
        .arg("watchdog")
        .arg("--seconds")
        .arg(seconds.to_string())
        .arg("--token")
        .arg(&token)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("failed to spawn rollback watchdog: {}", e))?;

    Ok(pending)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_baseline_and_dynamic_sets() {
        let mut cfg = FwConfig::default();
        cfg.interfaces.wan = "wan0".into();
        cfg.interfaces.lan = vec!["lan0".into(), "lan1".into()];
        cfg.interfaces.mgmt = Some("mgmt0".into());
        cfg.blocked_ips = vec!["10.200.0.2".into(), "203.0.113.0/24".into()];
        cfg.paused_macs = vec!["AA:BB:CC:DD:EE:FF".into()];

        let nft = render_ruleset(&cfg).expect("render must succeed");
        assert!(nft.contains("policy drop;"));
        assert!(nft.contains("auto-merge"));
        assert!(nft.contains("iifname \"mgmt0\" accept"));
        assert!(nft.contains("10.200.0.2, 203.0.113.0/24"));
        assert!(nft.contains("aa:bb:cc:dd:ee:ff"));
        assert!(nft.contains("oifname \"wan0\" masquerade"));
        assert!(nft.contains("iifname { \"lan0\", \"lan1\" } oifname \"wan0\""));
        assert!(!nft.contains("transparent_dns_redirect_udp"));

        cfg.dhcp.redirect_dns = true;
        cfg.dhcp.block_dot = true;
        let nft_redir = render_ruleset(&cfg).expect("render with dns redirect must succeed");
        assert!(nft_redir.contains("transparent_dns_redirect_udp"));
        assert!(nft_redir.contains("transparent_dns_redirect_tcp"));
        assert!(nft_redir.contains("dot_bypass_drop_tcp"));
        assert!(nft_redir.contains("dot_bypass_drop_udp"));
    }

    #[test]
    fn renders_isolated_iot_vlan_rules() {
        let mut cfg = FwConfig::default();
        cfg.interfaces.wan = "wan0".into();
        cfg.interfaces.lan = vec!["br0".into()];
        cfg.dhcp.redirect_dns = true;
        cfg.dhcp.block_dot = true;
        cfg.vlans.push(crate::config::IsolatedVlanConfig {
            name: "iot".into(),
            iface: "br0.20".into(),
            range_start: "10.100.20.50".into(),
            range_end: "10.100.20.200".into(),
            lease_time: "12h".into(),
            allow_lan_to_vlan: true,
        });
        let rs = render_ruleset(&cfg).unwrap();
        assert!(rs.contains("iifname \"br0.20\" udp dport 67 accept comment \"vlan_iot_dhcp\""));
        assert!(rs.contains("iifname \"br0.20\" counter drop comment \"vlan_iot_input_drop\""));
        assert!(rs.contains("iifname \"br0.20\" oifname \"wan0\" counter accept comment \"vlan_iot_to_wan\""));
        assert!(rs.contains("iifname { \"br0\" } oifname \"br0.20\" counter accept comment \"lan_to_vlan_iot\""));
        assert!(rs.contains("iifname { \"br0\", \"br0.20\" } udp dport 53 counter redirect to :53"));
        assert!(!rs.contains("iifname \"br0.20\" oifname \"br0\""));
    }

    #[test]
    fn renders_internet_block_with_and_without_exempt_macs() {
        let mut cfg = FwConfig::default();
        cfg.interfaces.wan = "wan0".into();
        cfg.interfaces.lan = vec!["br0".into()];

        // Inactive -> no internet_block_drop rule
        let inactive = EffectiveInternetBlock {
            active: false,
            reason: "inactive".into(),
            active_schedule_ids: vec![],
            active_schedule_names: vec![],
            exempt_macs: vec!["aa:bb:cc:dd:ee:ff".into()],
            snoozed_until_unix: None,
            local_time: String::new(),
            timezone: String::new(),
            weekday: "mon".into(),
        };
        let rs_off = render_ruleset_with_block(&cfg, &inactive).unwrap();
        assert!(!rs_off.contains("internet_block_drop"));
        assert!(rs_off.contains("set internet_block_exempt_macs"));

        // Active with exempt devices -> drops all LAN/VLAN -> WAN except @internet_block_exempt_macs
        let active_with_exempt = EffectiveInternetBlock {
            active: true,
            reason: "schedule".into(),
            active_schedule_ids: vec!["bedtime".into()],
            active_schedule_names: vec!["Bedtime".into()],
            exempt_macs: vec!["aa:bb:cc:dd:ee:ff".into(), "11:22:33:44:55:66".into()],
            snoozed_until_unix: None,
            local_time: String::new(),
            timezone: String::new(),
            weekday: "mon".into(),
        };
        let rs_on = render_ruleset_with_block(&cfg, &active_with_exempt).unwrap();
        assert!(rs_on.contains("elements = { aa:bb:cc:dd:ee:ff, 11:22:33:44:55:66 }"));
        assert!(rs_on.contains(
            "iifname { \"br0\" } oifname \"wan0\" ether saddr != @internet_block_exempt_macs counter drop comment \"internet_block_drop\""
        ));
        // Must appear before ct state established,related accept so existing streams are cut off immediately
        let drop_pos = rs_on.find("internet_block_drop").unwrap();
        let est_pos = rs_on.find("ct state established,related accept").unwrap();
        // Second occurrence of ct state established,related accept is in forward chain
        let fwd_pos = rs_on.find("chain forward").unwrap();
        let fwd_est_pos = rs_on[fwd_pos..].find("ct state established,related accept").unwrap() + fwd_pos;
        assert!(drop_pos > fwd_pos && drop_pos < fwd_est_pos && est_pos < fwd_pos);

        // Active with zero exempt devices -> unconditional LAN/VLAN -> WAN drop
        let active_no_exempt = EffectiveInternetBlock {
            exempt_macs: vec![],
            ..active_with_exempt
        };
        let rs_all = render_ruleset_with_block(&cfg, &active_no_exempt).unwrap();
        assert!(rs_all.contains(
            "iifname { \"br0\" } oifname \"wan0\" counter drop comment \"internet_block_drop\""
        ));
    }
}
