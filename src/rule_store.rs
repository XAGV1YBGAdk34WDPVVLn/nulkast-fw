use crate::feeds::{parse_ip_feed, parse_ja4_feed, parse_suricata_subset, SuricataRule};
use crate::inspect::RuleEngine;
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Residential home-tailored starter Suricata ruleset (alert-only, zero false positives for
/// streaming, gaming, TikTok, WireGuard, or corporate VPNs).
pub const RESIDENTIAL_STARTER_SURICATA: &str = r#"# NulKast-FW Residential Home Starter Rules (alert-only by default)
# Edit freely — preserved across reboots and third-party feed syncs.

# Cleartext / legacy remote administration outbound
alert tcp any any -> any 23 (msg:"NULKAST Outbound Telnet (Cleartext)"; sid:900001; classtype:policy-violation;)
alert tcp any any -> any 21 (msg:"NULKAST Outbound FTP Control (Cleartext)"; sid:900002; classtype:policy-violation;)

# Lateral movement / exposed Windows services reaching the internet
alert tcp any any -> any 445 (msg:"NULKAST Outbound SMB to WAN (445)"; sid:900003; classtype:trojan-activity;)
alert tcp any any -> any 3389 (msg:"NULKAST Outbound RDP to WAN (3389)"; sid:900004; classtype:policy-violation;)

# Common C2 / RAT / Cryptominer / IRC botnet ports
alert tcp any any -> any 4444 (msg:"NULKAST Suspicious Outbound Port 4444 (Metasploit/RAT)"; sid:900005; classtype:trojan-activity;)
alert tcp any any -> any 3333 (msg:"NULKAST Stratum Cryptominer Pool Port 3333"; sid:900006; classtype:trojan-activity;)
alert tcp any any -> any 14444 (msg:"NULKAST Stratum Cryptominer Pool Port 14444"; sid:900007; classtype:trojan-activity;)
alert tcp any any -> any 6667 (msg:"NULKAST Outbound IRC Botnet Port 6667"; sid:900008; classtype:trojan-activity;)
alert tcp any any -> any 9001 (msg:"NULKAST Outbound Tor ORPort 9001"; sid:900009; classtype:policy-violation;)
alert tcp any any -> any 9030 (msg:"NULKAST Outbound Tor DirPort 9030"; sid:900010; classtype:policy-violation;)

# Suspicious TLS SNI / DNS patterns (common malware / free dynamic C2 abuse)
alert tls any any -> any 443 (msg:"NULKAST Suspicious TLS SNI: paste.ee"; tls.sni; content:"paste.ee"; nocase; sid:900020; classtype:policy-violation;)
alert tls any any -> any 443 (msg:"NULKAST Suspicious TLS SNI: transfer.sh"; tls.sni; content:"transfer.sh"; nocase; sid:900021; classtype:policy-violation;)
"#;

/// Starter FoxIO JA4 malware TLS fingerprints (publicly documented C2 / RAT fingerprints).
pub const RESIDENTIAL_STARTER_JA4: &str = r#"# NulKast-FW FoxIO JA4 Malware Signatures (ja4_hash,label)
# Preserved across reboots; add your own verified hashes below.
t13d190900_9dc949149365_97f8aa674fd9,Sliver_C2_Go_TLS
t12d190800_d83cc789557e_16bbda4055b2,CobaltStrike_Beacon_Default
t12d1516h2_8daaf6152771_b0da82dd1658,AsyncRAT_Net_Client
"#;

pub const FEED_SPAMHAUS_DROP: &str = "https://www.spamhaus.org/drop/drop.txt";
pub const FEED_FEODO_C2: &str = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt";

pub fn rules_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("rules")
}

pub fn custom_rules_path(state_dir: &Path) -> PathBuf {
    rules_dir(state_dir).join("custom.rules")
}

pub fn feed_suricata_path(state_dir: &Path) -> PathBuf {
    rules_dir(state_dir).join("feeds_suricata.rules")
}

pub fn ja4_rules_path(state_dir: &Path) -> PathBuf {
    rules_dir(state_dir).join("ja4.csv")
}

/// Ensure `/var/lib/nulkast-fw/rules/` exists and seed starter residential rules on first run.
pub fn ensure_starter_rules(state_dir: &Path) -> Result<(), String> {
    let dir = rules_dir(state_dir);
    fs::create_dir_all(&dir)
        .map_err(|e| format!("failed to create rules dir {}: {}", dir.display(), e))?;

    let custom = custom_rules_path(state_dir);
    if !custom.exists() {
        fs::write(&custom, RESIDENTIAL_STARTER_SURICATA)
            .map_err(|e| format!("failed to seed {}: {}", custom.display(), e))?;
    }
    let ja4 = ja4_rules_path(state_dir);
    if !ja4.exists() {
        fs::write(&ja4, RESIDENTIAL_STARTER_JA4)
            .map_err(|e| format!("failed to seed {}: {}", ja4.display(), e))?;
    }
    Ok(())
}

/// Reload all persisted custom + feed Suricata & JA4 rules into the live `RuleEngine`.
pub fn reload_engine_from_disk(state_dir: &Path, engine: &mut RuleEngine) -> Result<(usize, usize), String> {
    ensure_starter_rules(state_dir)?;

    let custom_raw = fs::read_to_string(custom_rules_path(state_dir)).unwrap_or_default();
    let feed_raw = fs::read_to_string(feed_suricata_path(state_dir)).unwrap_or_default();
    let ja4_raw = fs::read_to_string(ja4_rules_path(state_dir)).unwrap_or_default();

    let mut all_suricata: Vec<SuricataRule> = parse_suricata_subset(&custom_raw).rules;
    all_suricata.extend(parse_suricata_subset(&feed_raw).rules);
    let ja4_entries = parse_ja4_feed(&ja4_raw);

    engine.suricata_rules = all_suricata;
    engine.ja4_blocklist.clear();
    for (hash, label) in ja4_entries {
        engine.ja4_blocklist.insert(hash, label);
    }

    Ok((engine.suricata_rules.len(), engine.ja4_blocklist.len()))
}

pub fn save_custom_rules(state_dir: &Path, content: &str) -> Result<(usize, usize), String> {
    ensure_starter_rules(state_dir)?;
    let parsed = parse_suricata_subset(content);
    fs::write(custom_rules_path(state_dir), content)
        .map_err(|e| format!("failed to write custom.rules: {}", e))?;
    Ok((parsed.rules.len(), parsed.skipped_unsupported))
}

pub fn append_feed_suricata(state_dir: &Path, content: &str) -> Result<(), String> {
    ensure_starter_rules(state_dir)?;
    let path = feed_suricata_path(state_dir);
    let mut existing = fs::read_to_string(&path).unwrap_or_default();
    if !existing.is_empty() && !existing.ends_with('\n') {
        existing.push('\n');
    }
    existing.push_str(content);
    if !existing.ends_with('\n') {
        existing.push('\n');
    }
    fs::write(&path, existing).map_err(|e| format!("failed to write feeds_suricata.rules: {}", e))
}

pub fn append_ja4_rules(state_dir: &Path, content: &str) -> Result<(), String> {
    ensure_starter_rules(state_dir)?;
    let path = ja4_rules_path(state_dir);
    let mut existing = fs::read_to_string(&path).unwrap_or_default();
    if !existing.is_empty() && !existing.ends_with('\n') {
        existing.push('\n');
    }
    existing.push_str(content);
    if !existing.ends_with('\n') {
        existing.push('\n');
    }
    fs::write(&path, existing).map_err(|e| format!("failed to write ja4.csv: {}", e))
}

#[derive(Debug, Clone, Serialize)]
pub struct Ja4RuleItem {
    pub hash: String,
    pub label: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct IdsRulesInventory {
    pub custom_rules_raw: String,
    pub custom_rules: Vec<SuricataRule>,
    pub feed_rules: Vec<SuricataRule>,
    pub ja4_rules: Vec<Ja4RuleItem>,
}

pub fn read_rules_inventory(state_dir: &Path) -> Result<IdsRulesInventory, String> {
    ensure_starter_rules(state_dir)?;
    let custom_raw = fs::read_to_string(custom_rules_path(state_dir)).unwrap_or_default();
    let feed_raw = fs::read_to_string(feed_suricata_path(state_dir)).unwrap_or_default();
    let ja4_raw = fs::read_to_string(ja4_rules_path(state_dir)).unwrap_or_default();

    let custom_rules = parse_suricata_subset(&custom_raw).rules;
    let feed_rules = parse_suricata_subset(&feed_raw).rules;
    let ja4_rules = parse_ja4_feed(&ja4_raw)
        .into_iter()
        .map(|(hash, label)| Ja4RuleItem { hash, label })
        .collect();

    Ok(IdsRulesInventory {
        custom_rules_raw: custom_raw,
        custom_rules,
        feed_rules,
        ja4_rules,
    })
}

/// Fetch an external curated IP/CIDR threat feed via `curl` (zero extra Rust HTTP crate bloat).
pub fn fetch_ip_feed(source: &str) -> Result<(String, Vec<String>), String> {
    let (label, url) = match source {
        "spamhaus_drop" => ("Spamhaus DROP", FEED_SPAMHAUS_DROP),
        "feodo_c2" => ("Abuse.ch Feodo C2", FEED_FEODO_C2),
        _ => return Err("unsupported feed source (expected: spamhaus_drop, feodo_c2)".into()),
    };

    let out = Command::new("curl")
        .args(["-fsSL", "--max-time", "15", "--retry", "1", url])
        .output()
        .map_err(|e| format!("failed to run curl for {}: {}", label, e))?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!("fetch {} failed: {}", label, stderr.trim()));
    }

    let body = String::from_utf8_lossy(&out.stdout);
    let ips = parse_ip_feed(&body);
    if ips.is_empty() {
        return Err(format!("{} returned 0 valid IP/CIDR entries", label));
    }
    Ok((label.to_string(), ips))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inspect::IdsMode;

    #[test]
    fn seeds_and_reloads_residential_rules_from_disk() {
        let dir = std::env::temp_dir().join(format!("nulkast-rules-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let mut engine = RuleEngine::new(true, IdsMode::Alert, 4, true, 12, vec![]);
        let (suricata_cnt, ja4_cnt) = reload_engine_from_disk(&dir, &mut engine).unwrap();
        assert!(suricata_cnt >= 10, "expected >=10 starter suricata rules, got {}", suricata_cnt);
        assert!(ja4_cnt >= 3, "expected >=3 starter JA4 rules, got {}", ja4_cnt);

        let inv = read_rules_inventory(&dir).unwrap();
        assert_eq!(inv.custom_rules.len(), suricata_cnt);
        assert_eq!(inv.ja4_rules.len(), ja4_cnt);

        let _ = fs::remove_dir_all(&dir);
    }
}
