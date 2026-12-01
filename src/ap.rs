/// Optional, fail-open read-only Wi-Fi AP telemetry poller (e.g. GL.iNet Flint 2 running OpenWrt).
/// Keeps nulkast-fw and nulkast-router 100% independent: if [ap] is disabled or unreachable,
/// all firewall/UI/API features keep working identically with zero errors.

use crate::config::ApConfig;
use crate::store::now_unix;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::process::Command;
use std::sync::{Arc, RwLock};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WifiStationInfo {
    pub mac: String,
    pub band: String,       // "5 GHz" | "2.4 GHz"
    pub signal_dbm: i32,
    pub noise_dbm: i32,
    pub rx_mbps: f32,
    pub tx_mbps: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApStatus {
    pub ok: bool,
    pub host: String,
    pub hostname: String,
    pub temp_c: Option<i32>,
    pub uplink_mbps: Option<u32>,
    pub clients_5g: usize,
    pub clients_2g: usize,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Default)]
pub struct ApSnapshot {
    pub status: Option<ApStatus>,
    pub stations: HashMap<String, WifiStationInfo>,
}

pub type SharedApState = Arc<RwLock<ApSnapshot>>;

pub fn new_shared_ap_state() -> SharedApState {
    Arc::new(RwLock::new(ApSnapshot::default()))
}

/// Spawn a lightweight background poller if `[ap].enabled == true`.
pub fn spawn_ap_poller(cfg: ApConfig, state: SharedApState) {
    if !cfg.enabled || cfg.host.trim().is_empty() {
        return;
    }
    let interval = Duration::from_secs(cfg.poll_interval_secs.clamp(5, 300));
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        loop {
            tick.tick().await;
            let cfg_clone = cfg.clone();
            let polled = tokio::task::spawn_blocking(move || poll_openwrt_ap(&cfg_clone)).await;
            if let Ok(snap) = polled {
                if let Ok(mut guard) = state.write() {
                    *guard = snap;
                }
            }
        }
    });
}

fn poll_openwrt_ap(cfg: &ApConfig) -> ApSnapshot {
    let remote_cmd = "echo HOST:$(uci -q get system.@system[0].hostname || echo ap); \
        t=$(cat /sys/class/thermal/thermal_zone0/temp 2>/dev/null || echo ''); \
        [ -n \"$t\" ] && echo TEMP:$((t / 1000)); \
        spd=$(cat /sys/class/net/eth1/speed 2>/dev/null || echo ''); \
        [ -n \"$spd\" ] && echo UPLINK:$spd; \
        echo BAND:5G; iwinfo phy1-ap0 assoclist 2>/dev/null || true; \
        echo BAND:2G; iwinfo phy0-ap0 assoclist 2>/dev/null || true";

    let mut cmd = Command::new("ssh");
    cmd.args([
        "-n",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=3",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
    ]);
    if !cfg.ssh_key.trim().is_empty() {
        cmd.args(["-i", cfg.ssh_key.trim()]);
    }
    cmd.arg(format!("{}@{}", cfg.ssh_user.trim(), cfg.host.trim()));
    cmd.arg(remote_cmd);

    let out = match cmd.output() {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).into_owned(),
        _ => {
            return ApSnapshot {
                status: Some(ApStatus {
                    ok: false,
                    host: cfg.host.clone(),
                    hostname: String::new(),
                    temp_c: None,
                    uplink_mbps: None,
                    clients_5g: 0,
                    clients_2g: 0,
                    updated_at: now_unix(),
                }),
                stations: HashMap::new(),
            };
        }
    };

    parse_ap_poll_output(&cfg.host, &out)
}

pub fn parse_ap_poll_output(host: &str, text: &str) -> ApSnapshot {
    let mut hostname = String::new();
    let mut temp_c = None;
    let mut uplink_mbps = None;
    let mut current_band = "5 GHz";
    let mut stations: HashMap<String, WifiStationInfo> = HashMap::new();
    let mut current_mac: Option<String> = None;

    for raw in text.lines() {
        let line = raw.trim();
        if let Some(v) = line.strip_prefix("HOST:") {
            hostname = v.trim().to_string();
            continue;
        }
        if let Some(v) = line.strip_prefix("TEMP:") {
            temp_c = v.trim().parse::<i32>().ok();
            continue;
        }
        if let Some(v) = line.strip_prefix("UPLINK:") {
            uplink_mbps = v.trim().parse::<u32>().ok();
            continue;
        }
        if line == "BAND:5G" {
            current_band = "5 GHz";
            current_mac = None;
            continue;
        }
        if line == "BAND:2G" {
            current_band = "2.4 GHz";
            current_mac = None;
            continue;
        }
        if line == "BAND:2G-IOT" {
            current_band = "2.4 GHz IoT";
            current_mac = None;
            continue;
        }

        // Station header line: "70:08:10:A3:44:E0  -72 dBm / -92 dBm (SNR 20)  0 ms ago"
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 6 && parts[0].len() == 17 && parts[0].matches(':').count() == 5 {
            let mac = parts[0].to_ascii_lowercase();
            let signal_dbm = parts[1].parse::<i32>().unwrap_or(-99);
            let noise_dbm = parts.get(4).and_then(|s| s.parse::<i32>().ok()).unwrap_or(-95);
            stations.insert(
                mac.clone(),
                WifiStationInfo {
                    mac: mac.clone(),
                    band: current_band.to_string(),
                    signal_dbm,
                    noise_dbm,
                    rx_mbps: 0.0,
                    tx_mbps: 0.0,
                },
            );
            current_mac = Some(mac);
            continue;
        }

        if let Some(ref mac) = current_mac {
            if let Some(st) = stations.get_mut(mac) {
                if let Some(rest) = line.strip_prefix("RX:") {
                    if let Some(val) = rest.split_whitespace().next().and_then(|s| s.parse::<f32>().ok()) {
                        st.rx_mbps = val;
                    }
                } else if let Some(rest) = line.strip_prefix("TX:") {
                    if let Some(val) = rest.split_whitespace().next().and_then(|s| s.parse::<f32>().ok()) {
                        st.tx_mbps = val;
                    }
                }
            }
        }
    }

    let clients_5g = stations.values().filter(|s| s.band == "5 GHz").count();
    let clients_2g = stations.values().filter(|s| s.band.starts_with("2.4 GHz")).count();

    ApSnapshot {
        status: Some(ApStatus {
            ok: true,
            host: host.to_string(),
            hostname,
            temp_c,
            uplink_mbps,
            clients_5g,
            clients_2g,
            updated_at: now_unix(),
        }),
        stations,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ap_poll_output() {
        let sample = "\
HOST:nulkast-router
TEMP:47
UPLINK:2500
BAND:5G
70:08:10:A3:44:E0  -72 dBm / -92 dBm (SNR 20)  0 ms ago
\tRX: 195.0 MBit/s, HE-MCS 9
\tTX: 648.5 MBit/s, HE-MCS 6
BAND:2G
40:CA:63:F6:26:65  -47 dBm / -92 dBm (SNR 45)  20 ms ago
\tRX: 58.5 MBit/s, MCS 6
\tTX: 65.0 MBit/s, MCS 7
";
        let snap = parse_ap_poll_output("10.100.0.2", sample);
        let st = snap.status.unwrap();
        assert!(st.ok);
        assert_eq!(st.hostname, "nulkast-router");
        assert_eq!(st.temp_c, Some(47));
        assert_eq!(st.uplink_mbps, Some(2500));
        assert_eq!(st.clients_5g, 1);
        assert_eq!(st.clients_2g, 1);
        let laptop = snap.stations.get("70:08:10:a3:44:e0").unwrap();
        assert_eq!(laptop.band, "5 GHz");
        assert_eq!(laptop.signal_dbm, -72);
        assert!((laptop.tx_mbps - 648.5).abs() < 0.1);
    }
}
