use crate::api::WsEvent;
use crate::config::FwConfig;
use crate::store::now_unix;
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::broadcast;

const HISTORY_CAPACITY: usize = 60;

#[derive(Debug, Clone, Serialize)]
pub struct IfaceRate {
    pub name: String,
    pub role: String,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub rx_pps: u64,
    pub tx_pps: u64,
    pub rx_bytes_total: u64,
    pub tx_bytes_total: u64,
    pub rx_dropped: u64,
    pub tx_dropped: u64,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct TelemetrySnapshot {
    pub ts: u64,
    pub uptime_secs: u64,
    pub cpu_pct: f32,
    pub mem_used_mb: u64,
    pub mem_total_mb: u64,
    pub conntrack_active: u64,
    pub interfaces: Vec<IfaceRate>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TelemetryHistory {
    pub latest: TelemetrySnapshot,
    pub history: Vec<TelemetrySnapshot>,
}

pub struct TelemetryHub {
    history: RwLock<VecDeque<TelemetrySnapshot>>,
}

impl Default for TelemetryHub {
    fn default() -> Self {
        Self::new()
    }
}

impl TelemetryHub {
    pub fn new() -> Self {
        Self {
            history: RwLock::new(VecDeque::with_capacity(HISTORY_CAPACITY)),
        }
    }

    pub fn push(&self, snap: TelemetrySnapshot) {
        if let Ok(mut guard) = self.history.write() {
            if guard.len() >= HISTORY_CAPACITY {
                guard.pop_front();
            }
            guard.push_back(snap);
        }
    }

    pub fn snapshot_with_history(&self) -> TelemetryHistory {
        let guard = self.history.read().ok();
        let history: Vec<TelemetrySnapshot> = guard
            .map(|g| g.iter().cloned().collect())
            .unwrap_or_default();
        let latest = history.last().cloned().unwrap_or_default();
        TelemetryHistory { latest, history }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct RawNetCounters {
    rx_bytes: u64,
    tx_bytes: u64,
    rx_packets: u64,
    tx_packets: u64,
    rx_dropped: u64,
    tx_dropped: u64,
}

#[derive(Debug, Clone, Copy, Default)]
struct RawCpuCounters {
    idle: u64,
    total: u64,
}

fn read_u64_file(path: &str) -> u64 {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

fn read_iface_counters(iface: &str) -> RawNetCounters {
    let base = format!("/sys/class/net/{}/statistics", iface);
    RawNetCounters {
        rx_bytes: read_u64_file(&format!("{}/rx_bytes", base)),
        tx_bytes: read_u64_file(&format!("{}/tx_bytes", base)),
        rx_packets: read_u64_file(&format!("{}/rx_packets", base)),
        tx_packets: read_u64_file(&format!("{}/tx_packets", base)),
        rx_dropped: read_u64_file(&format!("{}/rx_dropped", base)),
        tx_dropped: read_u64_file(&format!("{}/tx_dropped", base)),
    }
}

pub fn parse_proc_stat_cpu(content: &str) -> Option<(u64, u64)> {
    let line = content.lines().find(|l| l.starts_with("cpu "))?;
    let vals: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|v| v.parse::<u64>().ok())
        .collect();
    if vals.len() < 4 {
        return None;
    }
    let idle = vals[3].saturating_add(*vals.get(4).unwrap_or(&0));
    let total: u64 = vals.iter().copied().sum();
    Some((idle, total))
}

pub fn parse_proc_meminfo(content: &str) -> (u64, u64) {
    let mut total_kb = 0u64;
    let mut avail_kb = 0u64;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kb = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kb = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
        }
    }
    let used_kb = total_kb.saturating_sub(avail_kb);
    (used_kb / 1024, total_kb / 1024)
}

fn read_cpu_counters() -> RawCpuCounters {
    fs::read_to_string("/proc/stat")
        .ok()
        .and_then(|s| parse_proc_stat_cpu(&s))
        .map(|(idle, total)| RawCpuCounters { idle, total })
        .unwrap_or_default()
}

fn read_mem_mb() -> (u64, u64) {
    fs::read_to_string("/proc/meminfo")
        .ok()
        .map(|s| parse_proc_meminfo(&s))
        .unwrap_or((0, 0))
}

fn read_uptime_secs() -> u64 {
    fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        .map(|v| v as u64)
        .unwrap_or(0)
}

fn read_conntrack_count() -> u64 {
    read_u64_file("/proc/sys/net/netfilter/nf_conntrack_count")
}

fn compute_rate(delta: u64, dt_secs: f64) -> u64 {
    if dt_secs <= 0.0 {
        return 0;
    }
    ((delta as f64) / dt_secs).round() as u64
}

/// Spawn a lightweight 1 Hz kernel telemetry sampler that feeds `TelemetryHub` and broadcasts `WsEvent::Telemetry`.
pub fn spawn_telemetry(
    config_path: PathBuf,
    hub: Arc<TelemetryHub>,
    events_tx: broadcast::Sender<WsEvent>,
) {
    tokio::spawn(async move {
        let mut prev_net: HashMap<String, RawNetCounters> = HashMap::new();
        let mut prev_cpu = read_cpu_counters();
        let mut prev_at = Instant::now();
        let mut tick = tokio::time::interval(Duration::from_secs(1));

        loop {
            tick.tick().await;
            let now = Instant::now();
            let dt = now.duration_since(prev_at).as_secs_f64().max(0.1);
            prev_at = now;

            let cfg = FwConfig::load(&config_path).ok();
            let mut targets: Vec<(String, String)> = Vec::new();
            if let Some(c) = cfg {
                targets.push((c.interfaces.wan, "wan".into()));
                for lan in c.interfaces.lan {
                    targets.push((lan, "lan".into()));
                }
                if let Some(mgmt) = c.interfaces.mgmt {
                    targets.push((mgmt, "mgmt".into()));
                }
            }

            let cur_cpu = read_cpu_counters();
            let d_total = cur_cpu.total.saturating_sub(prev_cpu.total);
            let d_idle = cur_cpu.idle.saturating_sub(prev_cpu.idle);
            let cpu_pct = if d_total > 0 {
                (((d_total.saturating_sub(d_idle)) as f64 / d_total as f64) * 100.0) as f32
            } else {
                0.0
            };
            prev_cpu = cur_cpu;

            let (mem_used_mb, mem_total_mb) = read_mem_mb();
            let uptime_secs = read_uptime_secs();
            let conntrack_active = read_conntrack_count();

            let mut interfaces = Vec::with_capacity(targets.len());
            for (name, role) in targets {
                let cur = read_iface_counters(&name);
                let (rx_bps, tx_bps, rx_pps, tx_pps) = match prev_net.get(&name) {
                    Some(prev) => (
                        compute_rate(cur.rx_bytes.saturating_sub(prev.rx_bytes).saturating_mul(8), dt),
                        compute_rate(cur.tx_bytes.saturating_sub(prev.tx_bytes).saturating_mul(8), dt),
                        compute_rate(cur.rx_packets.saturating_sub(prev.rx_packets), dt),
                        compute_rate(cur.tx_packets.saturating_sub(prev.tx_packets), dt),
                    ),
                    None => (0, 0, 0, 0),
                };
                prev_net.insert(name.clone(), cur);
                interfaces.push(IfaceRate {
                    name,
                    role,
                    rx_bps,
                    tx_bps,
                    rx_pps,
                    tx_pps,
                    rx_bytes_total: cur.rx_bytes,
                    tx_bytes_total: cur.tx_bytes,
                    rx_dropped: cur.rx_dropped,
                    tx_dropped: cur.tx_dropped,
                });
            }

            let snap = TelemetrySnapshot {
                ts: now_unix(),
                uptime_secs,
                cpu_pct: (cpu_pct * 10.0).round() / 10.0,
                mem_used_mb,
                mem_total_mb,
                conntrack_active,
                interfaces,
            };
            hub.push(snap.clone());
            let _ = events_tx.send(WsEvent::Telemetry(snap));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_stat_and_meminfo() {
        let stat = "cpu  100 20 30 800 50 0 0 0 0 0\ncpu0 50 10 15 400 25 0 0 0 0 0\n";
        assert_eq!(parse_proc_stat_cpu(stat), Some((850, 1000)));

        let mem = "MemTotal:        8000000 kB\nMemFree:         2000000 kB\nMemAvailable:    6000000 kB\n";
        let (used, total) = parse_proc_meminfo(mem);
        assert_eq!(total, 8000000 / 1024);
        assert_eq!(used, 2000000 / 1024);
    }

    #[test]
    fn telemetry_hub_ring_buffer_caps_history() {
        let hub = TelemetryHub::new();
        for i in 0..80u64 {
            hub.push(TelemetrySnapshot {
                ts: i,
                ..Default::default()
            });
        }
        let h = hub.snapshot_with_history();
        assert_eq!(h.history.len(), HISTORY_CAPACITY);
        assert_eq!(h.latest.ts, 79);
        assert_eq!(h.history.first().unwrap().ts, 20);
    }
}
