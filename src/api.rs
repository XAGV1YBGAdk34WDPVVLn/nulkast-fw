use crate::ap::{ApSnapshot, SharedApState};
use crate::collector::SharedDeviceRates;
use crate::config::{
    validate_domain, validate_hhmm, validate_ipv4, validate_ipv4_or_cidr, validate_mac,
    validate_proto, validate_schedule_id, validate_timezone, validate_weekday, AllowedPort,
    FwConfig, InternetBlockSchedule,
};
use crate::dns;
use crate::feeds;
use crate::inspect::{IdsMode, SharedRuleEngine};
use crate::nft;
use crate::oui::{infer_category, is_randomized_mac, lookup_vendor};
use crate::scheduler::{self, SharedSchedulerState};
use crate::shaper;
use crate::store::{
    now_unix, DbStats, NewAlert, NewAudit, NewDnsQuery, NewFlow, Store, StoreEvent, StoreWriter,
};
use crate::telemetry::{TelemetryHub, TelemetrySnapshot};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::{broadcast, Mutex};

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum WsEvent {
    Flow(NewFlow),
    DnsQuery(NewDnsQuery),
    Alert(NewAlert),
    Telemetry(TelemetrySnapshot),
    RuleChanged { action: String, target: String },
    FirewallApplied { rollback_token: Option<String> },
}

impl WsEvent {
    pub fn topic(&self) -> &'static str {
        match self {
            WsEvent::Flow(_) => "flow",
            WsEvent::DnsQuery(_) => "dns",
            WsEvent::Alert(_) => "alert",
            WsEvent::Telemetry(_) => "telemetry",
            WsEvent::RuleChanged { .. } | WsEvent::FirewallApplied { .. } => "rule",
        }
    }
}

#[derive(Clone)]
pub struct AppState {
    pub config_path: PathBuf,
    pub state_dir: PathBuf,
    pub store: Arc<Store>,
    pub writer: StoreWriter,
    pub engine: SharedRuleEngine,
    pub telemetry: Arc<TelemetryHub>,
    pub ap_state: SharedApState,
    pub device_rates: SharedDeviceRates,
    pub scheduler_state: SharedSchedulerState,
    pub events_tx: broadcast::Sender<WsEvent>,
    pub apply_lock: Arc<Mutex<()>>,
    pub dry_run: bool,
}

#[derive(Serialize)]
struct ApiError {
    error: String,
}

fn err_resp(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(ApiError { error: msg.into() })).into_response()
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        // Modular multi-page Web UI & ES modules
        .merge(crate::web::web_router())
        // Strict async REST API v1
        .route("/api/v1/health", get(get_health))
        .route("/api/v1/status", get(get_status))
        .route("/api/v1/telemetry", get(get_telemetry))
        .route("/api/v1/bandwidth/top", get(get_bandwidth_top))
        .route("/api/v1/network/peers", get(get_network_peers))
        .route("/api/v1/services", get(get_services))
        .route("/api/v1/blocked", get(get_blocked))
        .route("/api/v1/export", get(get_export))
        .route("/api/v1/rules", get(get_rules))
        .route(
            "/api/v1/rules/ip-metadata",
            get(get_ip_metadata).post(post_ip_metadata),
        )
        .route("/api/v1/rules/ips", post(post_block_ip))
        .route("/api/v1/rules/ips/*ip", delete(delete_block_ip))
        .route("/api/v1/rules/domains", post(post_block_domain))
        .route("/api/v1/rules/domains/:domain", delete(delete_block_domain))
        .route("/api/v1/rules/ports", post(post_allow_port))
        .route("/api/v1/rules/ports/:proto/:port", delete(delete_allow_port))
        .route("/api/v1/devices", get(get_devices))
        .route("/api/v1/devices/:mac/meta", put(put_device_meta))
        .route("/api/v1/devices/:ip/detail", get(get_device_detail))
        .route("/api/v1/devices/:mac/pause", post(post_pause_device))
        .route("/api/v1/devices/:mac/pause", delete(delete_pause_device))
        .route("/api/v1/flows", get(get_flows))
        .route("/api/v1/dns/queries", get(get_dns_queries))
        .route("/api/v1/dns/hosts", get(get_dns_hosts).post(post_dns_host))
        .route("/api/v1/dns/hosts/:domain", delete(delete_dns_host))
        .route("/api/v1/alerts", get(get_alerts))
        .route("/api/v1/ids/status", get(get_ids_status))
        .route("/api/v1/ids/mode", post(post_ids_mode))
        .route("/api/v1/ids/rules", get(get_ids_rules))
        .route("/api/v1/ids/custom-rules", post(post_ids_custom_rules))
        .route("/api/v1/feeds/import", post(post_feeds_import))
        .route("/api/v1/feeds/sync", post(post_feeds_sync))
        .route("/api/v1/sqm", get(get_sqm).post(post_sqm))
        .route(
            "/api/v1/internet-block",
            get(get_internet_block).put(put_internet_block),
        )
        .route("/api/v1/internet-block/exempt", post(post_internet_block_exempt))
        .route(
            "/api/v1/internet-block/exempt/:mac",
            delete(delete_internet_block_exempt),
        )
        .route(
            "/api/v1/internet-block/schedules",
            post(post_internet_block_schedule),
        )
        .route(
            "/api/v1/internet-block/schedules/:id",
            put(put_internet_block_schedule).delete(delete_internet_block_schedule),
        )
        .route("/api/v1/audit", get(get_audit))
        .route("/api/v1/firewall/apply", post(post_firewall_apply))
        .route("/api/v1/firewall/confirm", post(post_firewall_confirm))
        .route("/api/v1/firewall/rollback", post(post_firewall_rollback))
        .route("/api/v1/ws/events", get(ws_events))
        .with_state(state)
}

async fn get_telemetry(State(st): State<AppState>) -> impl IntoResponse {
    Json(st.telemetry.snapshot_with_history())
}

#[derive(Serialize)]
struct TopBandwidthDevice {
    ip: String,
    mac: String,
    name: String,
    category: String,
    rx_bps: u64,
    tx_bps: u64,
    active_flows: u64,
    paused: bool,
}

#[derive(Serialize)]
struct TopBandwidthResponse {
    ts: u64,
    total_rx_bps: u64,
    total_tx_bps: u64,
    devices: Vec<TopBandwidthDevice>,
}

async fn get_bandwidth_top(State(st): State<AppState>) -> Response {
    let ts = now_unix();
    let cfg = FwConfig::load(&st.config_path).ok();
    let paused: HashSet<String> = cfg
        .map(|c| c.paused_macs.into_iter().map(|m| m.to_lowercase()).collect())
        .unwrap_or_default();
    let rates = st
        .device_rates
        .read()
        .ok()
        .map(|g| g.clone())
        .unwrap_or_default();
    let stored = st.store.list_devices(512).unwrap_or_default();
    let meta_map = st.store.list_device_meta_map().unwrap_or_default();

    let mut by_ip: HashMap<String, (String, String)> = HashMap::new();
    for d in stored {
        by_ip.insert(d.ip, (d.mac.to_lowercase(), d.hostname));
    }

    let mut total_rx_bps = 0u64;
    let mut total_tx_bps = 0u64;
    let mut devices: Vec<TopBandwidthDevice> = Vec::new();
    for (ip, r) in rates {
        if ts.saturating_sub(r.updated_ts) > 10 {
            continue;
        }
        total_rx_bps = total_rx_bps.saturating_add(r.rx_bps);
        total_tx_bps = total_tx_bps.saturating_add(r.tx_bps);
        if r.rx_bps == 0 && r.tx_bps == 0 {
            continue;
        }
        let (mac, raw_host) = by_ip.get(&ip).cloned().unwrap_or_default();
        let clean_host = if raw_host == "*" { String::new() } else { raw_host };
        let vendor = if mac.is_empty() { String::new() } else { lookup_vendor(&mac) };
        let meta = meta_map.get(&mac);
        let alias = meta.map(|m| m.alias.clone()).unwrap_or_default();
        let category = meta
            .filter(|m| !m.category.is_empty())
            .map(|m| m.category.clone())
            .unwrap_or_else(|| {
                let n = if !alias.is_empty() { &alias } else { &clean_host };
                infer_category(n, &vendor).to_string()
            });
        let name = if !alias.is_empty() {
            alias
        } else if !clean_host.is_empty() {
            clean_host
        } else if !vendor.is_empty() {
            vendor
        } else {
            ip.clone()
        };
        let is_paused = !mac.is_empty() && paused.contains(&mac);
        devices.push(TopBandwidthDevice {
            ip,
            mac,
            name,
            category,
            rx_bps: r.rx_bps,
            tx_bps: r.tx_bps,
            active_flows: r.active_flows,
            paused: is_paused,
        });
    }

    devices.sort_by(|a, b| {
        (b.rx_bps + b.tx_bps)
            .cmp(&(a.rx_bps + a.tx_bps))
            .then_with(|| b.active_flows.cmp(&a.active_flows))
            .then_with(|| a.ip.cmp(&b.ip))
    });
    devices.truncate(12);

    Json(TopBandwidthResponse {
        ts,
        total_rx_bps,
        total_tx_bps,
        devices,
    })
    .into_response()
}

async fn get_network_peers(State(st): State<AppState>) -> Response {
    let cfg = match FwConfig::load(&st.config_path) {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let store = Arc::clone(&st.store);
    let ap_state = Arc::clone(&st.ap_state);
    let device_rates = Arc::clone(&st.device_rates);
    let dry_run = st.dry_run;
    match tokio::task::spawn_blocking(move || {
        crate::peers::collect_network_peers(
            &cfg,
            &store,
            Some(&ap_state),
            Some(&device_rates),
            dry_run,
        )
    })
    .await
    {
        Ok(snap) => Json(snap).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn get_services(State(st): State<AppState>) -> Response {
    let cfg = match FwConfig::load(&st.config_path) {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let store = Arc::clone(&st.store);
    let state_dir = st.state_dir.clone();
    let dry_run = st.dry_run;
    match tokio::task::spawn_blocking(move || {
        crate::services::collect_services_overview(&cfg, &store, &state_dir, dry_run)
    })
    .await
    {
        Ok(overview) => Json(overview).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn get_blocked(State(st): State<AppState>) -> Response {
    let store = Arc::clone(&st.store);
    let dry_run = st.dry_run;
    match tokio::task::spawn_blocking(move || {
        crate::blocked::collect_blocked_overview(&store, dry_run)
    })
    .await
    {
        Ok(overview) => Json(overview).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
struct ExportQuery {
    table: String,
    since_id: Option<i64>,
    limit: Option<usize>,
}

async fn get_export(State(st): State<AppState>, Query(q): Query<ExportQuery>) -> Response {
    let table = q.table.trim().to_ascii_lowercase();
    let since_id = q.since_id.unwrap_or(0).max(0);
    let limit = q.limit.unwrap_or(5000).clamp(1, 10000);
    let store = Arc::clone(&st.store);

    match table.as_str() {
        "flows" => match tokio::task::spawn_blocking(move || store.list_flows_since(since_id, limit)).await {
            Ok(Ok(rows)) => {
                let next_id = rows.last().map(|r| r.id).unwrap_or(since_id);
                Json(serde_json::json!({
                    "table": "flows",
                    "since_id": since_id,
                    "next_id": next_id,
                    "count": rows.len(),
                    "rows": rows
                }))
                .into_response()
            }
            Ok(Err(e)) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
            Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        },
        "dns" => match tokio::task::spawn_blocking(move || store.list_dns_queries_since(since_id, limit)).await {
            Ok(Ok(rows)) => {
                let next_id = rows.last().map(|r| r.id).unwrap_or(since_id);
                Json(serde_json::json!({
                    "table": "dns",
                    "since_id": since_id,
                    "next_id": next_id,
                    "count": rows.len(),
                    "rows": rows
                }))
                .into_response()
            }
            Ok(Err(e)) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
            Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        },
        "alerts" => match tokio::task::spawn_blocking(move || store.list_alerts_since(since_id, limit)).await {
            Ok(Ok(rows)) => {
                let next_id = rows.last().map(|r| r.id).unwrap_or(since_id);
                Json(serde_json::json!({
                    "table": "alerts",
                    "since_id": since_id,
                    "next_id": next_id,
                    "count": rows.len(),
                    "rows": rows
                }))
                .into_response()
            }
            Ok(Err(e)) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
            Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        },
        "devices" => {
            let cfg = match FwConfig::load(&st.config_path) {
                Ok(c) => c,
                Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
            };
            let ap_state = Arc::clone(&st.ap_state);
            let device_rates = Arc::clone(&st.device_rates);
            let dry_run = st.dry_run;
            match tokio::task::spawn_blocking(move || {
                crate::peers::collect_network_peers(
                    &cfg,
                    &store,
                    Some(&ap_state),
                    Some(&device_rates),
                    dry_run,
                )
            })
            .await
            {
                Ok(snap) => Json(serde_json::json!({
                    "table": "devices",
                    "ts": snap.ts,
                    "count": snap.inside.len(),
                    "ap_status": snap.ap_status,
                    "rows": snap.inside
                }))
                .into_response(),
                Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
            }
        }
        _ => err_resp(
            StatusCode::BAD_REQUEST,
            "invalid table (expected: flows, dns, alerts, or devices)",
        ),
    }
}

#[derive(Serialize)]
struct HealthResp {
    status: &'static str,
    version: &'static str,
}

async fn get_health() -> Json<HealthResp> {
    Json(HealthResp {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
    })
}

#[derive(Serialize)]
struct StatusResp {
    wan: String,
    lan: Vec<String>,
    mgmt: Option<String>,
    blocked_ips: usize,
    blocked_domains: usize,
    paused_macs: usize,
    allowed_ports: usize,
    internet_block_active: bool,
    internet_block_reason: String,
    internet_block_exempt_count: usize,
    internet_block_schedules: usize,
    pending_rollback: Option<nft::PendingRollback>,
    db: DbStats,
}

async fn get_status(State(st): State<AppState>) -> Response {
    let cfg = match FwConfig::load(&st.config_path) {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let eff_block = scheduler::evaluate_now(&cfg.internet_block);
    let store = Arc::clone(&st.store);
    let db = match tokio::task::spawn_blocking(move || store.stats()).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    Json(StatusResp {
        wan: cfg.interfaces.wan,
        lan: cfg.interfaces.lan,
        mgmt: cfg.interfaces.mgmt,
        blocked_ips: cfg.blocked_ips.len(),
        blocked_domains: cfg.blocked_domains.len(),
        paused_macs: cfg.paused_macs.len(),
        allowed_ports: cfg.allowed_ports.len(),
        internet_block_active: eff_block.active,
        internet_block_reason: eff_block.reason,
        internet_block_exempt_count: eff_block.exempt_macs.len(),
        internet_block_schedules: cfg.internet_block.schedules.len(),
        pending_rollback: nft::read_pending_rollback(&st.state_dir),
        db,
    })
    .into_response()
}

#[derive(Serialize)]
struct RulesResp {
    blocked_ips: Vec<String>,
    blocked_domains: Vec<String>,
    paused_macs: Vec<String>,
    allowed_ports: Vec<AllowedPort>,
}

async fn get_rules(State(st): State<AppState>) -> Response {
    match FwConfig::load(&st.config_path) {
        Ok(cfg) => Json(RulesResp {
            blocked_ips: cfg.blocked_ips,
            blocked_domains: cfg.blocked_domains,
            paused_macs: cfg.paused_macs,
            allowed_ports: cfg.allowed_ports,
        })
        .into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn get_ip_metadata(State(st): State<AppState>) -> Response {
    let path = st.state_dir.join("ip_metadata.json");
    match tokio::fs::read_to_string(&path).await {
        Ok(raw) => match serde_json::from_str::<serde_json::Value>(&raw) {
            Ok(v) => Json(v).into_response(),
            Err(_) => Json(serde_json::json!({})).into_response(),
        },
        Err(_) => Json(serde_json::json!({})).into_response(),
    }
}

async fn post_ip_metadata(
    State(st): State<AppState>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    let Some(obj) = body.as_object() else {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "expected JSON object mapping cidr -> metadata",
        );
    };
    let count = obj.len();
    let path = st.state_dir.join("ip_metadata.json");
    let serialized = match serde_json::to_string(&body) {
        Ok(s) => s,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if let Err(e) = tokio::fs::write(&path, serialized).await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    Json(serde_json::json!({ "saved": count })).into_response()
}

#[derive(Deserialize)]
struct IpReq {
    ip: String,
}

async fn apply_nft_and_save_good(st: &AppState, cfg: &FwConfig, apply_dns: bool) -> Result<(), String> {
    let eff = scheduler::evaluate_now(&cfg.internet_block);
    if st.dry_run {
        let _ = nft::render_ruleset_with_block(cfg, &eff)?;
        if apply_dns {
            let _ = dns::render_dnsmasq_conf(cfg, &st.state_dir)?;
            let _ = dns::render_sinkhole_conf(cfg)?;
        }
        scheduler::set_applied_state(&st.scheduler_state, &eff);
        return cfg.save(&nft::last_good_config_path(&st.state_dir));
    }
    let cfg_clone = cfg.clone();
    let eff_clone = eff.clone();
    let state_dir = st.state_dir.clone();
    tokio::task::spawn_blocking(move || {
        let ruleset = nft::render_ruleset_with_block(&cfg_clone, &eff_clone)?;
        nft::apply_ruleset(&ruleset, &state_dir)?;
        if apply_dns {
            dns::apply_dnsmasq(&cfg_clone, &state_dir)?;
        }
        cfg_clone.save(&nft::last_good_config_path(&state_dir))
    })
    .await
    .map_err(|e| e.to_string())??;
    scheduler::set_applied_state(&st.scheduler_state, &eff);
    Ok(())
}

async fn post_block_ip(State(st): State<AppState>, Json(req): Json<IpReq>) -> Response {
    if let Err(e) = validate_ipv4_or_cidr(&req.ip) {
        return err_resp(StatusCode::BAD_REQUEST, e);
    }
    let _guard = st.apply_lock.lock().await;
    let mut cfg = match FwConfig::load(&st.config_path) {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    if !cfg.blocked_ips.contains(&req.ip) {
        cfg.blocked_ips.push(req.ip.clone());
    }
    if let Err(e) = cfg.save(&st.config_path) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    if let Err(e) = apply_nft_and_save_good(&st, &cfg, false).await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    record_mutation(&st, "block_ip", &req.ip, "blocked via REST API").await;
    (StatusCode::CREATED, Json(serde_json::json!({ "blocked_ip": req.ip }))).into_response()
}

async fn delete_block_ip(State(st): State<AppState>, AxumPath(ip): AxumPath<String>) -> Response {
    let ip = ip.trim_start_matches('/').to_string();
    let _guard = st.apply_lock.lock().await;
    let mut cfg = match FwConfig::load(&st.config_path) {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let before = cfg.blocked_ips.len();
    cfg.blocked_ips.retain(|x| x != &ip);
    if cfg.blocked_ips.len() == before {
        return err_resp(StatusCode::NOT_FOUND, format!("IP '{}' not in blocked_ips", ip));
    }
    if let Err(e) = cfg.save(&st.config_path) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    if let Err(e) = apply_nft_and_save_good(&st, &cfg, false).await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    record_mutation(&st, "unblock_ip", &ip, "unblocked via REST API").await;
    Json(serde_json::json!({ "unblocked_ip": ip })).into_response()
}

#[derive(Deserialize)]
struct DomainReq {
    domain: String,
}

async fn post_block_domain(State(st): State<AppState>, Json(req): Json<DomainReq>) -> Response {
    let d = req.domain.trim().to_lowercase();
    if let Err(e) = validate_domain(&d) {
        return err_resp(StatusCode::BAD_REQUEST, e);
    }
    let _guard = st.apply_lock.lock().await;
    let mut cfg = match FwConfig::load(&st.config_path) {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    if !cfg.blocked_domains.contains(&d) {
        cfg.blocked_domains.push(d.clone());
    }
    if let Err(e) = cfg.save(&st.config_path) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    if let Err(e) = apply_nft_and_save_good(&st, &cfg, true).await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    if let Ok(mut eng) = st.engine.write() {
        eng.blocked_domains.insert(d.clone());
    }
    record_mutation(&st, "block_domain", &d, "sinkholed via REST API").await;
    (StatusCode::CREATED, Json(serde_json::json!({ "blocked_domain": d }))).into_response()
}

async fn delete_block_domain(
    State(st): State<AppState>,
    AxumPath(domain): AxumPath<String>,
) -> Response {
    let d = domain.to_lowercase();
    let _guard = st.apply_lock.lock().await;
    let mut cfg = match FwConfig::load(&st.config_path) {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let before = cfg.blocked_domains.len();
    cfg.blocked_domains.retain(|x| x.to_lowercase() != d);
    if cfg.blocked_domains.len() == before {
        return err_resp(StatusCode::NOT_FOUND, format!("domain '{}' not sinkholed", d));
    }
    if let Err(e) = cfg.save(&st.config_path) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    if let Err(e) = apply_nft_and_save_good(&st, &cfg, true).await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    if let Ok(mut eng) = st.engine.write() {
        eng.blocked_domains.remove(&d);
    }
    record_mutation(&st, "unblock_domain", &d, "removed from sinkhole via REST API").await;
    Json(serde_json::json!({ "unblocked_domain": d })).into_response()
}

#[derive(Deserialize)]
struct PortReq {
    proto: String,
    port: u16,
    comment: Option<String>,
}

async fn post_allow_port(State(st): State<AppState>, Json(req): Json<PortReq>) -> Response {
    let proto = req.proto.to_lowercase();
    if let Err(e) = validate_proto(&proto) {
        return err_resp(StatusCode::BAD_REQUEST, e);
    }
    if req.port == 0 {
        return err_resp(StatusCode::BAD_REQUEST, "port must be 1..=65535");
    }
    let _guard = st.apply_lock.lock().await;
    let mut cfg = match FwConfig::load(&st.config_path) {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    if !cfg
        .allowed_ports
        .iter()
        .any(|p| p.proto == proto && p.port == req.port)
    {
        cfg.allowed_ports.push(AllowedPort {
            proto: proto.clone(),
            port: req.port,
            comment: req.comment.clone(),
        });
    }
    if let Err(e) = cfg.save(&st.config_path) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    if let Err(e) = apply_nft_and_save_good(&st, &cfg, false).await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    let target = format!("{}/{}", proto, req.port);
    record_mutation(&st, "allow_port", &target, "opened port via REST API").await;
    (
        StatusCode::CREATED,
        Json(serde_json::json!({ "proto": proto, "port": req.port })),
    )
        .into_response()
}

async fn delete_allow_port(
    State(st): State<AppState>,
    AxumPath((proto, port)): AxumPath<(String, u16)>,
) -> Response {
    let proto = proto.to_lowercase();
    let _guard = st.apply_lock.lock().await;
    let mut cfg = match FwConfig::load(&st.config_path) {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let before = cfg.allowed_ports.len();
    cfg.allowed_ports
        .retain(|p| !(p.proto == proto && p.port == port));
    if cfg.allowed_ports.len() == before {
        return err_resp(StatusCode::NOT_FOUND, format!("port {}/{} not open", proto, port));
    }
    if let Err(e) = cfg.save(&st.config_path) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    if let Err(e) = apply_nft_and_save_good(&st, &cfg, false).await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    let target = format!("{}/{}", proto, port);
    record_mutation(&st, "close_port", &target, "closed port via REST API").await;
    Json(serde_json::json!({ "closed": target })).into_response()
}

#[derive(Serialize)]
struct DeviceView {
    mac: String,
    ip: String,
    hostname: String,
    alias: String,
    category: String,
    notes: String,
    vendor: String,
    randomized_mac: bool,
    connection: String,
    signal_dbm: Option<i32>,
    rx_mbps: Option<f32>,
    tx_mbps: Option<f32>,
    last_seen: u64,
    paused: bool,
    exempt_from_internet_block: bool,
}

async fn get_devices(State(st): State<AppState>) -> Response {
    let cfg = match FwConfig::load(&st.config_path) {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let paused: HashSet<String> = cfg.paused_macs.iter().map(|m| m.to_lowercase()).collect();
    let exempt: HashSet<String> = cfg
        .internet_block
        .exempt_macs
        .iter()
        .map(|m| m.to_lowercase())
        .collect();
    let store = Arc::clone(&st.store);
    let (stored, meta_map) = match tokio::task::spawn_blocking(move || {
        let d = store.list_devices(500)?;
        let m = store.list_device_meta_map()?;
        Ok::<_, String>((d, m))
    })
    .await
    {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    let ap_snap: ApSnapshot = st
        .ap_state
        .read()
        .ok()
        .map(|g| g.clone())
        .unwrap_or_default();
    let ap_online = ap_snap.status.as_ref().map(|s| s.ok).unwrap_or(false);

    let make_view = |mac: String, ip: String, hostname: String, last_seen: u64| -> DeviceView {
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
        DeviceView {
            paused: paused.contains(&mac),
            exempt_from_internet_block: exempt.contains(&mac),
            mac,
            ip,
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
            last_seen,
        }
    };

    let mut by_mac: HashMap<String, DeviceView> = HashMap::new();
    for d in stored {
        let mac = d.mac.to_lowercase();
        by_mac.insert(mac.clone(), make_view(mac, d.ip, d.hostname, d.last_seen));
    }
    for l in dns::read_leases(&st.state_dir) {
        let mac = l.mac.to_lowercase();
        by_mac
            .entry(mac.clone())
            .or_insert_with(|| make_view(mac, l.ip, l.hostname, l.expires_unix));
    }
    let mut list: Vec<DeviceView> = by_mac.into_values().collect();
    list.sort_by(|a, b| b.last_seen.cmp(&a.last_seen).then(a.ip.cmp(&b.ip)));
    Json(list).into_response()
}

#[derive(Deserialize)]
struct DeviceMetaPayload {
    #[serde(default)]
    alias: String,
    #[serde(default)]
    category: String,
    #[serde(default)]
    notes: String,
}

async fn put_device_meta(
    State(st): State<AppState>,
    AxumPath(mac): AxumPath<String>,
    Json(body): Json<DeviceMetaPayload>,
) -> Response {
    let mac = mac.trim().to_ascii_lowercase();
    if let Err(e) = validate_mac(&mac) {
        return err_resp(StatusCode::BAD_REQUEST, e);
    }
    let allowed_cats = ["", "infra", "computer", "phone", "iot", "console", "media", "guest", "other"];
    let cat = body.category.trim().to_ascii_lowercase();
    if !allowed_cats.contains(&cat.as_str()) {
        return err_resp(StatusCode::BAD_REQUEST, "invalid category");
    }
    let alias = body.alias.trim().chars().take(64).collect::<String>();
    let notes = body.notes.trim().chars().take(256).collect::<String>();
    let store = Arc::clone(&st.store);
    let mac_clone = mac.clone();
    let alias_clone = alias.clone();
    let cat_clone = cat.clone();
    match tokio::task::spawn_blocking(move || store.upsert_device_meta(&mac_clone, &alias_clone, &cat_clone, &notes)).await {
        Ok(Ok(meta)) => {
            record_mutation(
                &st,
                "device_meta",
                &mac,
                &format!("alias='{}' category='{}'", alias, cat),
            )
            .await;
            Json(meta).into_response()
        }
        Ok(Err(e)) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn get_device_detail(
    State(st): State<AppState>,
    AxumPath(ip): AxumPath<String>,
) -> Response {
    let ip = ip.trim().to_string();
    if let Err(e) = validate_ipv4(&ip) {
        return err_resp(StatusCode::BAD_REQUEST, e);
    }
    let store = Arc::clone(&st.store);
    let ip_clone = ip.clone();
    match tokio::task::spawn_blocking(move || {
        let top_domains = store.list_top_domains_for_ip(&ip_clone, 30)?;
        let recent_dns = store.list_dns_for_ip(&ip_clone, 60)?;
        let recent_flows = store.list_flows_for_ip(&ip_clone, 60)?;
        let recent_alerts = store.list_alerts_for_ip(&ip_clone, 30)?;
        Ok::<_, String>((top_domains, recent_dns, recent_flows, recent_alerts))
    })
    .await
    {
        Ok(Ok((top_domains, recent_dns, recent_flows, recent_alerts))) => Json(serde_json::json!({
            "ip": ip,
            "top_domains": top_domains,
            "recent_dns": recent_dns,
            "recent_flows": recent_flows,
            "recent_alerts": recent_alerts
        }))
        .into_response(),
        Ok(Err(e)) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn post_pause_device(State(st): State<AppState>, AxumPath(mac): AxumPath<String>) -> Response {
    let m = mac.to_lowercase();
    if let Err(e) = validate_mac(&m) {
        return err_resp(StatusCode::BAD_REQUEST, e);
    }
    let _guard = st.apply_lock.lock().await;
    let mut cfg = match FwConfig::load(&st.config_path) {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    if !cfg.paused_macs.iter().any(|x| x.to_lowercase() == m) {
        cfg.paused_macs.push(m.clone());
    }
    if let Err(e) = cfg.save(&st.config_path) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    if let Err(e) = apply_nft_and_save_good(&st, &cfg, false).await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    record_mutation(&st, "pause_device", &m, "paused via REST API").await;
    Json(serde_json::json!({ "paused_mac": m })).into_response()
}

async fn delete_pause_device(
    State(st): State<AppState>,
    AxumPath(mac): AxumPath<String>,
) -> Response {
    let m = mac.to_lowercase();
    let _guard = st.apply_lock.lock().await;
    let mut cfg = match FwConfig::load(&st.config_path) {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let before = cfg.paused_macs.len();
    cfg.paused_macs.retain(|x| x.to_lowercase() != m);
    if cfg.paused_macs.len() == before {
        return err_resp(StatusCode::NOT_FOUND, format!("MAC '{}' is not paused", m));
    }
    if let Err(e) = cfg.save(&st.config_path) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    if let Err(e) = apply_nft_and_save_good(&st, &cfg, false).await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    record_mutation(&st, "unpause_device", &m, "unpaused via REST API").await;
    Json(serde_json::json!({ "unpaused_mac": m })).into_response()
}

#[derive(Deserialize)]
struct LimitQuery {
    limit: Option<usize>,
}

async fn get_flows(State(st): State<AppState>, Query(q): Query<LimitQuery>) -> Response {
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    let store = Arc::clone(&st.store);
    match tokio::task::spawn_blocking(move || store.list_flows(limit)).await {
        Ok(Ok(rows)) => Json(rows).into_response(),
        Ok(Err(e)) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn get_dns_queries(State(st): State<AppState>, Query(q): Query<LimitQuery>) -> Response {
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    let store = Arc::clone(&st.store);
    match tokio::task::spawn_blocking(move || store.list_dns_queries(limit)).await {
        Ok(Ok(rows)) => Json(rows).into_response(),
        Ok(Err(e)) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Serialize, Deserialize)]
struct LocalHostEntry {
    domain: String,
    ip: String,
}

#[derive(Serialize)]
struct LocalHostsResp {
    local_domain: String,
    hosts: Vec<LocalHostEntry>,
}

async fn get_dns_hosts(State(st): State<AppState>) -> Response {
    match FwConfig::load(&st.config_path) {
        Ok(cfg) => Json(LocalHostsResp {
            local_domain: cfg.dhcp.local_domain,
            hosts: cfg
                .local_hosts
                .into_iter()
                .map(|(domain, ip)| LocalHostEntry { domain, ip })
                .collect(),
        })
        .into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn post_dns_host(State(st): State<AppState>, Json(req): Json<LocalHostEntry>) -> Response {
    let domain = req.domain.trim().to_lowercase();
    let ip = req.ip.trim().to_string();
    if let Err(e) = validate_domain(&domain) {
        return err_resp(StatusCode::BAD_REQUEST, e);
    }
    if let Err(e) = validate_ipv4(&ip) {
        return err_resp(StatusCode::BAD_REQUEST, e);
    }
    let _guard = st.apply_lock.lock().await;
    let mut cfg = match FwConfig::load(&st.config_path) {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    if let Some(existing) = cfg
        .local_hosts
        .iter_mut()
        .find(|(d, _)| d.to_lowercase() == domain)
    {
        existing.1 = ip.clone();
    } else {
        cfg.local_hosts.push((domain.clone(), ip.clone()));
    }
    if let Err(e) = cfg.save(&st.config_path) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    if let Err(e) = apply_nft_and_save_good(&st, &cfg, true).await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    record_mutation(&st, "set_dns_host", &domain, &format!("-> {}", ip)).await;
    (
        StatusCode::CREATED,
        Json(LocalHostEntry { domain, ip }),
    )
        .into_response()
}

async fn delete_dns_host(
    State(st): State<AppState>,
    AxumPath(domain): AxumPath<String>,
) -> Response {
    let d = domain.to_lowercase();
    let _guard = st.apply_lock.lock().await;
    let mut cfg = match FwConfig::load(&st.config_path) {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let before = cfg.local_hosts.len();
    cfg.local_hosts.retain(|(host, _)| host.to_lowercase() != d);
    if cfg.local_hosts.len() == before {
        return err_resp(StatusCode::NOT_FOUND, format!("local DNS host '{}' not found", d));
    }
    if let Err(e) = cfg.save(&st.config_path) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    if let Err(e) = apply_nft_and_save_good(&st, &cfg, true).await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    record_mutation(&st, "delete_dns_host", &d, "removed internal DNS record").await;
    Json(serde_json::json!({ "deleted_host": d })).into_response()
}

async fn get_alerts(State(st): State<AppState>, Query(q): Query<LimitQuery>) -> Response {
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    let store = Arc::clone(&st.store);
    match tokio::task::spawn_blocking(move || store.list_alerts(limit)).await {
        Ok(Ok(rows)) => Json(rows).into_response(),
        Ok(Err(e)) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn get_ids_status(State(st): State<AppState>) -> Response {
    match st.engine.read() {
        Ok(eng) => Json(eng.stats()).into_response(),
        Err(_) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, "ids engine lock poisoned"),
    }
}

#[derive(Deserialize)]
struct IdsModeReq {
    mode: String,
}

async fn post_ids_mode(State(st): State<AppState>, Json(req): Json<IdsModeReq>) -> Response {
    let mode_str = req.mode.to_lowercase();
    if !matches!(mode_str.as_str(), "alert" | "drop") {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "invalid mode (expected 'alert' or 'drop')",
        );
    }
    let mode = IdsMode::from_str(&mode_str);
    if let Ok(mut eng) = st.engine.write() {
        eng.mode = mode;
    }
    let _guard = st.apply_lock.lock().await;
    if let Ok(mut cfg) = FwConfig::load(&st.config_path) {
        cfg.ids.mode = mode_str.clone();
        let _ = cfg.save(&st.config_path);
    }
    record_mutation(&st, "set_ids_mode", &mode_str, "updated IDS/IPS mode via REST API").await;
    Json(serde_json::json!({ "mode": mode_str })).into_response()
}

#[derive(Deserialize)]
struct FeedImportReq {
    format: String, // "ip" | "domain" | "ja4" | "suricata"
    content: String,
    #[serde(default)]
    apply: bool,
}

async fn post_feeds_import(State(st): State<AppState>, Json(req): Json<FeedImportReq>) -> Response {
    let fmt = req.format.to_lowercase();
    match fmt.as_str() {
        "ip" => {
            let ips = feeds::parse_ip_feed(&req.content);
            let imported = ips.len();
            let _guard = st.apply_lock.lock().await;
            let mut cfg = match FwConfig::load(&st.config_path) {
                Ok(c) => c,
                Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
            };
            let existing: HashSet<String> = cfg.blocked_ips.iter().cloned().collect();
            for ip in ips {
                if !existing.contains(&ip) {
                    cfg.blocked_ips.push(ip);
                }
            }
            if let Err(e) = cfg.save(&st.config_path) {
                return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
            }
            if req.apply {
                if let Err(e) = apply_nft_and_save_good(&st, &cfg, false).await {
                    return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
                }
            }
            record_mutation(&st, "import_feed", "ip", &format!("{} entries", imported)).await;
            Json(serde_json::json!({ "format": "ip", "imported": imported })).into_response()
        }
        "domain" => {
            let doms = feeds::parse_domain_feed(&req.content);
            let imported = doms.len();
            if let Ok(mut eng) = st.engine.write() {
                for d in &doms {
                    eng.blocked_domains.insert(d.clone());
                }
            }
            let _guard = st.apply_lock.lock().await;
            let mut cfg = match FwConfig::load(&st.config_path) {
                Ok(c) => c,
                Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
            };
            let existing: HashSet<String> =
                cfg.blocked_domains.iter().map(|d| d.to_lowercase()).collect();
            for d in doms {
                if !existing.contains(&d) {
                    cfg.blocked_domains.push(d);
                }
            }
            if let Err(e) = cfg.save(&st.config_path) {
                return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
            }
            if req.apply {
                if let Err(e) = apply_nft_and_save_good(&st, &cfg, true).await {
                    return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
                }
            }
            record_mutation(&st, "import_feed", "domain", &format!("{} entries", imported)).await;
            Json(serde_json::json!({ "format": "domain", "imported": imported })).into_response()
        }
        "ja4" => {
            let ja4s = feeds::parse_ja4_feed(&req.content);
            let imported = ja4s.len();
            if imported > 0 {
                let _ = crate::rule_store::append_ja4_rules(&st.state_dir, &req.content);
            }
            if let Ok(mut eng) = st.engine.write() {
                for (h, label) in ja4s {
                    eng.ja4_blocklist.insert(h, label);
                }
            }
            record_mutation(&st, "import_feed", "ja4", &format!("{} hashes", imported)).await;
            Json(serde_json::json!({ "format": "ja4", "imported": imported })).into_response()
        }
        "suricata" => {
            let parsed = feeds::parse_suricata_subset(&req.content);
            let imported = parsed.rules.len();
            let skipped = parsed.skipped_unsupported;
            if imported > 0 {
                let _ = crate::rule_store::append_feed_suricata(&st.state_dir, &req.content);
            }
            if let Ok(mut eng) = st.engine.write() {
                eng.suricata_rules.extend(parsed.rules);
            }
            record_mutation(
                &st,
                "import_feed",
                "suricata",
                &format!("{} rules ({} skipped)", imported, skipped),
            )
            .await;
            Json(serde_json::json!({
                "format": "suricata",
                "imported": imported,
                "skipped_unsupported": skipped
            }))
            .into_response()
        }
        _ => err_resp(
            StatusCode::BAD_REQUEST,
            "invalid feed format (expected ip, domain, ja4, or suricata)",
        ),
    }
}

async fn get_ids_rules(State(st): State<AppState>) -> Response {
    let dir = st.state_dir.clone();
    match tokio::task::spawn_blocking(move || crate::rule_store::read_rules_inventory(&dir)).await {
        Ok(Ok(inv)) => Json(inv).into_response(),
        Ok(Err(e)) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
struct CustomRulesReq {
    content: String,
}

async fn post_ids_custom_rules(
    State(st): State<AppState>,
    Json(req): Json<CustomRulesReq>,
) -> Response {
    let dir = st.state_dir.clone();
    let content = req.content;
    let saved = match tokio::task::spawn_blocking(move || {
        crate::rule_store::save_custom_rules(&dir, &content)
    })
    .await
    {
        Ok(Ok(res)) => res,
        Ok(Err(e)) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    let reloaded = if let Ok(mut eng) = st.engine.write() {
        crate::rule_store::reload_engine_from_disk(&st.state_dir, &mut eng)
    } else {
        Err("engine lock poisoned".into())
    };
    let (total_suricata, total_ja4) = match reloaded {
        Ok(counts) => counts,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    record_mutation(
        &st,
        "update_custom_rules",
        "custom.rules",
        &format!("{} active ({} skipped)", saved.0, saved.1),
    )
    .await;
    Json(serde_json::json!({
        "saved": saved.0,
        "skipped_unsupported": saved.1,
        "total_suricata": total_suricata,
        "total_ja4": total_ja4
    }))
    .into_response()
}

#[derive(Deserialize)]
struct FeedSyncReq {
    source: String,
}

async fn post_feeds_sync(State(st): State<AppState>, Json(req): Json<FeedSyncReq>) -> Response {
    let source = req.source.trim().to_lowercase();
    let fetched = match tokio::task::spawn_blocking(move || crate::rule_store::fetch_ip_feed(&source)).await {
        Ok(Ok(res)) => res,
        Ok(Err(e)) => return err_resp(StatusCode::BAD_GATEWAY, e),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let (label, ips) = fetched;
    let fetched_count = ips.len();

    let _guard = st.apply_lock.lock().await;
    let mut cfg = match FwConfig::load(&st.config_path) {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let existing: HashSet<String> = cfg.blocked_ips.iter().cloned().collect();
    let mut added = 0usize;
    for ip in ips {
        if !existing.contains(&ip) {
            cfg.blocked_ips.push(ip);
            added += 1;
        }
    }
    if let Err(e) = cfg.save(&st.config_path) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    if let Err(e) = apply_nft_and_save_good(&st, &cfg, false).await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    record_mutation(
        &st,
        "sync_feed",
        &label,
        &format!("{} fetched, {} newly added ({} total blocked IPs)", fetched_count, added, cfg.blocked_ips.len()),
    )
    .await;
    Json(serde_json::json!({
        "source": label,
        "fetched": fetched_count,
        "added": added,
        "total_blocked_ips": cfg.blocked_ips.len()
    }))
    .into_response()
}

async fn get_sqm(State(st): State<AppState>) -> Response {
    let cfg = match FwConfig::load(&st.config_path) {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let status = tokio::task::spawn_blocking(move || shaper::read_status(&cfg))
        .await
        .unwrap_or_else(|_| shaper::SqmStatus {
            enabled: false,
            wan: String::new(),
            ifb_dev: String::new(),
            download_mbps: 0,
            upload_mbps: 0,
            overhead: String::new(),
            egress_qdisc: String::new(),
            ingress_qdisc: String::new(),
        });
    Json(status).into_response()
}

#[derive(Deserialize)]
struct SqmReq {
    enabled: bool,
    download_mbps: u32,
    upload_mbps: u32,
    overhead: Option<String>,
}

async fn post_sqm(State(st): State<AppState>, Json(req): Json<SqmReq>) -> Response {
    let _guard = st.apply_lock.lock().await;
    let mut cfg = match FwConfig::load(&st.config_path) {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    cfg.sqm.enabled = req.enabled;
    cfg.sqm.download_mbps = req.download_mbps;
    cfg.sqm.upload_mbps = req.upload_mbps;
    if let Some(ov) = req.overhead {
        cfg.sqm.overhead = ov.to_lowercase();
    }
    if let Err(e) = cfg.validate() {
        return err_resp(StatusCode::BAD_REQUEST, e);
    }
    if let Err(e) = cfg.save(&st.config_path) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    if !st.dry_run {
        let cfg_clone = cfg.clone();
        match tokio::task::spawn_blocking(move || shaper::apply_sqm(&cfg_clone)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
            Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        }
    }
    record_mutation(
        &st,
        "update_sqm",
        if cfg.sqm.enabled { "enabled" } else { "disabled" },
        &format!(
            "{}mbit/{}mbit ({})",
            cfg.sqm.download_mbps, cfg.sqm.upload_mbps, cfg.sqm.overhead
        ),
    )
    .await;
    Json(serde_json::json!({
        "enabled": cfg.sqm.enabled,
        "download_mbps": cfg.sqm.download_mbps,
        "upload_mbps": cfg.sqm.upload_mbps,
        "overhead": cfg.sqm.overhead
    }))
    .into_response()
}

#[derive(Deserialize)]
struct InternetBlockUpdateReq {
    block_now: Option<bool>,
    timezone: Option<String>,
    exempt_macs: Option<Vec<String>>,
    /// 0 clears snooze; >0 sets allow_until_unix = now + snooze_minutes*60 (and disables block_now).
    snooze_minutes: Option<u32>,
}

#[derive(Deserialize)]
struct ExemptMacReq {
    mac: String,
}

#[derive(Deserialize)]
struct ScheduleUpsertReq {
    #[serde(default)]
    id: String,
    name: String,
    #[serde(default = "default_sched_enabled")]
    enabled: bool,
    #[serde(default)]
    days: Vec<String>,
    start: String,
    end: String,
    #[serde(default)]
    exempt_macs: Vec<String>,
}

fn default_sched_enabled() -> bool {
    true
}

fn slugify_schedule_id(name: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in name.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= 36 {
            break;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        format!("sched-{}", now_unix())
    } else {
        trimmed
    }
}

fn internet_block_response(cfg: &FwConfig) -> serde_json::Value {
    let effective = scheduler::evaluate_now(&cfg.internet_block);
    serde_json::json!({
        "config": cfg.internet_block,
        "effective": effective,
    })
}

async fn get_internet_block(State(st): State<AppState>) -> Response {
    match FwConfig::load(&st.config_path) {
        Ok(cfg) => Json(internet_block_response(&cfg)).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn put_internet_block(
    State(st): State<AppState>,
    Json(req): Json<InternetBlockUpdateReq>,
) -> Response {
    let _guard = st.apply_lock.lock().await;
    let mut cfg = match FwConfig::load(&st.config_path) {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let mut summary_parts: Vec<String> = Vec::new();
    if let Some(block_now) = req.block_now {
        cfg.internet_block.block_now = block_now;
        if block_now {
            cfg.internet_block.allow_until_unix = None;
        }
        summary_parts.push(format!("block_now={}", block_now));
    }
    if let Some(tz_raw) = req.timezone {
        let tz = tz_raw.trim().to_string();
        if tz.is_empty() {
            cfg.internet_block.timezone = None;
            summary_parts.push("timezone=system".into());
        } else {
            if let Err(e) = validate_timezone(&tz) {
                return err_resp(StatusCode::BAD_REQUEST, e);
            }
            cfg.internet_block.timezone = Some(tz.clone());
            summary_parts.push(format!("timezone={}", tz));
        }
    }
    if let Some(macs) = req.exempt_macs {
        let mut norm = Vec::new();
        let mut seen = HashSet::new();
        for m in macs {
            let clean = m.trim().to_ascii_lowercase();
            if clean.is_empty() {
                continue;
            }
            if let Err(e) = validate_mac(&clean) {
                return err_resp(StatusCode::BAD_REQUEST, e);
            }
            if seen.insert(clean.clone()) {
                norm.push(clean);
            }
        }
        summary_parts.push(format!("exempt_macs={}", norm.len()));
        cfg.internet_block.exempt_macs = norm;
    }
    if let Some(mins) = req.snooze_minutes {
        if mins == 0 {
            cfg.internet_block.allow_until_unix = None;
            summary_parts.push("snooze=cleared".into());
        } else {
            let clamped = mins.min(24 * 60);
            let until = now_unix() + (clamped as u64) * 60;
            cfg.internet_block.block_now = false;
            cfg.internet_block.allow_until_unix = Some(until);
            summary_parts.push(format!("snooze={}m", clamped));
        }
    }

    if let Err(e) = cfg.validate() {
        return err_resp(StatusCode::BAD_REQUEST, e);
    }
    if let Err(e) = cfg.save(&st.config_path) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    if let Err(e) = apply_nft_and_save_good(&st, &cfg, false).await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    record_mutation(
        &st,
        "internet_block_config",
        "wan",
        &summary_parts.join(", "),
    )
    .await;
    Json(internet_block_response(&cfg)).into_response()
}

async fn post_internet_block_exempt(
    State(st): State<AppState>,
    Json(req): Json<ExemptMacReq>,
) -> Response {
    let m = req.mac.trim().to_ascii_lowercase();
    if let Err(e) = validate_mac(&m) {
        return err_resp(StatusCode::BAD_REQUEST, e);
    }
    let _guard = st.apply_lock.lock().await;
    let mut cfg = match FwConfig::load(&st.config_path) {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    if !cfg
        .internet_block
        .exempt_macs
        .iter()
        .any(|x| x.eq_ignore_ascii_case(&m))
    {
        cfg.internet_block.exempt_macs.push(m.clone());
    }
    if let Err(e) = cfg.save(&st.config_path) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    if let Err(e) = apply_nft_and_save_good(&st, &cfg, false).await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    record_mutation(
        &st,
        "internet_block_exempt_add",
        &m,
        "added device to internet-block exclusion list",
    )
    .await;
    (StatusCode::CREATED, Json(internet_block_response(&cfg))).into_response()
}

async fn delete_internet_block_exempt(
    State(st): State<AppState>,
    AxumPath(mac): AxumPath<String>,
) -> Response {
    let m = mac.trim().to_ascii_lowercase();
    let _guard = st.apply_lock.lock().await;
    let mut cfg = match FwConfig::load(&st.config_path) {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let before = cfg.internet_block.exempt_macs.len();
    cfg.internet_block
        .exempt_macs
        .retain(|x| !x.eq_ignore_ascii_case(&m));
    if cfg.internet_block.exempt_macs.len() == before {
        return err_resp(
            StatusCode::NOT_FOUND,
            format!("MAC '{}' is not in exempt_macs", m),
        );
    }
    if let Err(e) = cfg.save(&st.config_path) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    if let Err(e) = apply_nft_and_save_good(&st, &cfg, false).await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    record_mutation(
        &st,
        "internet_block_exempt_remove",
        &m,
        "removed device from internet-block exclusion list",
    )
    .await;
    Json(internet_block_response(&cfg)).into_response()
}

fn normalize_schedule_req(
    id: String,
    req: ScheduleUpsertReq,
) -> Result<InternetBlockSchedule, String> {
    validate_schedule_id(&id)?;
    let name = req.name.trim().to_string();
    if name.is_empty() || name.len() > 64 {
        return Err("schedule name must be 1..=64 characters".into());
    }
    let start = req.start.trim().to_string();
    let end = req.end.trim().to_string();
    validate_hhmm(&start)?;
    validate_hhmm(&end)?;
    let mut days = Vec::new();
    let mut seen_days = HashSet::new();
    for d in req.days {
        let dl = d.trim().to_ascii_lowercase();
        if dl.is_empty() {
            continue;
        }
        validate_weekday(&dl)?;
        if seen_days.insert(dl.clone()) {
            days.push(dl);
        }
    }
    let mut exempt = Vec::new();
    let mut seen_macs = HashSet::new();
    for mac in req.exempt_macs {
        let ml = mac.trim().to_ascii_lowercase();
        if ml.is_empty() {
            continue;
        }
        validate_mac(&ml)?;
        if seen_macs.insert(ml.clone()) {
            exempt.push(ml);
        }
    }
    Ok(InternetBlockSchedule {
        id,
        name,
        enabled: req.enabled,
        days,
        start,
        end,
        exempt_macs: exempt,
    })
}

async fn post_internet_block_schedule(
    State(st): State<AppState>,
    Json(req): Json<ScheduleUpsertReq>,
) -> Response {
    let _guard = st.apply_lock.lock().await;
    let mut cfg = match FwConfig::load(&st.config_path) {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let base_id = if req.id.trim().is_empty() {
        slugify_schedule_id(&req.name)
    } else {
        req.id.trim().to_ascii_lowercase()
    };
    let mut id = base_id.clone();
    let mut n = 2u32;
    while cfg
        .internet_block
        .schedules
        .iter()
        .any(|s| s.id.eq_ignore_ascii_case(&id))
    {
        if !req.id.trim().is_empty() {
            return err_resp(
                StatusCode::CONFLICT,
                format!("schedule id '{}' already exists", id),
            );
        }
        id = format!("{}-{}", base_id, n);
        n += 1;
    }

    let sched = match normalize_schedule_req(id.clone(), req) {
        Ok(s) => s,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e),
    };
    let detail = format!("{} ({}->{})", sched.name, sched.start, sched.end);
    cfg.internet_block.schedules.push(sched);
    if let Err(e) = cfg.save(&st.config_path) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    if let Err(e) = apply_nft_and_save_good(&st, &cfg, false).await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    record_mutation(&st, "internet_block_schedule_add", &id, &detail).await;
    (StatusCode::CREATED, Json(internet_block_response(&cfg))).into_response()
}

async fn put_internet_block_schedule(
    State(st): State<AppState>,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<ScheduleUpsertReq>,
) -> Response {
    let id_norm = id.trim().to_ascii_lowercase();
    let sched = match normalize_schedule_req(id_norm.clone(), req) {
        Ok(s) => s,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e),
    };
    let _guard = st.apply_lock.lock().await;
    let mut cfg = match FwConfig::load(&st.config_path) {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let Some(slot) = cfg
        .internet_block
        .schedules
        .iter_mut()
        .find(|s| s.id.eq_ignore_ascii_case(&id_norm))
    else {
        return err_resp(StatusCode::NOT_FOUND, format!("schedule '{}' not found", id_norm));
    };
    let detail = format!(
        "{} enabled={} ({}->{})",
        sched.name, sched.enabled, sched.start, sched.end
    );
    *slot = sched;
    if let Err(e) = cfg.save(&st.config_path) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    if let Err(e) = apply_nft_and_save_good(&st, &cfg, false).await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    record_mutation(&st, "internet_block_schedule_update", &id_norm, &detail).await;
    Json(internet_block_response(&cfg)).into_response()
}

async fn delete_internet_block_schedule(
    State(st): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let id_norm = id.trim().to_ascii_lowercase();
    let _guard = st.apply_lock.lock().await;
    let mut cfg = match FwConfig::load(&st.config_path) {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let before = cfg.internet_block.schedules.len();
    cfg.internet_block
        .schedules
        .retain(|s| !s.id.eq_ignore_ascii_case(&id_norm));
    if cfg.internet_block.schedules.len() == before {
        return err_resp(StatusCode::NOT_FOUND, format!("schedule '{}' not found", id_norm));
    }
    if let Err(e) = cfg.save(&st.config_path) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    if let Err(e) = apply_nft_and_save_good(&st, &cfg, false).await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    record_mutation(
        &st,
        "internet_block_schedule_delete",
        &id_norm,
        "deleted schedule",
    )
    .await;
    Json(internet_block_response(&cfg)).into_response()
}

async fn get_audit(State(st): State<AppState>, Query(q): Query<LimitQuery>) -> Response {
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    let store = Arc::clone(&st.store);
    match tokio::task::spawn_blocking(move || store.list_audit_log(limit)).await {
        Ok(Ok(rows)) => Json(rows).into_response(),
        Ok(Err(e)) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize, Default)]
struct ApplyReq {
    rollback_secs: Option<u64>,
    skip_dns: Option<bool>,
}

async fn post_firewall_apply(
    State(st): State<AppState>,
    body: Option<Json<ApplyReq>>,
) -> Response {
    let req = body.map(|b| b.0).unwrap_or_default();
    let rollback_secs = req.rollback_secs.unwrap_or(60);
    let skip_dns = req.skip_dns.unwrap_or(false);

    let _guard = st.apply_lock.lock().await;
    let cfg = match FwConfig::load(&st.config_path) {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    if st.dry_run {
        if let Err(e) = nft::render_ruleset(&cfg) {
            return err_resp(StatusCode::BAD_REQUEST, e);
        }
        let _ = st.events_tx.send(WsEvent::FirewallApplied {
            rollback_token: None,
        });
        return Json(serde_json::json!({ "applied": true, "dry_run": true })).into_response();
    }

    let last_good = nft::last_good_config_path(&st.state_dir);
    let cfg_clone = cfg.clone();
    let state_dir = st.state_dir.clone();
    let res = tokio::task::spawn_blocking(move || {
        let ruleset = nft::render_ruleset(&cfg_clone)?;
        nft::apply_ruleset(&ruleset, &state_dir)?;
        if !skip_dns {
            dns::apply_dnsmasq(&cfg_clone, &state_dir)?;
        }
        Ok::<(), String>(())
    })
    .await;

    match res {
        Ok(Ok(())) => {
            let eff = scheduler::evaluate_now(&cfg.internet_block);
            scheduler::set_applied_state(&st.scheduler_state, &eff);
        }
        Ok(Err(e)) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }

    let pending = if rollback_secs > 0 && last_good.exists() {
        match nft::arm_rollback_watchdog(&st.config_path, &st.state_dir, rollback_secs) {
            Ok(p) => Some(p),
            Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
        }
    } else {
        let _ = cfg.save(&last_good);
        let _ = nft::clear_pending_rollback(&st.state_dir);
        None
    };

    let token = pending.as_ref().map(|p| p.token.clone());
    let _ = st.events_tx.send(WsEvent::FirewallApplied {
        rollback_token: token.clone(),
    });
    record_mutation(&st, "firewall_apply", "ruleset", "applied via REST API").await;
    Json(serde_json::json!({ "applied": true, "pending_rollback": pending })).into_response()
}

async fn post_firewall_confirm(State(st): State<AppState>) -> Response {
    let _guard = st.apply_lock.lock().await;
    let cfg = match FwConfig::load(&st.config_path) {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let cleared = match nft::clear_pending_rollback(&st.state_dir) {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    if let Err(e) = cfg.save(&nft::last_good_config_path(&st.state_dir)) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    record_mutation(&st, "firewall_confirm", "ruleset", "confirmed via REST API").await;
    Json(serde_json::json!({ "confirmed": true, "watchdog_disarmed": cleared })).into_response()
}

async fn post_firewall_rollback(State(st): State<AppState>) -> Response {
    let _guard = st.apply_lock.lock().await;
    let last_good = nft::last_good_config_path(&st.state_dir);
    if !last_good.exists() {
        return err_resp(StatusCode::NOT_FOUND, "no last_good snapshot available");
    }
    let prev = match FwConfig::load(&last_good) {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    if !st.dry_run {
        let prev_clone = prev.clone();
        let state_dir = st.state_dir.clone();
        let res = tokio::task::spawn_blocking(move || {
            let ruleset = nft::render_ruleset(&prev_clone)?;
            nft::apply_ruleset(&ruleset, &state_dir)?;
            dns::apply_dnsmasq(&prev_clone, &state_dir)
        })
        .await;
        match res {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
            Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        }
    }
    let _ = prev.save(&st.config_path);
    let _ = nft::clear_pending_rollback(&st.state_dir);
    let eff = scheduler::evaluate_now(&prev.internet_block);
    scheduler::set_applied_state(&st.scheduler_state, &eff);
    record_mutation(&st, "firewall_rollback", "ruleset", "rolled back via REST API").await;
    Json(serde_json::json!({ "rolled_back": true })).into_response()
}

async fn record_mutation(st: &AppState, action: &str, target: &str, detail: &str) {
    st.writer
        .send(StoreEvent::RecordAudit(NewAudit {
            ts: now_unix(),
            actor: "api".into(),
            action: action.into(),
            target: target.into(),
            detail: detail.into(),
        }))
        .await;
    let _ = st.events_tx.send(WsEvent::RuleChanged {
        action: action.into(),
        target: target.into(),
    });
}

#[derive(Deserialize, Default)]
struct WsQuery {
    topics: Option<String>,
}

async fn ws_events(
    ws: WebSocketUpgrade,
    Query(q): Query<WsQuery>,
    State(st): State<AppState>,
) -> impl IntoResponse {
    let topics: Option<HashSet<String>> = q.topics.map(|s| {
        s.split(',')
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|t| !t.is_empty())
            .collect()
    });
    let initial_telemetry = if topics.as_ref().map_or(true, |set| set.contains("telemetry")) {
        let snap = st.telemetry.snapshot_with_history().latest;
        if snap.ts > 0 { Some(snap) } else { None }
    } else {
        None
    };
    let rx = st.events_tx.subscribe();
    ws.on_upgrade(move |socket| handle_ws(socket, rx, topics, initial_telemetry))
}

async fn handle_ws(
    mut socket: WebSocket,
    mut rx: broadcast::Receiver<WsEvent>,
    topics: Option<HashSet<String>>,
    initial_telemetry: Option<TelemetrySnapshot>,
) {
    if let Some(snap) = initial_telemetry {
        if let Ok(json) = serde_json::to_string(&WsEvent::Telemetry(snap)) {
            if socket.send(Message::Text(json)).await.is_err() {
                return;
            }
        }
    }
    loop {
        match rx.recv().await {
            Ok(ev) => {
                if let Some(ref set) = topics {
                    if !set.contains(ev.topic()) {
                        continue;
                    }
                }
                if let Ok(json) = serde_json::to_string(&ev) {
                    if socket.send(Message::Text(json)).await.is_err() {
                        break;
                    }
                }
            }
            Err(broadcast::error::RecvError::Lagged(_)) => {
                // Skip lagged burst frames instead of disconnecting the live client.
                continue;
            }
            Err(broadcast::error::RecvError::Closed) => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Method, Request};
    use http_body_util::BodyExt;
    use std::time::Duration;
    use tower::ServiceExt;

    async fn test_app() -> (Router, AppState, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "nulkast-fw-api-test-{}-{}",
            now_unix(),
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.toml");
        FwConfig::default().save(&cfg_path).unwrap();

        let store = Arc::new(Store::open_in_memory().unwrap());
        let writer = StoreWriter::spawn(Arc::clone(&store), Duration::from_secs(60), 7);
        let engine = Arc::new(std::sync::RwLock::new(crate::inspect::RuleEngine::new(
            true,
            IdsMode::Alert,
            1,
            true,
            12,
            vec![],
        )));
        let (events_tx, _) = broadcast::channel(64);
        let state = AppState {
            config_path: cfg_path,
            state_dir: dir.clone(),
            store,
            writer,
            engine,
            telemetry: Arc::new(TelemetryHub::new()),
            ap_state: crate::ap::new_shared_ap_state(),
            device_rates: crate::collector::new_shared_device_rates(),
            scheduler_state: crate::scheduler::new_shared_scheduler_state(),
            events_tx,
            apply_lock: Arc::new(Mutex::new(())),
            dry_run: true,
        };
        let router = build_router(state.clone());
        (router, state, dir)
    }

    async fn json_body(resp: Response) -> serde_json::Value {
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn rest_api_crud_and_validation_contracts() {
        let (app, state, dir) = test_app().await;

        // 1. Health, telemetry & modular multi-page UI routes
        let resp = app
            .clone()
            .oneshot(Request::builder().uri("/api/v1/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(json_body(resp).await["status"], "ok");

        let tel = app
            .clone()
            .oneshot(Request::builder().uri("/api/v1/telemetry").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(tel.status(), StatusCode::OK);

        let peers = app
            .clone()
            .oneshot(Request::builder().uri("/api/v1/network/peers").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(peers.status(), StatusCode::OK);

        let ids_rules = app
            .clone()
            .oneshot(Request::builder().uri("/api/v1/ids/rules").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(ids_rules.status(), StatusCode::OK);

        for route in [
            "/",
            "/traffic",
            "/dns",
            "/ids",
            "/devices",
            "/schedule",
            "/rules",
            "/sqm",
            "/audit",
            "/static/css/tokens.css",
            "/static/js/core/api.js",
            "/static/js/core/ws.js",
            "/static/js/core/theme.js",
            "/static/js/pages/traffic.js",
            "/static/js/pages/schedule.js",
        ] {
            let ui = app
                .clone()
                .oneshot(Request::builder().uri(route).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(ui.status(), StatusCode::OK, "route {} failed", route);
        }

        // 2. Reject invalid IP (400 Bad Request)
        let bad = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/rules/ips")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"ip":"not-an-ip; rm -rf /"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);

        // 3. Block & unblock CIDR via REST
        let created = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/rules/ips")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"ip":"203.0.113.0/24"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(created.status(), StatusCode::CREATED);

        let rules = app
            .clone()
            .oneshot(Request::builder().uri("/api/v1/rules").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(json_body(rules).await["blocked_ips"][0], "203.0.113.0/24");

        let deleted = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri("/api/v1/rules/ips/203.0.113.0/24")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(deleted.status(), StatusCode::OK);

        // 4. Block domain + pause device + audit trail
        let dom = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/rules/domains")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"domain":"ads.bad.test"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dom.status(), StatusCode::CREATED);

        let pause = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/devices/02:42:ac:11:00:02/pause")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(pause.status(), StatusCode::OK);

        state.writer.flush().await;
        let audit = app
            .clone()
            .oneshot(Request::builder().uri("/api/v1/audit?limit=10").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(audit.status(), StatusCode::OK);
        let audit_json = json_body(audit).await;
        assert!(audit_json.as_array().unwrap().len() >= 4);

        // 5. Internet block settings, exempt devices, schedule CRUD & snooze
        let ib_get = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/internet-block")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ib_get.status(), StatusCode::OK);
        assert_eq!(json_body(ib_get).await["effective"]["active"], false);

        // Add exempt device
        let ex_add = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/internet-block/exempt")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"mac":"AA:BB:CC:DD:EE:FF"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ex_add.status(), StatusCode::CREATED);
        assert_eq!(
            json_body(ex_add).await["config"]["exempt_macs"][0],
            "aa:bb:cc:dd:ee:ff"
        );

        // Enable manual block_now
        let ib_on = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/api/v1/internet-block")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"block_now":true}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ib_on.status(), StatusCode::OK);
        let ib_on_body = json_body(ib_on).await;
        assert_eq!(ib_on_body["effective"]["active"], true);
        assert_eq!(ib_on_body["effective"]["reason"], "manual");
        assert_eq!(
            ib_on_body["effective"]["exempt_macs"][0],
            "aa:bb:cc:dd:ee:ff"
        );

        // Create schedule (and reject invalid HH:MM)
        let bad_sched = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/internet-block/schedules")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"name":"Bad","days":["mon"],"start":"25:00","end":"06:00"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_sched.status(), StatusCode::BAD_REQUEST);

        let sched_add = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/internet-block/schedules")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"name":"Kids Bedtime","days":["sun","mon","tue","wed","thu"],"start":"22:00","end":"06:30","exempt_macs":["11:22:33:44:55:66"]}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sched_add.status(), StatusCode::CREATED);
        let sched_body = json_body(sched_add).await;
        assert_eq!(sched_body["config"]["schedules"][0]["id"], "kids-bedtime");

        // Update schedule (disable it)
        let sched_upd = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/api/v1/internet-block/schedules/kids-bedtime")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"name":"Kids Bedtime","enabled":false,"days":["sun","mon"],"start":"22:00","end":"06:30"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sched_upd.status(), StatusCode::OK);
        assert_eq!(
            json_body(sched_upd).await["config"]["schedules"][0]["enabled"],
            false
        );

        // Snooze clears block_now and sets snoozed state
        let snooze = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/api/v1/internet-block")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"snooze_minutes":30}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(snooze.status(), StatusCode::OK);
        let snooze_body = json_body(snooze).await;
        assert_eq!(snooze_body["effective"]["active"], false);
        assert_eq!(snooze_body["effective"]["reason"], "snoozed");

        // Delete schedule & exempt MAC
        let sched_del = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri("/api/v1/internet-block/schedules/kids-bedtime")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sched_del.status(), StatusCode::OK);

        let ex_del = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri("/api/v1/internet-block/exempt/aa:bb:cc:dd:ee:ff")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ex_del.status(), StatusCode::OK);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
