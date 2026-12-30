use clap::{Parser, Subcommand};
use nulkast_fw::api::{build_router, AppState};
use nulkast_fw::collector::spawn_collectors;
use nulkast_fw::config::{
    validate_domain, validate_ipv4_or_cidr, validate_mac, FwConfig,
};
use nulkast_fw::dns;
use nulkast_fw::inspect::{nfqueue::spawn_nfqueue_workers, IdsMode, RuleEngine};
use nulkast_fw::nft;
use nulkast_fw::shaper;
use nulkast_fw::store::{Store, StoreWriter};
use nulkast_fw::telemetry::{spawn_telemetry, TelemetryHub};
use serde::Serialize;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::Arc;
use std::time::Duration;

#[derive(Parser)]
#[command(name = "nulkast-fw", version, about = "Lean Debian Linux firewall & IDS/IPS core")]
struct Cli {
    /// Path to nulkast-fw TOML config file
    #[arg(long, default_value = "/etc/nulkast-fw/config.toml")]
    config: PathBuf,

    /// Directory for active rulesets, snapshots, and leases
    #[arg(long, default_value = "/var/lib/nulkast-fw")]
    state_dir: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Create a default configuration file
    Init {
        #[arg(long, default_value = "eth0")]
        wan: String,
        #[arg(long, default_value = "eth1")]
        lan: String,
    },
    /// Show firewall status and active rule counts
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Print generated nftables or dnsmasq config without applying
    Render {
        #[arg(long)]
        dns: bool,
    },
    /// Validate and atomically apply nftables + dnsmasq (with dead-man rollback by default)
    Apply {
        #[arg(long, default_value_t = 60)]
        rollback_secs: u64,
        #[arg(long)]
        no_rollback: bool,
        #[arg(long)]
        skip_dns: bool,
    },
    /// Confirm pending apply and disarm dead-man rollback
    Confirm,
    /// Immediately revert to the last confirmed known-good snapshot
    Rollback {
        #[arg(long)]
        skip_dns: bool,
    },
    /// List DHCP device leases
    Devices {
        #[arg(long)]
        json: bool,
    },
    /// Add an IP or CIDR to blocked_ips and apply immediately
    BlockIp { ip: String },
    /// Remove an IP or CIDR from blocked_ips and apply immediately
    UnblockIp { ip: String },
    /// Add a domain to the DNS sinkhole and apply immediately
    BlockDomain { domain: String },
    /// Remove a domain from the DNS sinkhole and apply immediately
    UnblockDomain { domain: String },
    /// Pause internet access for a device MAC and apply immediately
    PauseDevice { mac: String },
    /// Unpause internet access for a device MAC and apply immediately
    UnpauseDevice { mac: String },
    /// Manage DOCSIS CAKE SQM traffic shaping (status, apply, disable)
    Sqm {
        #[arg(value_parser = ["status", "apply", "disable"])]
        action: String,
    },
    /// Manage global internet block, excluded devices, and schedules
    InternetBlock {
        #[command(subcommand)]
        action: InternetBlockAction,
    },
    /// Start async REST API, WebSocket hub, SQLite WAL collector & embedded Web UI
    Serve {
        #[arg(long, default_value = "0.0.0.0:8265")]
        bind: SocketAddr,
        #[arg(long, default_value_t = 7)]
        retention_days: u64,
        #[arg(long)]
        dry_run: bool,
    },
    /// Internal detached rollback watchdog
    #[command(hide = true)]
    Watchdog {
        #[arg(long)]
        seconds: u64,
        #[arg(long)]
        token: String,
    },
}

#[derive(Subcommand)]
enum InternetBlockAction {
    /// Show effective internet block state, excluded devices, and schedules
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Immediately block internet for all devices except excluded MACs
    On,
    /// Disable manual internet block (schedules still apply unless snoozed)
    Off,
    /// Exclude a device MAC from internet blocks
    ExemptAdd { mac: String },
    /// Remove a device MAC from internet-block exclusions
    ExemptRemove { mac: String },
}

#[derive(Serialize)]
struct StatusReport {
    config_path: String,
    wan: String,
    lan: Vec<String>,
    mgmt: Option<String>,
    blocked_ips: usize,
    blocked_domains: usize,
    paused_macs: usize,
    allowed_ports: usize,
    pending_rollback: Option<nft::PendingRollback>,
}

fn apply_all(
    cfg: &FwConfig,
    state_dir: &Path,
    skip_dns: bool,
) -> Result<(), String> {
    let ruleset = nft::render_ruleset(cfg)?;
    nft::apply_ruleset(&ruleset, state_dir)?;
    if !skip_dns {
        dns::apply_dnsmasq(cfg, state_dir)?;
    }
    Ok(())
}

fn save_last_good(cfg: &FwConfig, state_dir: &Path) -> Result<(), String> {
    cfg.save(&nft::last_good_config_path(state_dir))
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::Init { wan, lan } => {
            let mut cfg = FwConfig::default();
            cfg.interfaces.wan = wan;
            cfg.interfaces.lan = vec![lan];
            cfg.save(&cli.config)?;
            println!("Initialized config at {}", cli.config.display());
        }
        Commands::Status { json } => {
            let cfg = FwConfig::load(&cli.config)?;
            let report = StatusReport {
                config_path: cli.config.display().to_string(),
                wan: cfg.interfaces.wan,
                lan: cfg.interfaces.lan,
                mgmt: cfg.interfaces.mgmt,
                blocked_ips: cfg.blocked_ips.len(),
                blocked_domains: cfg.blocked_domains.len(),
                paused_macs: cfg.paused_macs.len(),
                allowed_ports: cfg.allowed_ports.len(),
                pending_rollback: nft::read_pending_rollback(&cli.state_dir),
            };
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!("NulKast-FW Status");
                println!("  WAN:             {}", report.wan);
                println!("  LAN:             {}", report.lan.join(", "));
                println!(
                    "  MGMT:            {}",
                    report.mgmt.as_deref().unwrap_or("-")
                );
                println!("  Blocked IPs:     {}", report.blocked_ips);
                println!("  Blocked Domains: {}", report.blocked_domains);
                println!("  Paused MACs:     {}", report.paused_macs);
                println!("  Allowed Ports:   {}", report.allowed_ports);
                if let Some(rb) = report.pending_rollback {
                    println!(
                        "  Pending Rollback: token={} (expires unix {})",
                        rb.token, rb.expires_at_unix
                    );
                }
            }
        }
        Commands::Render { dns: render_dns } => {
            let cfg = FwConfig::load(&cli.config)?;
            if render_dns {
                println!("{}", dns::render_dnsmasq_conf(&cfg, &cli.state_dir)?);
                println!("{}", dns::render_sinkhole_conf(&cfg)?);
            } else {
                println!("{}", nft::render_ruleset(&cfg)?);
            }
        }
        Commands::Apply {
            rollback_secs,
            no_rollback,
            skip_dns,
        } => {
            let cfg = FwConfig::load(&cli.config)?;
            let last_good = nft::last_good_config_path(&cli.state_dir);

            if no_rollback || rollback_secs == 0 || !last_good.exists() {
                apply_all(&cfg, &cli.state_dir, skip_dns)?;
                save_last_good(&cfg, &cli.state_dir)?;
                let _ = nft::clear_pending_rollback(&cli.state_dir);
                println!("Applied and committed (last_good updated).");
            } else {
                apply_all(&cfg, &cli.state_dir, skip_dns)?;
                let pending = nft::arm_rollback_watchdog(&cli.config, &cli.state_dir, rollback_secs)?;
                println!(
                    "Applied with {}s dead-man rollback (token {}). Run `nulkast-fw confirm` to keep.",
                    rollback_secs, pending.token
                );
            }
        }
        Commands::Confirm => {
            let cfg = FwConfig::load(&cli.config)?;
            let cleared = nft::clear_pending_rollback(&cli.state_dir)?;
            save_last_good(&cfg, &cli.state_dir)?;
            if cleared {
                println!("Confirmed! Rollback watchdog disarmed and last_good updated.");
            } else {
                println!("No pending rollback; last_good refreshed.");
            }
        }
        Commands::Rollback { skip_dns } => {
            let last_good = nft::last_good_config_path(&cli.state_dir);
            if !last_good.exists() {
                return Err(format!("no last_good snapshot found at {}", last_good.display()));
            }
            let prev = FwConfig::load(&last_good)?;
            apply_all(&prev, &cli.state_dir, skip_dns)?;
            prev.save(&cli.config)?;
            let _ = nft::clear_pending_rollback(&cli.state_dir);
            println!("Rolled back to last_good snapshot.");
        }
        Commands::Devices { json } => {
            let leases = dns::read_leases(&cli.state_dir);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&leases).map_err(|e| e.to_string())?
                );
            } else if leases.is_empty() {
                println!("No active DHCP leases.");
            } else {
                for l in leases {
                    println!("{:<15}  {:<17}  {}", l.ip, l.mac, l.hostname);
                }
            }
        }
        Commands::BlockIp { ip } => {
            validate_ipv4_or_cidr(&ip)?;
            let mut cfg = FwConfig::load(&cli.config)?;
            if !cfg.blocked_ips.contains(&ip) {
                cfg.blocked_ips.push(ip.clone());
            }
            cfg.save(&cli.config)?;
            apply_all(&cfg, &cli.state_dir, true)?;
            save_last_good(&cfg, &cli.state_dir)?;
            println!("Blocked IP {}", ip);
        }
        Commands::UnblockIp { ip } => {
            let mut cfg = FwConfig::load(&cli.config)?;
            cfg.blocked_ips.retain(|x| x != &ip);
            cfg.save(&cli.config)?;
            apply_all(&cfg, &cli.state_dir, true)?;
            save_last_good(&cfg, &cli.state_dir)?;
            println!("Unblocked IP {}", ip);
        }
        Commands::BlockDomain { domain } => {
            let d = domain.to_lowercase();
            validate_domain(&d)?;
            let mut cfg = FwConfig::load(&cli.config)?;
            if !cfg.blocked_domains.contains(&d) {
                cfg.blocked_domains.push(d.clone());
            }
            cfg.save(&cli.config)?;
            dns::apply_dnsmasq(&cfg, &cli.state_dir)?;
            save_last_good(&cfg, &cli.state_dir)?;
            println!("Sinkholed domain {}", d);
        }
        Commands::UnblockDomain { domain } => {
            let d = domain.to_lowercase();
            let mut cfg = FwConfig::load(&cli.config)?;
            cfg.blocked_domains.retain(|x| x != &d);
            cfg.save(&cli.config)?;
            dns::apply_dnsmasq(&cfg, &cli.state_dir)?;
            save_last_good(&cfg, &cli.state_dir)?;
            println!("Removed domain {} from sinkhole", d);
        }
        Commands::PauseDevice { mac } => {
            let m = mac.to_lowercase();
            validate_mac(&m)?;
            let mut cfg = FwConfig::load(&cli.config)?;
            if !cfg.paused_macs.contains(&m) {
                cfg.paused_macs.push(m.clone());
            }
            cfg.save(&cli.config)?;
            apply_all(&cfg, &cli.state_dir, true)?;
            save_last_good(&cfg, &cli.state_dir)?;
            println!("Paused device {}", m);
        }
        Commands::UnpauseDevice { mac } => {
            let m = mac.to_lowercase();
            let mut cfg = FwConfig::load(&cli.config)?;
            cfg.paused_macs.retain(|x| x != &m);
            cfg.save(&cli.config)?;
            apply_all(&cfg, &cli.state_dir, true)?;
            save_last_good(&cfg, &cli.state_dir)?;
            println!("Unpaused device {}", m);
        }
        Commands::Sqm { action } => {
            let cfg = FwConfig::load(&cli.config)?;
            match action.as_str() {
                "apply" => {
                    shaper::apply_sqm(&cfg)?;
                    println!(
                        "Applied CAKE SQM on {} ({}mbit down / {}mbit up, {})",
                        cfg.interfaces.wan,
                        cfg.sqm.download_mbps,
                        cfg.sqm.upload_mbps,
                        cfg.sqm.overhead
                    );
                }
                "disable" => {
                    shaper::disable_sqm(&cfg)?;
                    println!("Disabled SQM on {}", cfg.interfaces.wan);
                }
                _ => {
                    let st = shaper::read_status(&cfg);
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&st).map_err(|e| e.to_string())?
                    );
                }
            }
        }
        Commands::InternetBlock { action } => match action {
            InternetBlockAction::Status { json } => {
                let cfg = FwConfig::load(&cli.config)?;
                let eff = nulkast_fw::scheduler::evaluate_now(&cfg.internet_block);
                if json {
                    let payload = serde_json::json!({
                        "config": cfg.internet_block,
                        "effective": eff,
                    });
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?
                    );
                } else {
                    println!(
                        "Internet Block: {} ({})",
                        if eff.active { "ACTIVE" } else { "INACTIVE" },
                        eff.reason
                    );
                    println!("  Local Time:   {} {}", eff.local_time, eff.timezone);
                    println!(
                        "  Exempt MACs:  {}",
                        if eff.exempt_macs.is_empty() {
                            "(none)".to_string()
                        } else {
                            eff.exempt_macs.join(", ")
                        }
                    );
                    println!("  Schedules:    {}", cfg.internet_block.schedules.len());
                }
            }
            InternetBlockAction::On => {
                let mut cfg = FwConfig::load(&cli.config)?;
                cfg.internet_block.block_now = true;
                cfg.internet_block.allow_until_unix = None;
                cfg.save(&cli.config)?;
                apply_all(&cfg, &cli.state_dir, true)?;
                save_last_good(&cfg, &cli.state_dir)?;
                println!(
                    "Internet block ENABLED ({} excluded device(s)).",
                    cfg.internet_block.exempt_macs.len()
                );
            }
            InternetBlockAction::Off => {
                let mut cfg = FwConfig::load(&cli.config)?;
                cfg.internet_block.block_now = false;
                cfg.save(&cli.config)?;
                apply_all(&cfg, &cli.state_dir, true)?;
                save_last_good(&cfg, &cli.state_dir)?;
                println!("Manual internet block DISABLED.");
            }
            InternetBlockAction::ExemptAdd { mac } => {
                let m = mac.trim().to_ascii_lowercase();
                validate_mac(&m)?;
                let mut cfg = FwConfig::load(&cli.config)?;
                if !cfg
                    .internet_block
                    .exempt_macs
                    .iter()
                    .any(|x| x.eq_ignore_ascii_case(&m))
                {
                    cfg.internet_block.exempt_macs.push(m.clone());
                }
                cfg.save(&cli.config)?;
                apply_all(&cfg, &cli.state_dir, true)?;
                save_last_good(&cfg, &cli.state_dir)?;
                println!("Added {} to internet-block exclusions.", m);
            }
            InternetBlockAction::ExemptRemove { mac } => {
                let m = mac.trim().to_ascii_lowercase();
                let mut cfg = FwConfig::load(&cli.config)?;
                cfg.internet_block
                    .exempt_macs
                    .retain(|x| !x.eq_ignore_ascii_case(&m));
                cfg.save(&cli.config)?;
                apply_all(&cfg, &cli.state_dir, true)?;
                save_last_good(&cfg, &cli.state_dir)?;
                println!("Removed {} from internet-block exclusions.", m);
            }
        },
        Commands::Serve {
            bind,
            retention_days,
            dry_run,
        } => {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(|e| format!("failed to build tokio runtime: {}", e))?;

            rt.block_on(async move {
                let cfg = FwConfig::load(&cli.config)?;
                let db_path = cli.state_dir.join("nulkast.db");
                let store = Arc::new(Store::open(&db_path)?);
                let writer = StoreWriter::spawn(
                    Arc::clone(&store),
                    Duration::from_millis(1500),
                    retention_days,
                );
                let (events_tx, _) = tokio::sync::broadcast::channel(2048);
                let telemetry = Arc::new(TelemetryHub::new());
                let mut engine_inner = RuleEngine::new(
                    cfg.ids.enabled,
                    IdsMode::from_str(&cfg.ids.mode),
                    cfg.ids.queues,
                    cfg.ids.detect_dns_bypass,
                    cfg.ids.port_scan_threshold as usize,
                    cfg.blocked_domains.clone(),
                );
                if let Ok((suricata_cnt, ja4_cnt)) =
                    nulkast_fw::rule_store::reload_engine_from_disk(&cli.state_dir, &mut engine_inner)
                {
                    println!(
                        "Loaded persistent IDS rules: {} Suricata, {} JA4",
                        suricata_cnt, ja4_cnt
                    );
                }
                let engine = Arc::new(std::sync::RwLock::new(engine_inner));
                let device_rates = nulkast_fw::collector::new_shared_device_rates();

                if !dry_run {
                    spawn_telemetry(
                        cli.config.clone(),
                        Arc::clone(&telemetry),
                        events_tx.clone(),
                    );
                    spawn_collectors(
                        cli.config.clone(),
                        cli.state_dir.clone(),
                        writer.clone(),
                        events_tx.clone(),
                        Arc::clone(&device_rates),
                    );
                    if cfg.ids.enabled {
                        spawn_nfqueue_workers(
                            cfg.ids.queues,
                            Arc::clone(&engine),
                            writer.clone(),
                            events_tx.clone(),
                        );
                    }
                }

                let ap_state = nulkast_fw::ap::new_shared_ap_state();
                if !dry_run && cfg.ap.enabled {
                    nulkast_fw::ap::spawn_ap_poller(cfg.ap.clone(), Arc::clone(&ap_state));
                }

                let scheduler_state = nulkast_fw::scheduler::new_shared_scheduler_state();

                let state = AppState {
                    config_path: cli.config.clone(),
                    state_dir: cli.state_dir.clone(),
                    store,
                    writer,
                    engine,
                    telemetry,
                    ap_state,
                    device_rates,
                    scheduler_state,
                    events_tx,
                    apply_lock: Arc::new(tokio::sync::Mutex::new(())),
                    dry_run,
                };
                if !dry_run {
                    nulkast_fw::scheduler::spawn_scheduler(state.clone());
                }
                let app = build_router(state);
                let listener = tokio::net::TcpListener::bind(bind)
                    .await
                    .map_err(|e| format!("failed to bind {}: {}", bind, e))?;
                println!("NulKast-FW API & UI listening on http://{}", bind);
                axum::serve(listener, app)
                    .await
                    .map_err(|e| format!("server error: {}", e))
            })?;
        }
        Commands::Watchdog { seconds, token } => {
            std::thread::sleep(Duration::from_secs(seconds));
            if let Some(pending) = nft::read_pending_rollback(&cli.state_dir) {
                if pending.token == token {
                    let prev_path = PathBuf::from(&pending.previous_config_path);
                    if prev_path.exists() {
                        if let Ok(prev) = FwConfig::load(&prev_path) {
                            let _ = apply_all(&prev, &cli.state_dir, false);
                            let _ = prev.save(&cli.config);
                        }
                    }
                    let _ = fs::remove_file(nft::pending_rollback_path(&cli.state_dir));
                }
            }
        }
    }
    Ok(())
}

fn main() {
    let cli = Cli::parse();
    if let Err(err) = run(cli) {
        eprintln!("error: {}", err);
        process::exit(1);
    }
}
