use crate::api::{AppState, WsEvent};
use crate::config::{
    validate_hhmm, validate_weekday, FwConfig, InternetBlockConfig, InternetBlockSchedule,
};
use crate::nft;
use crate::store::{now_unix, NewAudit, StoreEvent};
use serde::Serialize;
use std::collections::BTreeSet;
use std::process::Command;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalWallTime {
    /// ISO weekday: 1 = Monday .. 7 = Sunday
    pub weekday: u8,
    /// Minutes since midnight: 0..=1439
    pub minute_of_day: u16,
    pub tz_name: String,
    pub formatted: String,
    pub unix_ts: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct EffectiveInternetBlock {
    pub active: bool,
    /// "inactive" | "manual" | "schedule" | "snoozed"
    pub reason: String,
    pub active_schedule_ids: Vec<String>,
    pub active_schedule_names: Vec<String>,
    /// Deduplicated, sorted lowercase MAC addresses exempt from the internet block.
    pub exempt_macs: Vec<String>,
    pub snoozed_until_unix: Option<u64>,
    pub local_time: String,
    pub timezone: String,
    pub weekday: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedBlockKey {
    pub active: bool,
    pub exempt_macs: Vec<String>,
}

pub type SharedSchedulerState = Arc<StdMutex<Option<AppliedBlockKey>>>;

pub fn new_shared_scheduler_state() -> SharedSchedulerState {
    Arc::new(StdMutex::new(None))
}

pub fn set_applied_state(shared: &SharedSchedulerState, eff: &EffectiveInternetBlock) {
    if let Ok(mut guard) = shared.lock() {
        *guard = Some(AppliedBlockKey {
            active: eff.active,
            exempt_macs: eff.exempt_macs.clone(),
        });
    }
}

pub fn weekday_name(d: u8) -> &'static str {
    match d {
        1 => "mon",
        2 => "tue",
        3 => "wed",
        4 => "thu",
        5 => "fri",
        6 => "sat",
        _ => "sun",
    }
}

fn prev_weekday(d: u8) -> u8 {
    if d <= 1 {
        7
    } else {
        d - 1
    }
}

/// Read the current local wall-clock time from the OS (honoring optional IANA timezone override).
/// Uses zero external crate dependencies while supporting full glibc/IANA DST transitions.
pub fn current_local_time(tz_override: Option<&str>) -> LocalWallTime {
    let unix_ts = now_unix();
    let mut cmd = Command::new("date");
    cmd.arg("+%u|%H|%M|%Z|%z|%Y-%m-%d %H:%M:%S");
    if let Some(tz) = tz_override.map(str::trim).filter(|s| !s.is_empty()) {
        cmd.env("TZ", tz);
    }
    if let Ok(out) = cmd.output() {
        if out.status.success() {
            let line = String::from_utf8_lossy(&out.stdout);
            let parts: Vec<&str> = line.trim().split('|').collect();
            if parts.len() == 6 {
                if let (Ok(wd), Ok(hh), Ok(mm)) = (
                    parts[0].parse::<u8>(),
                    parts[1].parse::<u16>(),
                    parts[2].parse::<u16>(),
                ) {
                    if (1..=7).contains(&wd) && hh <= 23 && mm <= 59 {
                        let tz_label = if parts[3].is_empty() {
                            parts[4].to_string()
                        } else {
                            format!("{} ({})", parts[3], parts[4])
                        };
                        return LocalWallTime {
                            weekday: wd,
                            minute_of_day: hh * 60 + mm,
                            tz_name: tz_label,
                            formatted: parts[5].to_string(),
                            unix_ts,
                        };
                    }
                }
            }
        }
    }

    // Pure-Rust UTC fallback (1970-01-01 was Thursday = ISO weekday 4)
    let days_since_epoch = unix_ts / 86_400;
    let secs_today = unix_ts % 86_400;
    let weekday = (((days_since_epoch + 3) % 7) + 1) as u8;
    let minute_of_day = (secs_today / 60) as u16;
    LocalWallTime {
        weekday,
        minute_of_day,
        tz_name: "UTC (+0000)".to_string(),
        formatted: format!(
            "UTC {:02}:{:02}:{:02}",
            secs_today / 3600,
            (secs_today % 3600) / 60,
            secs_today % 60
        ),
        unix_ts,
    }
}

/// Evaluate whether a single schedule matches the given local wall-clock time.
pub fn schedule_matches(sched: &InternetBlockSchedule, now: &LocalWallTime) -> bool {
    if !sched.enabled {
        return false;
    }
    let (Ok(start), Ok(end)) = (validate_hhmm(&sched.start), validate_hhmm(&sched.end)) else {
        return false;
    };

    let day_matches = |wd: u8| -> bool {
        if sched.days.is_empty() {
            return true;
        }
        sched
            .days
            .iter()
            .filter_map(|d| validate_weekday(d).ok())
            .any(|d| d == wd)
    };

    if start < end {
        // Same-day window, e.g. 08:00 -> 15:00
        day_matches(now.weekday) && now.minute_of_day >= start && now.minute_of_day < end
    } else if start > end {
        // Overnight wrap-around window, e.g. 22:00 -> 06:30
        (day_matches(now.weekday) && now.minute_of_day >= start)
            || (day_matches(prev_weekday(now.weekday)) && now.minute_of_day < end)
    } else {
        // start == end: full 24h on matched days
        day_matches(now.weekday)
    }
}

/// Deterministically evaluate the effective internet block state for a given local wall time.
pub fn evaluate(cfg: &InternetBlockConfig, now: &LocalWallTime) -> EffectiveInternetBlock {
    let mut exempt: BTreeSet<String> = cfg
        .exempt_macs
        .iter()
        .map(|m| m.trim().to_ascii_lowercase())
        .filter(|m| !m.is_empty())
        .collect();

    let mut active_ids = Vec::new();
    let mut active_names = Vec::new();
    for sched in &cfg.schedules {
        if schedule_matches(sched, now) {
            active_ids.push(sched.id.clone());
            active_names.push(sched.name.clone());
            for mac in &sched.exempt_macs {
                let m = mac.trim().to_ascii_lowercase();
                if !m.is_empty() {
                    exempt.insert(m);
                }
            }
        }
    }

    let snoozed_until = cfg.allow_until_unix.filter(|&until| until > now.unix_ts);

    let (active, reason) = if cfg.block_now {
        (true, "manual".to_string())
    } else if snoozed_until.is_some() {
        (false, "snoozed".to_string())
    } else if !active_ids.is_empty() {
        (true, "schedule".to_string())
    } else {
        (false, "inactive".to_string())
    };

    EffectiveInternetBlock {
        active,
        reason,
        active_schedule_ids: active_ids,
        active_schedule_names: active_names,
        exempt_macs: exempt.into_iter().collect(),
        snoozed_until_unix: if cfg.block_now { None } else { snoozed_until },
        local_time: now.formatted.clone(),
        timezone: now.tz_name.clone(),
        weekday: weekday_name(now.weekday).to_string(),
    }
}

/// Evaluate effective internet block state right now using the firewall's local clock.
pub fn evaluate_now(cfg: &InternetBlockConfig) -> EffectiveInternetBlock {
    let now = current_local_time(cfg.timezone.as_deref());
    evaluate(cfg, &now)
}

/// Spawn the background Tokio scheduler loop that enforces scheduled internet blocks
/// and restores internet automatically when windows end or snoozes expire.
pub fn spawn_scheduler(state: AppState) {
    tokio::spawn(async move {
        // Short startup settle, then check every 10s so transitions happen promptly at :00 seconds.
        tokio::time::sleep(Duration::from_secs(1)).await;
        let mut ticker = tokio::time::interval(Duration::from_secs(10));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            ticker.tick().await;

            // Never interfere with an armed dead-man rollback window.
            if nft::read_pending_rollback(&state.state_dir).is_some() {
                continue;
            }

            let _guard = state.apply_lock.lock().await;
            let mut cfg = match FwConfig::load(&state.config_path) {
                Ok(c) => c,
                Err(_) => continue,
            };

            let eff = evaluate_now(&cfg.internet_block);

            // Clean up expired snooze timestamps in config.toml quietly.
            if let Some(until) = cfg.internet_block.allow_until_unix {
                if until <= now_unix() {
                    cfg.internet_block.allow_until_unix = None;
                    let _ = cfg.save(&state.config_path);
                }
            }

            let new_key = AppliedBlockKey {
                active: eff.active,
                exempt_macs: eff.exempt_macs.clone(),
            };

            let prev_key = state
                .scheduler_state
                .lock()
                .ok()
                .and_then(|g| g.clone());

            // On first tick after boot, only re-apply if active (or seed state if inactive).
            let should_apply = match prev_key {
                None => {
                    set_applied_state(&state.scheduler_state, &eff);
                    eff.active
                }
                Some(ref prev) => *prev != new_key,
            };

            if !should_apply {
                continue;
            }

            let cfg_clone = cfg.clone();
            let eff_clone = eff.clone();
            let state_dir = state.state_dir.clone();
            let dry_run = state.dry_run;

            let apply_res = tokio::task::spawn_blocking(move || {
                let ruleset = nft::render_ruleset_with_block(&cfg_clone, &eff_clone)?;
                if !dry_run {
                    nft::apply_ruleset(&ruleset, &state_dir)?;
                }
                Ok::<(), String>(())
            })
            .await;

            match apply_res {
                Ok(Ok(())) => {
                    set_applied_state(&state.scheduler_state, &eff);
                    let action = if eff.active {
                        "internet_block_on"
                    } else {
                        "internet_block_off"
                    };
                    let detail = if eff.active {
                        let scheds = if eff.active_schedule_names.is_empty() {
                            eff.reason.clone()
                        } else {
                            format!("{} ({})", eff.reason, eff.active_schedule_names.join(", "))
                        };
                        format!(
                            "activated [{}], {} exempt device(s)",
                            scheds,
                            eff.exempt_macs.len()
                        )
                    } else {
                        format!("deactivated [{}]", eff.reason)
                    };
                    state
                        .writer
                        .send(StoreEvent::RecordAudit(NewAudit {
                            ts: now_unix(),
                            actor: "scheduler".into(),
                            action: action.into(),
                            target: "wan".into(),
                            detail,
                        }))
                        .await;
                    let _ = state.events_tx.send(WsEvent::RuleChanged {
                        action: action.into(),
                        target: "internet_block".into(),
                    });
                }
                Ok(Err(e)) => {
                    eprintln!("nulkast-fw scheduler nft apply error: {}", e);
                }
                Err(e) => {
                    eprintln!("nulkast-fw scheduler task join error: {}", e);
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wall(weekday: u8, hh: u16, mm: u16, unix_ts: u64) -> LocalWallTime {
        LocalWallTime {
            weekday,
            minute_of_day: hh * 60 + mm,
            tz_name: "EST (-0500)".into(),
            formatted: format!("test {:02}:{:02}:00", hh, mm),
            unix_ts,
        }
    }

    fn school_night_schedule() -> InternetBlockSchedule {
        InternetBlockSchedule {
            id: "bedtime".into(),
            name: "School Night Bedtime".into(),
            enabled: true,
            days: vec!["sun".into(), "mon".into(), "tue".into(), "wed".into(), "thu".into()],
            start: "22:00".into(),
            end: "06:30".into(),
            exempt_macs: vec!["CC:DD:EE:FF:00:11".into()],
        }
    }

    #[test]
    fn overnight_schedule_wraps_cleanly_across_midnight_and_weekdays() {
        let mut cfg = InternetBlockConfig::default();
        cfg.exempt_macs = vec!["AA:BB:CC:DD:EE:FF".into()];
        cfg.schedules.push(school_night_schedule());

        // Sunday 21:59 -> inactive
        let r = evaluate(&cfg, &wall(7, 21, 59, 1000));
        assert!(!r.active);
        assert_eq!(r.reason, "inactive");

        // Sunday 22:00 -> active (start inclusive)
        let r = evaluate(&cfg, &wall(7, 22, 0, 1000));
        assert!(r.active);
        assert_eq!(r.reason, "schedule");
        assert_eq!(r.active_schedule_ids, vec!["bedtime"]);
        assert_eq!(
            r.exempt_macs,
            vec!["aa:bb:cc:dd:ee:ff", "cc:dd:ee:ff:00:11"]
        );

        // Monday 02:15 -> active (yesterday = Sunday matched)
        let r = evaluate(&cfg, &wall(1, 2, 15, 1000));
        assert!(r.active);

        // Monday 06:30 -> inactive (end exclusive)
        let r = evaluate(&cfg, &wall(1, 6, 30, 1000));
        assert!(!r.active);

        // Friday 05:00 -> active (yesterday = Thursday matched!)
        let r = evaluate(&cfg, &wall(5, 5, 0, 1000));
        assert!(r.active);

        // Friday 22:30 -> inactive (Friday night not in school-night days)
        let r = evaluate(&cfg, &wall(5, 22, 30, 1000));
        assert!(!r.active);

        // Saturday 02:00 -> inactive (yesterday = Friday not in days)
        let r = evaluate(&cfg, &wall(6, 2, 0, 1000));
        assert!(!r.active);
    }

    #[test]
    fn same_day_schedule_and_empty_days_work() {
        let mut cfg = InternetBlockConfig::default();
        cfg.schedules.push(InternetBlockSchedule {
            id: "homework".into(),
            name: "Homework Focus".into(),
            enabled: true,
            days: vec![], // every day
            start: "15:30".into(),
            end: "17:00".into(),
            exempt_macs: vec![],
        });

        assert!(!evaluate(&cfg, &wall(3, 15, 29, 1000)).active);
        assert!(evaluate(&cfg, &wall(3, 15, 30, 1000)).active);
        assert!(evaluate(&cfg, &wall(6, 16, 59, 1000)).active);
        assert!(!evaluate(&cfg, &wall(6, 17, 0, 1000)).active);
    }

    #[test]
    fn manual_override_and_snooze_precedence() {
        let mut cfg = InternetBlockConfig::default();
        cfg.exempt_macs = vec!["11:22:33:44:55:66".into()];
        cfg.schedules.push(school_night_schedule());

        // Snooze overrides active schedule while allow_until_unix > now
        cfg.allow_until_unix = Some(2000);
        let r = evaluate(&cfg, &wall(7, 23, 0, 1500));
        assert!(!r.active);
        assert_eq!(r.reason, "snoozed");
        assert_eq!(r.snoozed_until_unix, Some(2000));

        // Once snooze expires, schedule takes over again
        let r = evaluate(&cfg, &wall(7, 23, 0, 2001));
        assert!(r.active);
        assert_eq!(r.reason, "schedule");

        // Manual block_now overrides everything (even outside schedule)
        cfg.block_now = true;
        let r = evaluate(&cfg, &wall(6, 12, 0, 1500));
        assert!(r.active);
        assert_eq!(r.reason, "manual");
        assert_eq!(r.exempt_macs, vec!["11:22:33:44:55:66"]);
    }
}
