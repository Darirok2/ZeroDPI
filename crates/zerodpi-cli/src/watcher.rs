//! Background watch daemon for self-healing monitoring (`zerodpi watch`).
//!
//! Runs lightweight probes against the active service without restarting WinDivert.
//! If fitness drops below threshold for `consecutive_limit` checks in a row:
//! 1. Checks `VALORANT-Win64-Shipping.exe` / `RiotClientServices.exe` — defers if active.
//! 2. Checks cached Top-5 strategies in SQLite, then runs a short Geneva evolution.
//! 3. Auto-applies ONLY if `safety.auto_apply = true` (and Admin); otherwise sends a Windows Toast.

use std::future::Future;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use tokio::sync::mpsc;
use zerodpi_core::{
    AppConfig, AuditLogger, BanditArmStats, CacheStore, DomainStatus, DryRunEvaluator, EvalSource,
    EvolutionProgressEvent, RankedStrategy, ScanProgressEvent, ScanReport, StrategyEvaluator,
    TargetSpec, TimeOfDayBucket, invalidate_isp_cache, run_evolution_with_progress,
    run_scan_with_progress, select_thompson_candidate,
};
use zerodpi_engine::policy::{CompiledPolicy, PolicyHotSwap};
use zerodpi_engine::windivert::{WinDivertApi, detect_physical_if_index};
use zerodpi_engine::{StrategyGenome, builtin_fallback_seeds};

use crate::backup::{create_backup, execute_rollback};
use crate::hub_client::{
    HubProfileLease, fetch_hub_recovery_candidates, is_lease_expired, load_profile_lease,
    save_profile_lease,
};
use crate::progress::{
    EvolutionProgressPrinter, ScanProgressPrinter, clear_inline_raw, format_eta_secs,
};
use crate::win::net_watch::{
    NetChangeWatcher, NetworkSnapshot, detect_active_network_snapshot,
    resolve_isp_profile_key_with_snapshot,
};
use crate::win::process::{find_running_processes, is_elevated_admin};
use crate::win::scm::{
    ZAPRET_SERVICE_NAME, ZERODPI_SERVICE_NAME, query_service_running,
    read_service_registry_snapshot,
};
use crate::win::service_host::{
    build_configured_network_filter, build_process_policy_config, open_windivert_with_retry,
    start_process_tracker_if_enabled,
};
use crate::win::toast::send_windows_toast;
use crate::win::watchdog::{ServicePauseGuard, is_ctrl_cancelled};

#[derive(Debug, Clone)]
pub struct WatchOptions {
    pub interval: Duration,
    pub threshold: f64,
    pub consecutive_limit: usize,
    pub once: bool,
    pub dry_run: bool,
    pub isp_override: Option<String>,
    pub db_path: PathBuf,
    pub profile_ttl: Duration,
    pub probation_checks: usize,
    pub probation_interval: Duration,
    pub lease_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ProbationOutcome {
    Healthy {
        last_fitness: f64,
        last_failed_domains: usize,
    },
    Degraded {
        check_index: usize,
        fitness: f64,
        failed_domains: usize,
        reason: String,
    },
    NetworkDown {
        check_index: usize,
    },
}

struct RecoveryCandidate {
    genome: StrategyGenome,
    hash: String,
    fitness: f64,
    complexity: usize,
    source: String,
}

fn count_failed_domains(report: &ScanReport) -> usize {
    report
        .domains
        .iter()
        .filter(|d| !matches!(d.status, DomainStatus::Ok | DomainStatus::PartialBypass))
        .count()
}

fn invalid_scan_report() -> ScanReport {
    ScanReport {
        timestamp: chrono::Utc::now().to_rfc3339(),
        interface_mode: "live".to_string(),
        direct_if_index: None,
        fitness: -1.0,
        raw_success_ratio: 0.0,
        latency_penalty: 0.0,
        complexity_penalty: 0.0,
        domains: Vec::new(),
        needs_tunnel: Vec::new(),
        invalid_policy: true,
        network_down: false,
        avg_throughput_mbps: None,
        throughput_penalty: 0.0,
        broken_ipv6_detected: false,
        whitelist_suspected: false,
        diagnosis_summary: Vec::new(),
    }
}

/// Trials up to 3 candidate strategies on the user's own line using `trial_fn`, rejecting any
/// candidate with `network_down`, `invalid_policy`, `fitness < threshold`, or
/// `fitness <= baseline_fitness`, and returning the best verified candidate.
pub async fn select_locally_verified_hub_candidate<F, Fut>(
    candidates: &[(StrategyGenome, String)],
    threshold: f64,
    baseline_fitness: f64,
    mut trial_fn: F,
) -> Option<(StrategyGenome, String, f64)>
where
    F: FnMut(StrategyGenome) -> Fut,
    Fut: Future<Output = ScanReport>,
{
    let mut best: Option<(StrategyGenome, String, f64)> = None;
    for (genome, source) in candidates.iter().take(3) {
        let report = trial_fn(genome.clone()).await;
        if report.network_down
            || report.invalid_policy
            || !report.fitness.is_finite()
            || report.fitness < threshold
            || report.fitness <= baseline_fitness
        {
            continue;
        }
        let replace = match &best {
            Some((_, _, best_fitness)) => report.fitness > *best_fitness,
            None => true,
        };
        if replace {
            best = Some((genome.clone(), source.clone(), report.fitness));
        }
    }
    best
}

/// Runs up to `checks.max(1)` post-apply probes spaced by `step_delay`, triggering fast
/// degradation as soon as fitness falls below `threshold` or `failed_domains` exceeds
/// `baseline_failed_domains`, while ignoring `network_down` outages.
pub async fn run_post_apply_probation<F, Fut>(
    checks: usize,
    step_delay: Duration,
    threshold: f64,
    baseline_failed_domains: usize,
    mut probe_fn: F,
) -> ProbationOutcome
where
    F: FnMut() -> Fut,
    Fut: Future<Output = ScanReport>,
{
    let total_checks = checks.max(1);
    let mut last_fitness = 0.0;
    let mut last_failed_domains = 0;

    for check_index in 1..=total_checks {
        if check_index > 1 && !step_delay.is_zero() {
            tokio::time::sleep(step_delay).await;
        }
        let report = probe_fn().await;
        if report.network_down {
            return ProbationOutcome::NetworkDown { check_index };
        }
        let failed_domains = count_failed_domains(&report);
        if report.invalid_policy
            || !report.fitness.is_finite()
            || report.fitness < threshold
            || failed_domains > baseline_failed_domains
        {
            let reason = if report.invalid_policy {
                "invalid_policy".to_string()
            } else if !report.fitness.is_finite() {
                "non_finite_fitness".to_string()
            } else if report.fitness < threshold && failed_domains > baseline_failed_domains {
                format!(
                    "fitness {:.4} < threshold {:.4} and failed_domains {} > baseline {}",
                    report.fitness, threshold, failed_domains, baseline_failed_domains
                )
            } else if report.fitness < threshold {
                format!("fitness {:.4} < threshold {:.4}", report.fitness, threshold)
            } else {
                format!(
                    "failed_domains {} > baseline {}",
                    failed_domains, baseline_failed_domains
                )
            };
            return ProbationOutcome::Degraded {
                check_index,
                fitness: report.fitness,
                failed_domains,
                reason,
            };
        }
        last_fitness = report.fitness;
        last_failed_domains = failed_domains;
    }

    ProbationOutcome::Healthy {
        last_fitness,
        last_failed_domains,
    }
}

pub fn parse_duration_str(spec: &str) -> Result<Duration> {
    let s = spec.trim().to_ascii_lowercase();
    if let Some(num) = s.strip_suffix('s') {
        return Ok(Duration::from_secs(num.parse::<u64>()?));
    }
    if let Some(num) = s.strip_suffix('m') {
        return Ok(Duration::from_secs(num.parse::<u64>()? * 60));
    }
    if let Some(num) = s.strip_suffix('h') {
        return Ok(Duration::from_secs(num.parse::<u64>()? * 3600));
    }
    if let Ok(secs) = s.parse::<u64>() {
        return Ok(Duration::from_secs(secs));
    }
    bail!("invalid duration '{spec}', expected e.g. 20m, 30s, 1h");
}

fn resolve_active_watch_target() -> (String, Option<String>) {
    let snap = if query_service_running(ZERODPI_SERVICE_NAME).unwrap_or(false) {
        read_service_registry_snapshot(ZERODPI_SERVICE_NAME).ok()
    } else {
        read_service_registry_snapshot(ZAPRET_SERVICE_NAME).ok()
    };
    let active_strategy = snap
        .as_ref()
        .and_then(|s| s.strategy_tag.clone())
        .unwrap_or_else(|| "unknown".to_string());
    let (_, active_hash_raw) = crate::current_active_strategy_pair();
    let active_hash_prefix =
        (!active_hash_raw.is_empty() && active_hash_raw != "none").then_some(active_hash_raw);
    (active_strategy, active_hash_prefix)
}

fn resolve_full_genome_hash(
    store: &CacheStore,
    isp_key: &str,
    prefix: Option<&str>,
) -> Option<String> {
    let raw = prefix?.trim();
    if raw.is_empty() || raw.eq_ignore_ascii_case("none") {
        return None;
    }
    if raw.len() == 64 && raw.chars().all(|c| c.is_ascii_hexdigit()) {
        return Some(raw.to_ascii_lowercase());
    }
    let lower = raw.to_ascii_lowercase();
    if let Ok(top) = store.top_strategies_for_profile(isp_key, 20)
        && let Some(found) = top
            .into_iter()
            .find(|r| r.genome_hash.to_ascii_lowercase().starts_with(&lower))
    {
        return Some(found.genome_hash);
    }
    store
        .get_strategy(raw)
        .ok()
        .flatten()
        .map(|g| g.canonical_hash())
}

pub(crate) fn select_cached_recovery_candidate_bandit(
    cached_top: &[RankedStrategy],
    arms: &[BanditArmStats],
    bucket: TimeOfDayBucket,
    threshold: f64,
    seed: u64,
) -> Option<(RankedStrategy, f64, u64)> {
    let passing: Vec<RankedStrategy> = cached_top
        .iter()
        .filter(|r| r.fitness.is_finite() && r.fitness >= threshold)
        .cloned()
        .collect();
    if passing.is_empty() {
        return None;
    }
    let selected = select_thompson_candidate(&passing, arms, bucket, seed)?;
    Some((
        selected.candidate.clone(),
        selected.sampled_score,
        selected.pulls,
    ))
}

async fn resolve_watch_isp_key(
    app_cfg: &AppConfig,
    opts: &WatchOptions,
    snapshot: &NetworkSnapshot,
) -> String {
    if opts.dry_run && opts.isp_override.is_none() {
        return "dryrun-sim".to_string();
    }
    resolve_isp_profile_key_with_snapshot(&app_cfg.storage, opts.isp_override.as_deref(), snapshot)
        .await
}

async fn apply_network_switch_if_changed(
    app_cfg: &AppConfig,
    opts: &WatchOptions,
    store: &CacheStore,
    current_snapshot: &mut NetworkSnapshot,
    isp_key: &mut String,
    new_snapshot: NetworkSnapshot,
    audit: &AuditLogger,
) -> bool {
    if new_snapshot.net_key == current_snapshot.net_key {
        return false;
    }
    invalidate_isp_cache();
    let old_profile = current_snapshot.profile;
    let old_key = isp_key.clone();
    *current_snapshot = new_snapshot;
    *isp_key = resolve_watch_isp_key(app_cfg, opts, current_snapshot).await;
    let cached_hint = store
        .top_strategies_for_profile(isp_key, 1)
        .ok()
        .and_then(|v| v.into_iter().next())
        .map(|r| format!("{} (fitness={:.4})", r.genome.name, r.fitness))
        .unwrap_or_else(|| "none".to_string());
    audit.info(
        "watch",
        &format!(
            "network_profile_switched old_profile={} new_profile={} if_index={} adapter={} old_isp_key={} new_isp_key={} cached_top={}",
            old_profile.as_str(),
            current_snapshot.profile.as_str(),
            current_snapshot.if_index,
            current_snapshot.adapter_name,
            old_key,
            isp_key,
            cached_hint,
        ),
    );
    println!(
        "[Watch] Смена сети: {} ({}) -> {} ({}) | профиль кэша: {} | лучший кэш: {}",
        old_profile.as_str(),
        old_key,
        current_snapshot.profile.as_str(),
        current_snapshot.adapter_name,
        isp_key,
        cached_hint,
    );
    true
}

fn drain_latest_network_snapshot(
    net_rx: &mut mpsc::UnboundedReceiver<NetworkSnapshot>,
) -> Option<NetworkSnapshot> {
    let mut latest = None;
    while let Ok(snap) = net_rx.try_recv() {
        latest = Some(snap);
    }
    latest
}

pub async fn run_watch_loop(
    app_cfg: &AppConfig,
    targets: &[TargetSpec],
    opts: WatchOptions,
    audit: &AuditLogger,
) -> Result<()> {
    let store = CacheStore::open(&opts.db_path)?;
    let mut net_snapshot = detect_active_network_snapshot();
    let mut isp_key = resolve_watch_isp_key(app_cfg, &opts, &net_snapshot).await;

    let (net_tx, mut net_rx) = mpsc::unbounded_channel::<NetworkSnapshot>();
    let _net_watcher = if !opts.once {
        match NetChangeWatcher::start(move |snap| {
            let _ = net_tx.send(snap);
        }) {
            Ok(watcher) => {
                audit.info(
                    "watch",
                    &format!(
                        "net_watcher_started if_index={} profile={} adapter={} net_key={}",
                        net_snapshot.if_index,
                        net_snapshot.profile.as_str(),
                        net_snapshot.adapter_name,
                        net_snapshot.net_key,
                    ),
                );
                Some(watcher)
            }
            Err(err) => {
                audit.warn("watch", &format!("net_watcher_unavailable err={err:#}"));
                None
            }
        }
    } else {
        None
    };

    let (mut active_strategy, mut active_hash_prefix) = resolve_active_watch_target();

    let mut consecutive_failures = 0usize;
    let mut just_switched = false;
    let mut cycle = 0usize;

    println!(
        "[Watch] Мониторинг запущен (стратегия: {}, профиль: {} [{}], интервал: {}, порог: {:.2}). Ctrl+C для выхода.",
        active_strategy,
        isp_key,
        net_snapshot.profile.as_str(),
        format_eta_secs(opts.interval.as_secs()),
        opts.threshold
    );

    loop {
        if let Some(pending_snap) = drain_latest_network_snapshot(&mut net_rx)
            && apply_network_switch_if_changed(
                app_cfg,
                &opts,
                &store,
                &mut net_snapshot,
                &mut isp_key,
                pending_snap,
                audit,
            )
            .await
        {
            consecutive_failures = 0;
            just_switched = true;
        }

        cycle += 1;
        let running_games = find_running_processes(&app_cfg.safety.blocked_game_processes);
        if !running_games.is_empty() {
            audit.info(
                "watch",
                &format!(
                    "cycle={cycle} skipped_games_active={}",
                    running_games.join(",")
                ),
            );
            println!(
                "[Watch #{cycle}] Активна игра ({}), проверка пропущена для защиты пинга.",
                running_games.join(", ")
            );
            if opts.once {
                break;
            }
            let next_cycle = cycle + 1;
            match wait_for_next_cycle(
                opts.interval,
                next_cycle,
                app_cfg,
                &opts,
                &store,
                &mut net_snapshot,
                &mut isp_key,
                &mut net_rx,
                audit,
            )
            .await
            {
                WaitOutcome::Elapsed => {}
                WaitOutcome::NetworkSwitched => {
                    consecutive_failures = 0;
                    just_switched = true;
                }
                WaitOutcome::CtrlC => {
                    audit.info("watch", "ctrl_c_shutdown");
                    println!("Watch stopped by Ctrl+C.");
                    break;
                }
            }
            continue;
        }

        let now_unix = chrono::Utc::now().timestamp();
        let expired_lease = load_profile_lease(&opts.lease_path)
            .filter(|lease| !lease.rolled_back && is_lease_expired(lease, now_unix));
        if let Some(ref lease) = expired_lease {
            let hash12: String = lease.genome_hash.chars().take(12).collect();
            audit.warn(
                "watch",
                &format!(
                    "hub_profile_ttl_expired name={} hash={hash12} source={} expires_at={}",
                    lease.genome_name, lease.source, lease.expires_at_unix
                ),
            );
            println!(
                "[Watch #{cycle}] Истёк TTL стратегии '{}' ({hash12}, источник: {}) — выполняется перепроверка на вашей линии.",
                lease.genome_name, lease.source
            );
        }

        println!(
            "[Watch #{cycle}] Запуск проверки {} доменов...",
            targets.len()
        );
        let mut printer = ScanProgressPrinter::new_full();
        let mut cb = |ev: ScanProgressEvent<'_>| printer.on_event(ev);
        let report = run_scan_with_progress(
            app_cfg,
            targets,
            0,
            None,
            Some(2),
            Some(audit),
            None,
            Some(&mut cb),
        )
        .await;
        printer.finish();
        store.record_watch_sample(
            &active_strategy,
            active_hash_prefix.as_deref(),
            &isp_key,
            &report,
        )?;
        if let Some(full_hash) =
            resolve_full_genome_hash(&store, &isp_key, active_hash_prefix.as_deref())
            && let Err(err) = store.record_bandit_outcome(
                &isp_key,
                TimeOfDayBucket::current_local(),
                &full_hash,
                report.fitness,
                opts.threshold,
                report.network_down,
            )
        {
            audit.warn(
                "watch",
                &format!("bandit_record_outcome_failed err={err:#}"),
            );
        }

        audit.info(
            "watch",
            &format!(
                "cycle={} strategy={} fitness={:.4} threshold={:.4} needs_tunnel={}",
                cycle,
                active_strategy,
                report.fitness,
                opts.threshold,
                report.needs_tunnel.len()
            ),
        );

        println!(
            "[Watch #{cycle}] strategy={} | fitness={:.4} (threshold={:.2}) | needs_tunnel={}",
            active_strategy,
            report.fitness,
            opts.threshold,
            report.needs_tunnel.len()
        );

        if let Some(mut lease) = expired_lease {
            if report.network_down {
                audit.warn("watch", "hub_profile_ttl_check_skipped_network_down");
                println!(
                    "[Watch #{cycle}] Обрыв канала (network_down) во время TTL-перепроверки; продление отложено."
                );
            } else if report.fitness >= opts.threshold {
                let renewed_at = chrono::Utc::now().timestamp();
                lease.expires_at_unix = renewed_at + opts.profile_ttl.as_secs() as i64;
                lease.verified_fitness = report.fitness;
                if let Err(err) = save_profile_lease(&opts.lease_path, &lease) {
                    audit.warn(
                        "watch",
                        &format!("hub_profile_ttl_renew_failed err={err:#}"),
                    );
                } else {
                    audit.info(
                        "watch",
                        &format!(
                            "hub_profile_ttl_renewed name={} fitness={:.4} expires_at={}",
                            lease.genome_name, report.fitness, lease.expires_at_unix
                        ),
                    );
                    println!(
                        "[Watch #{cycle}] Профиль '{}' подтверждён на вашей линии (fitness={:.4}), TTL продлён.",
                        lease.genome_name, report.fitness
                    );
                }
                consecutive_failures = 0;
            } else {
                println!(
                    "[Watch #{cycle}] Перепроверка по TTL не пройдена (fitness={:.4} < {:.2}) — запуск немедленного восстановления...",
                    report.fitness, opts.threshold
                );
                handle_degradation(
                    app_cfg,
                    targets,
                    &store,
                    &isp_key,
                    active_hash_prefix.as_deref(),
                    &report,
                    &opts,
                    audit,
                )
                .await?;
                consecutive_failures = 0;
                (active_strategy, active_hash_prefix) = resolve_active_watch_target();
            }
        } else if report.fitness < opts.threshold {
            if report.network_down && just_switched {
                just_switched = false;
                println!(
                    "[Watch #{cycle}] Сеть ещё перестраивается (network_down); откладываем восстановление."
                );
            } else {
                consecutive_failures += 1;
                println!(
                    "[Watch #{cycle}] Below threshold ({consecutive_failures}/{})",
                    opts.consecutive_limit
                );
                if consecutive_failures >= opts.consecutive_limit || just_switched {
                    handle_degradation(
                        app_cfg,
                        targets,
                        &store,
                        &isp_key,
                        active_hash_prefix.as_deref(),
                        &report,
                        &opts,
                        audit,
                    )
                    .await?;
                    consecutive_failures = 0;
                    just_switched = false;
                    (active_strategy, active_hash_prefix) = resolve_active_watch_target();
                }
            }
        } else {
            consecutive_failures = 0;
            just_switched = false;
        }

        if opts.once {
            break;
        }

        let next_cycle = cycle + 1;
        match wait_for_next_cycle(
            opts.interval,
            next_cycle,
            app_cfg,
            &opts,
            &store,
            &mut net_snapshot,
            &mut isp_key,
            &mut net_rx,
            audit,
        )
        .await
        {
            WaitOutcome::Elapsed => {}
            WaitOutcome::NetworkSwitched => {
                consecutive_failures = 0;
                just_switched = true;
            }
            WaitOutcome::CtrlC => {
                audit.info("watch", "ctrl_c_shutdown");
                println!("Watch stopped by Ctrl+C.");
                break;
            }
        }
    }

    Ok(())
}

enum WaitOutcome {
    Elapsed,
    NetworkSwitched,
    CtrlC,
}

#[allow(clippy::too_many_arguments)]
async fn wait_for_next_cycle(
    interval: Duration,
    next_cycle: usize,
    app_cfg: &AppConfig,
    opts: &WatchOptions,
    store: &CacheStore,
    net_snapshot: &mut NetworkSnapshot,
    isp_key: &mut String,
    net_rx: &mut mpsc::UnboundedReceiver<NetworkSnapshot>,
    audit: &AuditLogger,
) -> WaitOutcome {
    let deadline = Instant::now() + interval;
    let mut last_inline_len = 0usize;
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);

    loop {
        let now = Instant::now();
        if now >= deadline {
            clear_inline_raw(&mut last_inline_len);
            return WaitOutcome::Elapsed;
        }
        let rem = deadline.saturating_duration_since(now);
        let rem_secs = rem.as_secs();
        let line = format!(
            "[Watch] Ожидание проверки #{next_cycle} через {} (Ctrl+C для выхода)...",
            format_eta_secs(rem_secs)
        );
        let cur_chars = line.chars().count();
        let pad = last_inline_len.saturating_sub(cur_chars);
        let mut err = io::stderr();
        let _ = write!(err, "\r{line}{}", " ".repeat(pad));
        let _ = err.flush();
        last_inline_len = cur_chars;

        let step = if rem_secs <= 60 {
            Duration::from_secs(1)
        } else {
            Duration::from_secs(15)
        };
        let wait_for = step.min(rem);

        tokio::select! {
            _ = tokio::time::sleep(wait_for) => {}
            maybe_snap = net_rx.recv() => {
                if let Some(new_snap) = maybe_snap {
                    let latest = drain_latest_network_snapshot(net_rx).unwrap_or(new_snap);
                    if latest.net_key != net_snapshot.net_key {
                        clear_inline_raw(&mut last_inline_len);
                        if apply_network_switch_if_changed(
                            app_cfg,
                            opts,
                            store,
                            net_snapshot,
                            isp_key,
                            latest,
                            audit,
                        )
                        .await
                        {
                            return WaitOutcome::NetworkSwitched;
                        }
                    }
                }
            }
            _ = &mut ctrl_c => {
                clear_inline_raw(&mut last_inline_len);
                return WaitOutcome::CtrlC;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn trial_hub_candidates_live(
    app_cfg: &AppConfig,
    targets: &[TargetSpec],
    store: &CacheStore,
    isp_key: &str,
    candidates: &[(StrategyGenome, String)],
    threshold: f64,
    baseline_fitness: f64,
    audit: &AuditLogger,
) -> Result<Option<(StrategyGenome, String, f64)>> {
    if candidates.is_empty() {
        return Ok(None);
    }

    let proc_cfg = build_process_policy_config(app_cfg);
    let fallback_seeds = builtin_fallback_seeds(&[]);
    let initial_compiled = candidates
        .iter()
        .map(|(g, _)| g)
        .chain(fallback_seeds.iter())
        .find_map(|g| {
            CompiledPolicy::compile(g, &app_cfg.zapret_dir)
                .ok()
                .map(|c| {
                    Arc::new(
                        c.with_process_policy(proc_cfg.clone())
                            .with_reflex_enabled(app_cfg.safety.live_reflex),
                    )
                })
        })
        .context("no compilable policy available for Hub local line trial")?;
    let hot_swap = Arc::new(PolicyHotSwap::new(initial_compiled));

    let dll_path = crate::find_windivert_dll(app_cfg)?;
    let api = Arc::new(WinDivertApi::load(&dll_path)?);
    let phys_if = app_cfg
        .probe
        .direct_if_index
        .or_else(detect_physical_if_index);
    let filter = build_configured_network_filter(app_cfg, phys_if);
    api.compile_filter_dry_run(&filter)?;

    let _service_guard = ServicePauseGuard::pause_active_services(
        &[ZERODPI_SERVICE_NAME, ZAPRET_SERVICE_NAME],
        Some(audit),
    )?;
    tokio::time::sleep(Duration::from_millis(250)).await;

    let session = open_windivert_with_retry(&api, &filter, 6, Duration::from_millis(350))?;
    let stop_flag = Arc::new(AtomicBool::new(false));
    let mut tracker_rt = start_process_tracker_if_enabled(
        &api,
        proc_cfg.clone(),
        phys_if,
        &stop_flag,
        Some(audit),
        "watch_trial",
    );
    let worker_stop = stop_flag.clone();
    let worker_api = api.clone();
    let worker_handle = session.handle();
    let worker_swap = hot_swap.clone();
    let worker_pmap = tracker_rt.as_ref().map(|rt| rt.map.clone());
    let worker = std::thread::spawn(move || {
        worker_api.run_loop_with_processes(
            worker_handle,
            &worker_stop,
            &worker_swap,
            worker_pmap.as_ref(),
        )
    });

    println!(
        "[Watch] Локальная проверка до 3 кандидатов Hub/fallback на вашей линии (baseline={baseline_fitness:.4})..."
    );
    let selected =
        select_locally_verified_hub_candidate(candidates, threshold, baseline_fitness, |genome| {
            let hot_swap = hot_swap.clone();
            let proc_cfg = proc_cfg.clone();
            async move {
                match CompiledPolicy::compile(&genome, &app_cfg.zapret_dir) {
                    Ok(compiled) => {
                        hot_swap.swap(Arc::new(
                            compiled
                                .with_process_policy(proc_cfg)
                                .with_reflex_enabled(app_cfg.safety.live_reflex),
                        ));
                    }
                    Err(err) => {
                        audit.warn(
                            "watch",
                            &format!("hub_trial_compile_failed name={} err={err:#}", genome.name),
                        );
                        return invalid_scan_report();
                    }
                }
                let rep = run_scan_with_progress(
                    app_cfg,
                    targets,
                    genome.complexity_score(),
                    None,
                    Some(2),
                    Some(audit),
                    Some(&is_ctrl_cancelled),
                    None,
                )
                .await;
                let hash12: String = genome.canonical_hash().chars().take(12).collect();
                audit.info(
                    "watch",
                    &format!(
                        "hub_trial_result name={} hash={hash12} fitness={:.4} network_down={}",
                        genome.name, rep.fitness, rep.network_down
                    ),
                );
                if !rep.network_down
                    && !rep.invalid_policy
                    && rep.fitness >= threshold
                    && rep.fitness > baseline_fitness
                    && let Err(err) =
                        store.save_evaluation_with_source(&genome, isp_key, &rep, EvalSource::Live)
                {
                    audit.warn(
                        "watch",
                        &format!("hub_trial_cache_save_failed hash={hash12} err={err:#}"),
                    );
                }
                rep
            }
        })
        .await;

    stop_flag.store(true, Ordering::SeqCst);
    session.shutdown();
    if let Some(rt) = tracker_rt.as_mut() {
        rt.shutdown_and_join(Some(audit), "watch_trial");
    }
    if let Ok(Err(err)) = worker.join() {
        audit.warn("watch", &format!("hub_trial_worker_error={err:#}"));
    }
    drop(session);
    drop(_service_guard);

    Ok(selected)
}

#[allow(clippy::too_many_arguments)]
async fn handle_degradation(
    app_cfg: &AppConfig,
    targets: &[TargetSpec],
    store: &CacheStore,
    isp_key: &str,
    active_strategy_hash: Option<&str>,
    baseline_report: &ScanReport,
    opts: &WatchOptions,
    audit: &AuditLogger,
) -> Result<()> {
    let running_games = find_running_processes(&app_cfg.safety.blocked_game_processes);
    if !running_games.is_empty() {
        audit.warn(
            "watch",
            &format!("recovery_deferred_games_active={}", running_games.join(",")),
        );
        println!(
            "[Watch] Degradation detected, but game is active ({}). Deferring heavy recovery.",
            running_games.join(", ")
        );
        return Ok(());
    }

    let baseline_fitness = baseline_report.fitness;
    let baseline_failed_domains = count_failed_domains(baseline_report);

    const MAX_CACHE_AGE_SECS: i64 = 7 * 86_400;
    let cached_top = store.top_strategies_filtered_for_profile(
        isp_key,
        5,
        Some(MAX_CACHE_AGE_SECS),
        active_strategy_hash,
    )?;
    let active_bucket = TimeOfDayBucket::current_local();
    let bandit_arms = store
        .list_bandit_arms(isp_key, Some(active_bucket))
        .unwrap_or_default();
    let bandit_seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E37_79B9_7F4A_7C15);
    let best_candidate: Option<RecoveryCandidate> = if let Some((chosen, sampled, pulls)) =
        select_cached_recovery_candidate_bandit(
            &cached_top,
            &bandit_arms,
            active_bucket,
            opts.threshold,
            bandit_seed,
        ) {
        let hash12: String = chosen.genome_hash.chars().take(12).collect();
        audit.info(
            "watch",
            &format!(
                "bandit_selected bucket={} name={} hash={} sample={:.4} pulls={}",
                active_bucket.as_str(),
                chosen.genome.name,
                hash12,
                sampled,
                pulls
            ),
        );
        Some(RecoveryCandidate {
            genome: chosen.genome,
            hash: chosen.genome_hash,
            fitness: chosen.fitness,
            complexity: chosen.complexity,
            source: "cache".to_string(),
        })
    } else {
        let raw_candidates = fetch_hub_recovery_candidates(app_cfg, isp_key, audit).await;
        let excl_lower = active_strategy_hash
            .map(|p| p.trim().to_ascii_lowercase())
            .filter(|p| !p.is_empty());
        let candidates: Vec<(StrategyGenome, String)> = raw_candidates
            .into_iter()
            .filter(|(g, _)| {
                excl_lower
                    .as_ref()
                    .map(|p| !g.canonical_hash().to_ascii_lowercase().starts_with(p))
                    .unwrap_or(true)
            })
            .collect();

        if opts.dry_run {
            let mut sim_eval = DryRunEvaluator::new(app_cfg.clone());
            let verified_sim = select_locally_verified_hub_candidate(
                &candidates,
                opts.threshold,
                baseline_fitness,
                |genome| {
                    let rep = sim_eval.evaluate(&genome, targets);
                    if !rep.network_down
                        && !rep.invalid_policy
                        && rep.fitness >= opts.threshold
                        && rep.fitness > baseline_fitness
                    {
                        let _ = store.save_evaluation_with_source(
                            &genome,
                            isp_key,
                            &rep,
                            EvalSource::Sim,
                        );
                    }
                    async move { rep }
                },
            )
            .await;
            if let Some((genome, source, fitness)) = verified_sim {
                Some(RecoveryCandidate {
                    hash: genome.canonical_hash(),
                    complexity: genome.complexity_score(),
                    genome,
                    fitness,
                    source,
                })
            } else {
                let mut eval = DryRunEvaluator::new(app_cfg.clone());
                let mut printer = EvolutionProgressPrinter::new(None);
                let mut cb = |ev: EvolutionProgressEvent<'_>| printer.on_event(ev);
                let sum = run_evolution_with_progress(
                    app_cfg,
                    targets,
                    store,
                    &mut eval,
                    isp_key,
                    Some(16),
                    Some(3),
                    None,
                    Some(audit),
                    None,
                    Some(&mut cb),
                )?;
                sum.top5.into_iter().next().map(|r| RecoveryCandidate {
                    genome: r.genome,
                    hash: r.genome_hash,
                    fitness: r.fitness,
                    complexity: r.complexity,
                    source: "cache".to_string(),
                })
            }
        } else if is_elevated_admin() {
            match trial_hub_candidates_live(
                app_cfg,
                targets,
                store,
                isp_key,
                &candidates,
                opts.threshold,
                baseline_fitness,
                audit,
            )
            .await
            {
                Ok(Some((genome, source, fitness))) => {
                    let hash12: String = genome.canonical_hash().chars().take(12).collect();
                    audit.info(
                        "watch",
                        &format!(
                            "hub_candidate_locally_verified name={} hash={hash12} source={source} fitness={fitness:.4}",
                            genome.name
                        ),
                    );
                    Some(RecoveryCandidate {
                        hash: genome.canonical_hash(),
                        complexity: genome.complexity_score(),
                        genome,
                        fitness,
                        source,
                    })
                }
                Ok(None) => {
                    let msg = "Деградация сети: ни один кандидат Hub/fallback не прошёл локальную проверку на вашей линии. Запустите: zerodpi evolve --live";
                    audit.warn("watch", "no_fresh_live_candidate_for_recovery");
                    println!("[Watch] {msg}");
                    let _ = send_windows_toast("ZeroDPI: Degradation Detected", msg);
                    None
                }
                Err(err) => {
                    let msg = format!(
                        "Не удалось провести локальную проверку кандидатов Hub ({err:#}). Запустите: zerodpi evolve --live"
                    );
                    audit.warn("watch", &format!("hub_live_trial_failed err={err:#}"));
                    println!("[Watch] {msg}");
                    let _ = send_windows_toast("ZeroDPI: Degradation Detected", &msg);
                    None
                }
            }
        } else {
            let msg = "Деградация обнаружена; для локальной проверки кандидатов Hub/fallback требуются права администратора. Запустите: zerodpi evolve --live";
            audit.warn("watch", "hub_trial_skipped_not_elevated");
            println!("[Watch] {msg}");
            let _ = send_windows_toast("ZeroDPI: Degradation Detected", msg);
            None
        }
    };

    struct WatchPreApplySnapshot {
        program_data_cfg_path: PathBuf,
        program_data_policy_path: PathBuf,
        local_policy_path: PathBuf,
        prev_cfg_bytes: Option<Vec<u8>>,
        prev_policy_bytes: Option<Vec<u8>>,
        prev_local_policy_bytes: Option<Vec<u8>>,
        zerodpi_was_running: bool,
        zerodpi_start_type: Option<u32>,
        zapret_backup_ts: Option<String>,
        backups_root: PathBuf,
    }

    impl WatchPreApplySnapshot {
        fn capture(app_cfg: &AppConfig, backups_root: &Path, audit: &AuditLogger) -> Self {
            let (_, pd_root) = crate::win::acl::default_service_roots();
            let pd_cfg = pd_root.join("config.yaml");
            let pd_pol = pd_root.join("data").join("active_policy.json");
            let local_pol = PathBuf::from("data").join("active_policy.json");
            let zdpi_snap = read_service_registry_snapshot(ZERODPI_SERVICE_NAME).ok();
            let zapret_backup_ts = if query_service_running(ZAPRET_SERVICE_NAME).unwrap_or(false) {
                create_backup(
                    &app_cfg.zapret_dir,
                    backups_root,
                    ZAPRET_SERVICE_NAME,
                    Some(audit),
                )
                .ok()
                .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            } else {
                None
            };
            Self {
                prev_cfg_bytes: std::fs::read(&pd_cfg).ok(),
                prev_policy_bytes: std::fs::read(&pd_pol).ok(),
                prev_local_policy_bytes: std::fs::read(&local_pol).ok(),
                program_data_cfg_path: pd_cfg,
                program_data_policy_path: pd_pol,
                local_policy_path: local_pol,
                zerodpi_was_running: zdpi_snap.as_ref().is_some_and(|s| s.was_running),
                zerodpi_start_type: zdpi_snap.map(|s| s.start_type),
                zapret_backup_ts,
                backups_root: backups_root.to_path_buf(),
            }
        }

        fn restore(&self, audit: &AuditLogger) -> Result<()> {
            use crate::win::acl::{PathAclGuard, Win32AclGuard};
            let _ = crate::win::scm::stop_service(ZERODPI_SERVICE_NAME, Duration::from_secs(15));
            if let Some(ref bytes) = self.prev_cfg_bytes {
                zerodpi_core::atomic_write(&self.program_data_cfg_path, bytes)?;
                let _ = Win32AclGuard.apply_admin_only_dacl(&self.program_data_cfg_path, false);
            }
            if let Some(ref bytes) = self.prev_policy_bytes {
                zerodpi_core::atomic_write(&self.program_data_policy_path, bytes)?;
                let _ = Win32AclGuard.apply_admin_only_dacl(&self.program_data_policy_path, false);
            }
            if let Some(ref bytes) = self.prev_local_policy_bytes {
                let _ = zerodpi_core::atomic_write(&self.local_policy_path, bytes);
            }
            if let Some(st) = self.zerodpi_start_type {
                let _ = crate::win::scm::set_service_start_type(ZERODPI_SERVICE_NAME, st);
            }
            if self.zerodpi_was_running {
                crate::win::scm::start_service(ZERODPI_SERVICE_NAME, Duration::from_secs(15))?;
                return Ok(());
            }
            if let Some(ref z_ts) = self.zapret_backup_ts {
                execute_rollback(&self.backups_root, Some(z_ts), false, false, Some(audit))?;
            }
            Ok(())
        }
    }

    if let Some(best) = best_candidate {
        let hash12: String = best.hash.chars().take(12).collect();
        if app_cfg.safety.auto_apply && !opts.dry_run && is_elevated_admin() {
            let backups_root = Path::new("backups");
            let pre_snap = WatchPreApplySnapshot::capture(app_cfg, backups_root, audit);
            let pre_ts = pre_snap.zapret_backup_ts.clone();

            audit.info(
                "watch",
                &format!(
                    "auto_apply_start hash={hash12} name={} source={}",
                    best.genome.name, best.source
                ),
            );
            println!(
                "[Watch] Автоприменение стратегии восстановления {} ({hash12}, источник={}, fitness={:.4})...",
                best.genome.name, best.source, best.fitness
            );

            match crate::run_apply_command(
                app_cfg,
                &opts.db_path,
                backups_root,
                &hash12,
                true,
                false,
                Some(true),
                true,
                audit,
            )
            .await
            {
                Ok(()) => {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    let outcome = run_post_apply_probation(
                        opts.probation_checks,
                        opts.probation_interval,
                        opts.threshold,
                        baseline_failed_domains,
                        || async {
                            run_scan_with_progress(
                                app_cfg,
                                targets,
                                best.complexity,
                                None,
                                Some(2),
                                Some(audit),
                                None,
                                None,
                            )
                            .await
                        },
                    )
                    .await;

                    match outcome {
                        ProbationOutcome::Degraded {
                            check_index,
                            fitness,
                            failed_domains,
                            reason,
                        } => {
                            if let Err(err) = store.record_bandit_outcome(
                                isp_key,
                                active_bucket,
                                &best.hash,
                                fitness,
                                opts.threshold,
                                false,
                            ) {
                                audit.warn(
                                    "watch",
                                    &format!("bandit_probation_record_failed err={err:#}"),
                                );
                            }
                            audit.warn(
                                "watch",
                                &format!(
                                    "post_apply_probation_degraded hash={hash12} check={check_index} fitness={fitness:.4} failed_domains={failed_domains} baseline_failed={baseline_failed_domains} reason={reason}"
                                ),
                            );
                            println!(
                                "[Watch] Быстрый откат на проверке #{check_index}: стратегия {} ухудшила доступ ({reason}); восстанавливаю предыдущую...",
                                best.genome.name
                            );
                            let now_unix = chrono::Utc::now().timestamp();
                            let rolled_lease = HubProfileLease {
                                genome_hash: best.hash.clone(),
                                genome_name: best.genome.name.clone(),
                                isp_key: isp_key.to_string(),
                                source: best.source.clone(),
                                applied_at_unix: now_unix,
                                expires_at_unix: now_unix + opts.profile_ttl.as_secs() as i64,
                                verified_fitness: fitness,
                                previous_backup_ts: pre_ts.clone(),
                                rolled_back: true,
                            };
                            if let Err(err) = save_profile_lease(&opts.lease_path, &rolled_lease) {
                                audit.warn(
                                    "watch",
                                    &format!("save_rolled_back_lease_failed err={err:#}"),
                                );
                            }
                            if let Err(rb_err) = pre_snap.restore(audit) {
                                audit.error(
                                    "watch",
                                    &format!("auto_apply_rollback_failed: {rb_err:#}"),
                                );
                            } else {
                                let _ = send_windows_toast(
                                    "ZeroDPI: Recovery Rolled Back",
                                    &format!(
                                        "Стратегия {} ухудшила доступ на проверке #{check_index} ({reason}); выполнен откат.",
                                        best.genome.name
                                    ),
                                );
                            }
                        }
                        ProbationOutcome::Healthy {
                            last_fitness,
                            last_failed_domains,
                        } => {
                            if let Err(err) = store.record_bandit_outcome(
                                isp_key,
                                active_bucket,
                                &best.hash,
                                last_fitness,
                                opts.threshold,
                                false,
                            ) {
                                audit.warn(
                                    "watch",
                                    &format!("bandit_probation_record_failed err={err:#}"),
                                );
                            }
                            let now_unix = chrono::Utc::now().timestamp();
                            let lease = HubProfileLease {
                                genome_hash: best.hash.clone(),
                                genome_name: best.genome.name.clone(),
                                isp_key: isp_key.to_string(),
                                source: best.source.clone(),
                                applied_at_unix: now_unix,
                                expires_at_unix: now_unix + opts.profile_ttl.as_secs() as i64,
                                verified_fitness: last_fitness,
                                previous_backup_ts: pre_ts.clone(),
                                rolled_back: false,
                            };
                            if let Err(err) = save_profile_lease(&opts.lease_path, &lease) {
                                audit.warn(
                                    "watch",
                                    &format!("save_profile_lease_failed err={err:#}"),
                                );
                            }
                            audit.info(
                                "watch",
                                &format!(
                                    "auto_apply_verified hash={hash12} source={} fitness={last_fitness:.4} failed_domains={last_failed_domains}",
                                    best.source
                                ),
                            );
                            println!(
                                "[Watch] Стратегия {} ({hash12}) подтверждена по итогам {} проверок (fitness={last_fitness:.4}).",
                                best.genome.name,
                                opts.probation_checks.max(1)
                            );
                            let _ = send_windows_toast(
                                "ZeroDPI: Auto-Recovery Applied",
                                &format!(
                                    "Switched to {} ({hash12}), verified fitness={last_fitness:.2}.",
                                    best.genome.name
                                ),
                            );
                        }
                        ProbationOutcome::NetworkDown { check_index } => {
                            audit.warn(
                                "watch",
                                &format!(
                                    "post_apply_probation_network_down hash={hash12} check={check_index} — keeping strategy"
                                ),
                            );
                            println!(
                                "[Watch] Проверка #{check_index} показала обрыв интернет-канала (network_down) — стратегия {} сохранена без ложного отката.",
                                best.genome.name
                            );
                        }
                    }
                }
                Err(apply_err) => {
                    audit.error("watch", &format!("auto_apply_failed: {apply_err:#}"));
                    let _ = pre_snap.restore(audit);
                }
            }
        } else {
            let msg = format!(
                "Best cached/evolved strategy: {} ({hash12}, source={}, fitness={:.4}). Run: zerodpi apply {hash12} --apply",
                best.genome.name, best.source, best.fitness
            );
            audit.info("watch", &format!("recommend_apply hash={hash12}"));
            println!("[Watch] {msg}");
            if !opts.dry_run {
                let _ = send_windows_toast("ZeroDPI: Degradation Detected", &msg);
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use zerodpi_core::DomainReport;

    fn make_domain_report(host: &str, status: DomainStatus) -> DomainReport {
        DomainReport {
            name: host.to_string(),
            host: host.to_string(),
            weight: 1.0,
            status,
            probes: Vec::new(),
            domain_score: if status == DomainStatus::Ok { 1.0 } else { 0.0 },
            median_latency_ms: 50,
            throughput_mbps: None,
        }
    }

    fn make_scan_report(fitness: f64, network_down: bool, failed_count: usize) -> ScanReport {
        let mut domains = Vec::new();
        for i in 0..failed_count {
            domains.push(make_domain_report(
                &format!("blocked-{i}.example"),
                DomainStatus::DpiBlocked,
            ));
        }
        domains.push(make_domain_report("ok.example", DomainStatus::Ok));
        ScanReport {
            timestamp: String::new(),
            interface_mode: "test".to_string(),
            direct_if_index: None,
            fitness,
            raw_success_ratio: fitness,
            latency_penalty: 0.0,
            complexity_penalty: 0.0,
            domains,
            needs_tunnel: Vec::new(),
            invalid_policy: false,
            network_down,
            avg_throughput_mbps: None,
            throughput_penalty: 0.0,
            broken_ipv6_detected: false,
            whitelist_suspected: false,
            diagnosis_summary: Vec::new(),
        }
    }

    fn make_genome(id: &str, name: &str) -> StrategyGenome {
        let mut g = builtin_fallback_seeds(&[])
            .into_iter()
            .next()
            .expect("builtin seed");
        g.id = id.to_string();
        g.name = name.to_string();
        g
    }

    #[test]
    fn test_parse_duration_str_variants() {
        assert_eq!(parse_duration_str("15m").unwrap(), Duration::from_secs(900));
        assert_eq!(parse_duration_str("30s").unwrap(), Duration::from_secs(30));
        assert_eq!(parse_duration_str("1h").unwrap(), Duration::from_secs(3600));
        assert!(parse_duration_str("bad").is_err());
    }

    #[tokio::test]
    async fn select_locally_verified_hub_candidate_rejects_local_failure_and_picks_passing() {
        let c1 = (make_genome("g1", "ASN Winner #1"), "hub".to_string());
        let c2 = (make_genome("g2", "ASN Candidate #2"), "hub".to_string());
        let c3 = (
            make_genome("g3", "Fallback #3"),
            "builtin-flowseal".to_string(),
        );
        let c4 = (
            make_genome("g4", "Extra #4"),
            "builtin-flowseal".to_string(),
        );
        let candidates = vec![c1, c2, c3, c4];

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = calls.clone();
        let chosen = select_locally_verified_hub_candidate(&candidates, 0.75, 0.40, move |g| {
            let calls_ref = calls_ref.clone();
            async move {
                calls_ref.fetch_add(1, Ordering::SeqCst);
                match g.id.as_str() {
                    "g1" => make_scan_report(0.25, false, 3),
                    "g2" => make_scan_report(0.94, false, 0),
                    "g3" => make_scan_report(0.88, false, 0),
                    _ => make_scan_report(0.99, false, 0),
                }
            }
        })
        .await;

        assert_eq!(calls.load(Ordering::SeqCst), 3);
        let (genome, source, fitness) = chosen.expect("candidate #2 should pass locally");
        assert_eq!(genome.id, "g2");
        assert_eq!(source, "hub");
        assert!((fitness - 0.94).abs() < 1e-6);

        let all_fail =
            select_locally_verified_hub_candidate(&candidates[..2], 0.75, 0.40, |_| async {
                make_scan_report(0.30, false, 2)
            })
            .await;
        assert!(all_fail.is_none());
    }

    #[tokio::test]
    async fn run_post_apply_probation_handles_degraded_network_down_and_healthy() {
        // Fast rollback on check #2 when failed_domains > baseline (even if fitness >= threshold)
        let step = Arc::new(AtomicUsize::new(0));
        let step_ref = step.clone();
        let degraded = run_post_apply_probation(3, Duration::from_millis(1), 0.75, 1, move || {
            let n = step_ref.fetch_add(1, Ordering::SeqCst) + 1;
            async move {
                if n == 1 {
                    make_scan_report(0.85, false, 1)
                } else {
                    make_scan_report(0.80, false, 2)
                }
            }
        })
        .await;
        match degraded {
            ProbationOutcome::Degraded {
                check_index,
                failed_domains,
                ..
            } => {
                assert_eq!(check_index, 2);
                assert_eq!(failed_domains, 2);
            }
            other => panic!("expected Degraded on check #2, got {other:?}"),
        }

        // Fast rollback on check #2 when fitness < threshold
        let step2 = Arc::new(AtomicUsize::new(0));
        let step2_ref = step2.clone();
        let degraded_fit =
            run_post_apply_probation(3, Duration::from_millis(1), 0.75, 2, move || {
                let n = step2_ref.fetch_add(1, Ordering::SeqCst) + 1;
                async move {
                    if n == 1 {
                        make_scan_report(0.85, false, 1)
                    } else {
                        make_scan_report(0.50, false, 1)
                    }
                }
            })
            .await;
        assert!(matches!(
            degraded_fit,
            ProbationOutcome::Degraded { check_index: 2, .. }
        ));

        // network_down == true returns NetworkDown immediately without false rollback
        let net_down = run_post_apply_probation(3, Duration::from_millis(1), 0.75, 0, || async {
            make_scan_report(0.0, true, 5)
        })
        .await;
        assert_eq!(net_down, ProbationOutcome::NetworkDown { check_index: 1 });

        // Healthy run passes all checks
        let healthy = run_post_apply_probation(3, Duration::from_millis(1), 0.75, 1, || async {
            make_scan_report(0.92, false, 1)
        })
        .await;
        assert_eq!(
            healthy,
            ProbationOutcome::Healthy {
                last_fitness: 0.92,
                last_failed_domains: 1,
            }
        );
    }

    #[tokio::test]
    async fn apply_network_switch_updates_profile_key_and_suppresses_duplicates() {
        use zerodpi_core::IspLookupMode;

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("cache.db");
        let store = CacheStore::open(&db_path).unwrap();
        let audit = AuditLogger::new(dir.path(), "test_net_switch").unwrap();

        let mut cfg = AppConfig::default();
        cfg.storage.isp_lookup = IspLookupMode::Manual;
        cfg.storage.manual_isp_tag = Some("AS64500 TestISP".to_string());

        let mut snap = NetworkSnapshot::from_adapter(
            5,
            6,
            "Ethernet".to_string(),
            "Realtek PCIe GbE".to_string(),
        );
        let opts = WatchOptions {
            interval: Duration::from_secs(60),
            threshold: 0.75,
            consecutive_limit: 2,
            once: true,
            dry_run: false,
            isp_override: None,
            db_path: db_path.clone(),
            profile_ttl: Duration::from_secs(3600),
            probation_checks: 1,
            probation_interval: Duration::from_secs(1),
            lease_path: dir.path().join("lease.json"),
        };

        let mut isp_key = resolve_watch_isp_key(&cfg, &opts, &snap).await;
        assert_eq!(isp_key, "AS64500_TestISP#home_ethernet");

        // Identical snapshot must not trigger switch
        let same_snap = snap.clone();
        let changed_same = apply_network_switch_if_changed(
            &cfg,
            &opts,
            &store,
            &mut snap,
            &mut isp_key,
            same_snap,
            &audit,
        )
        .await;
        assert!(!changed_same);

        // Switching to USB tether must recompose key with #mobile_tether
        let tether_snap = NetworkSnapshot::from_adapter(
            12,
            6,
            "Ethernet 2".to_string(),
            "Remote NDIS based Internet Sharing Device".to_string(),
        );
        let changed = apply_network_switch_if_changed(
            &cfg,
            &opts,
            &store,
            &mut snap,
            &mut isp_key,
            tether_snap.clone(),
            &audit,
        )
        .await;
        assert!(changed);
        assert_eq!(snap, tether_snap);
        assert_eq!(isp_key, "AS64500_TestISP#mobile_tether");
    }

    #[test]
    fn select_cached_recovery_candidate_bandit_prefers_time_of_day_winners() {
        let mut g_day = make_genome("day-winner", "Daytime Strategy");
        g_day.branches[0].repeats = 1;
        let mut g_eve = make_genome("eve-winner", "Evening Strategy");
        g_eve.branches[0].repeats = 2;
        let mut g_low = make_genome("below-thresh", "Below Threshold");
        g_low.branches[0].repeats = 3;
        let hash_day = g_day.canonical_hash();
        let hash_eve = g_eve.canonical_hash();
        let hash_low = g_low.canonical_hash();
        assert_ne!(hash_day, hash_eve);
        assert_ne!(hash_eve, hash_low);

        let mk_ranked = |genome: StrategyGenome, hash: String, fitness: f64| RankedStrategy {
            genome,
            genome_hash: hash,
            isp_key: "AS64500".to_string(),
            fitness,
            success_ratio: fitness,
            complexity: 1,
            evaluated_at_unix: 1000,
            report: make_scan_report(fitness, false, 0),
        };

        let cached_top = vec![
            mk_ranked(g_day, hash_day.clone(), 0.90),
            mk_ranked(g_eve, hash_eve.clone(), 0.88),
            mk_ranked(g_low, hash_low.clone(), 0.50),
        ];

        let arms = vec![
            BanditArmStats {
                isp_key: "AS64500".to_string(),
                time_bucket: TimeOfDayBucket::Day,
                genome_hash: hash_day.clone(),
                alpha: 24.0,
                beta: 2.0,
                pulls: 24,
                avg_fitness: 0.92,
                updated_at_unix: 1000,
            },
            BanditArmStats {
                isp_key: "AS64500".to_string(),
                time_bucket: TimeOfDayBucket::Day,
                genome_hash: hash_eve.clone(),
                alpha: 2.0,
                beta: 24.0,
                pulls: 24,
                avg_fitness: 0.45,
                updated_at_unix: 1000,
            },
            BanditArmStats {
                isp_key: "AS64500".to_string(),
                time_bucket: TimeOfDayBucket::EveningPeak,
                genome_hash: hash_day.clone(),
                alpha: 2.0,
                beta: 24.0,
                pulls: 24,
                avg_fitness: 0.42,
                updated_at_unix: 1000,
            },
            BanditArmStats {
                isp_key: "AS64500".to_string(),
                time_bucket: TimeOfDayBucket::EveningPeak,
                genome_hash: hash_eve.clone(),
                alpha: 25.0,
                beta: 2.0,
                pulls: 25,
                avg_fitness: 0.93,
                updated_at_unix: 1000,
            },
            // Even if below-threshold strategy has high historical arm stats, threshold filter excludes it
            BanditArmStats {
                isp_key: "AS64500".to_string(),
                time_bucket: TimeOfDayBucket::EveningPeak,
                genome_hash: hash_low,
                alpha: 35.0,
                beta: 1.0,
                pulls: 35,
                avg_fitness: 0.99,
                updated_at_unix: 1000,
            },
        ];

        let (eve_sel, eve_sample, eve_pulls) = select_cached_recovery_candidate_bandit(
            &cached_top,
            &arms,
            TimeOfDayBucket::EveningPeak,
            0.75,
            99,
        )
        .expect("evening candidate");
        assert_eq!(eve_sel.genome.id, "eve-winner");
        assert_eq!(eve_pulls, 25);
        assert!(eve_sample > 0.0 && eve_sample < 1.0);

        let (day_sel, day_sample, day_pulls) = select_cached_recovery_candidate_bandit(
            &cached_top,
            &arms,
            TimeOfDayBucket::Day,
            0.75,
            99,
        )
        .expect("daytime candidate");
        assert_eq!(day_sel.genome.id, "day-winner");
        assert_eq!(day_pulls, 24);
        assert!(day_sample > 0.0 && day_sample < 1.0);
    }
}
