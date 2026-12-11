//! Background watch daemon for self-healing monitoring (`zerodpi watch`).
//!
//! Runs lightweight probes against the active service without restarting WinDivert.
//! If fitness drops below threshold for `consecutive_limit` checks in a row:
//! 1. Checks `VALORANT-Win64-Shipping.exe` / `RiotClientServices.exe` — defers if active.
//! 2. Checks cached Top-5 strategies in SQLite, then runs a short Geneva evolution.
//! 3. Auto-applies ONLY if `safety.auto_apply = true` (and Admin); otherwise sends a Windows Toast.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use zerodpi_core::{
    AppConfig, AuditLogger, CacheStore, DryRunEvaluator, EvolutionProgressEvent, ScanProgressEvent,
    TargetSpec, detect_isp_key_for_config, run_evolution_with_progress, run_scan_with_progress,
};

use crate::backup::{create_backup, execute_rollback};

use crate::progress::{
    EvolutionProgressPrinter, ScanProgressPrinter, clear_inline_raw, format_eta_secs,
};
use crate::win::process::{find_running_processes, is_elevated_admin};
use crate::win::scm::{
    ZAPRET_SERVICE_NAME, ZERODPI_SERVICE_NAME, query_service_running,
    read_service_registry_snapshot,
};
use crate::win::toast::send_windows_toast;

#[derive(Debug, Clone)]
pub struct WatchOptions {
    pub interval: Duration,
    pub threshold: f64,
    pub consecutive_limit: usize,
    pub once: bool,
    pub dry_run: bool,
    pub isp_override: Option<String>,
    pub db_path: PathBuf,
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

pub async fn run_watch_loop(
    app_cfg: &AppConfig,
    targets: &[TargetSpec],
    opts: WatchOptions,
    audit: &AuditLogger,
) -> Result<()> {
    let store = CacheStore::open(&opts.db_path)?;
    let isp_key = match opts.isp_override.as_deref() {
        Some(_) => detect_isp_key_for_config(&app_cfg.storage, opts.isp_override.as_deref()).await,
        None if opts.dry_run => "dryrun-sim".to_string(),
        None => detect_isp_key_for_config(&app_cfg.storage, None).await,
    };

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

    let mut consecutive_failures = 0usize;
    let mut cycle = 0usize;

    println!(
        "[Watch] Мониторинг запущен (стратегия: {}, интервал: {}, порог: {:.2}). Ctrl+C для выхода.",
        active_strategy,
        format_eta_secs(opts.interval.as_secs()),
        opts.threshold
    );

    loop {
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
            if !sleep_with_countdown(opts.interval, next_cycle).await {
                audit.info("watch", "ctrl_c_shutdown");
                println!("Watch stopped by Ctrl+C.");
                break;
            }
            continue;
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
        store.record_watch_sample(&active_strategy, None, &isp_key, &report)?;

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

        if report.fitness < opts.threshold {
            consecutive_failures += 1;
            println!(
                "[Watch #{cycle}] Below threshold ({consecutive_failures}/{})",
                opts.consecutive_limit
            );
            if consecutive_failures >= opts.consecutive_limit {
                handle_degradation(
                    app_cfg,
                    targets,
                    &store,
                    &isp_key,
                    active_hash_prefix.as_deref(),
                    &opts,
                    audit,
                )
                .await?;
                consecutive_failures = 0;
            }
        } else {
            consecutive_failures = 0;
        }

        if opts.once {
            break;
        }

        let next_cycle = cycle + 1;
        if !sleep_with_countdown(opts.interval, next_cycle).await {
            audit.info("watch", "ctrl_c_shutdown");
            println!("Watch stopped by Ctrl+C.");
            break;
        }
    }

    Ok(())
}

async fn sleep_with_countdown(interval: Duration, next_cycle: usize) -> bool {
    let deadline = Instant::now() + interval;
    let mut last_inline_len = 0usize;
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);

    loop {
        let now = Instant::now();
        if now >= deadline {
            clear_inline_raw(&mut last_inline_len);
            return true;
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
            _ = &mut ctrl_c => {
                clear_inline_raw(&mut last_inline_len);
                return false;
            }
        }
    }
}

async fn handle_degradation(
    app_cfg: &AppConfig,
    targets: &[TargetSpec],
    store: &CacheStore,
    isp_key: &str,
    active_strategy_hash: Option<&str>,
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

    const MAX_CACHE_AGE_SECS: i64 = 7 * 86_400;
    let cached_top = store.top_strategies_filtered(
        isp_key,
        5,
        Some(MAX_CACHE_AGE_SECS),
        active_strategy_hash,
    )?;
    let best_candidate = if let Some(top1) = cached_top.first()
        && top1.fitness >= opts.threshold
    {
        audit.info(
            "watch",
            &format!(
                "cached_candidate_found name={} hash={} fitness={:.4}",
                top1.genome.name,
                &top1.genome_hash[..12],
                top1.fitness
            ),
        );
        Some(top1.clone())
    } else if opts.dry_run {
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
        sum.top5.into_iter().next()
    } else {
        let msg =
            "Degradation detected and no fresh live strategy in cache. Run: zerodpi evolve --live";
        audit.warn("watch", "no_fresh_live_candidate_for_recovery");
        println!("[Watch] {msg}");
        let _ = send_windows_toast("ZeroDPI: Degradation Detected", msg);
        None
    };

    if let Some(best) = best_candidate {
        let hash12: String = best.genome_hash.chars().take(12).collect();
        if app_cfg.safety.auto_apply && !opts.dry_run && is_elevated_admin() {
            let backups_root = Path::new("backups");
            let pre_backup = create_backup(
                &app_cfg.zapret_dir,
                backups_root,
                "watch_pre_apply",
                Some(audit),
            )?;
            let pre_ts = pre_backup
                .file_name()
                .map(|n| n.to_string_lossy().into_owned());

            audit.info(
                "watch",
                &format!("auto_apply_start hash={hash12} name={}", best.genome.name),
            );
            println!(
                "[Watch] Auto-applying recovery strategy {} ({hash12}, cached fitness={:.4})...",
                best.genome.name, best.fitness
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
                    let verify_rep = run_scan_with_progress(
                        app_cfg,
                        targets,
                        best.complexity,
                        None,
                        Some(2),
                        Some(audit),
                        None,
                        None,
                    )
                    .await;
                    if !verify_rep.network_down && verify_rep.fitness < opts.threshold {
                        audit.warn(
                            "watch",
                            &format!(
                                "auto_apply_verify_failed hash={hash12} verify_fitness={:.4} threshold={:.4}",
                                verify_rep.fitness, opts.threshold
                            ),
                        );
                        println!(
                            "[Watch] Verification failed (fitness={:.4} < {:.2}); rolling back...",
                            verify_rep.fitness, opts.threshold
                        );
                        if let Err(rb_err) = execute_rollback(
                            backups_root,
                            pre_ts.as_deref(),
                            false,
                            false,
                            Some(audit),
                        ) {
                            audit
                                .error("watch", &format!("auto_apply_rollback_failed: {rb_err:#}"));
                        } else {
                            let _ = send_windows_toast(
                                "ZeroDPI: Recovery Rolled Back",
                                &format!(
                                    "Candidate {} scored {:.2} after apply; previous service restored.",
                                    best.genome.name, verify_rep.fitness
                                ),
                            );
                        }
                    } else {
                        audit.info(
                            "watch",
                            &format!(
                                "auto_apply_verified hash={hash12} verify_fitness={:.4} network_down={}",
                                verify_rep.fitness, verify_rep.network_down
                            ),
                        );
                        let _ = send_windows_toast(
                            "ZeroDPI: Auto-Recovery Applied",
                            &format!(
                                "Switched to {} ({hash12}), verified fitness={:.2}.",
                                best.genome.name, verify_rep.fitness
                            ),
                        );
                    }
                }
                Err(apply_err) => {
                    audit.error("watch", &format!("auto_apply_failed: {apply_err:#}"));
                    let _ = execute_rollback(
                        backups_root,
                        pre_ts.as_deref(),
                        false,
                        false,
                        Some(audit),
                    );
                }
            }
        } else {
            let msg = format!(
                "Best cached/evolved strategy: {} ({hash12}, fitness={:.4}). Run: zerodpi apply {hash12} --apply",
                best.genome.name, best.fitness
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

    #[test]
    fn test_parse_duration_str_variants() {
        assert_eq!(parse_duration_str("15m").unwrap(), Duration::from_secs(900));
        assert_eq!(parse_duration_str("30s").unwrap(), Duration::from_secs(30));
        assert_eq!(parse_duration_str("1h").unwrap(), Duration::from_secs(3600));
        assert!(parse_duration_str("bad").is_err());
    }
}
